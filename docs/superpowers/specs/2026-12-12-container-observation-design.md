# 容器 / Pod 关联观测（#42）设计记录

日期：2026-12-12
关联 issue：tuxbuddy/system-monitor#42（feat(container)）
关联：#39（Evidence Contract）、#43（探针契约对齐）、manage-agent#15（eBPF 侧元数据关联）

## 1. 范围与边界

**做**：从本机 cgroup v2（`/sys/fs/cgroup`）解析容器身份、资源占用、命名空间隔离
与启动时间，按证据契约产出证据，并经 MCP `container_list` 暴露。

**不做**（明确留白，不猜）：

- 运行时元数据（镜像、容器名、K8s 命名空间/标签）——需要 docker inspect / CRI
  元数据接口，本仓不引入运行时依赖；
- 全链路追踪（不做 DeepFlow 式范围扩张），聚焦单节点与容器的深度诊断；
- 远端容器观测——远端由控制面按 `resource_id` 提供（manage-service#6）。

## 2. 采集面

| 维度 | 来源 | 拿不到时 |
| --- | --- | --- |
| 运行时 / 容器 id / 容器名 | cgroup 路径（docker/、system.slice、kubepods 等） | 标 `unsupported` + 原因 |
| K8s Pod UID / QoS | kubepods 层级路径 | 标 `unsupported` + 原因（非 K8s cgroup） |
| CPU 时间 | `cpu.stat` 的 `usage_usec` | 标 `unsupported` |
| 内存占用 / 上限 | `memory.current` / `memory.max` | 标 `unsupported`（未启用 memory 控制器） |
| PIDs / 上限 | `cgroup.procs` / `pids.max` | 标 `unsupported` |
| IO 字节 | `io.stat` 的 `rbytes`/`wbytes` | 标 `unsupported` |
| CPU 配额 | `cpu.max` 原文 | 标 `unsupported` |
| 命名空间 | `/proc/<pid>/ns/*` inode + 与宿主比对 | 标 `unsupported` + 原因（需同 user namespace 权限或 CAP_SYS_PTRACE） |
| 启动时间 | 容器内最早进程的 `starttime` + `btime` | 标 `unsupported` |
| 镜像 | 运行时元数据（本仓不可得） | 标 `unsupported` + 原因 |

## 3. cgroup 路径解析（纯函数，可单测）

支持形态：

| 路径 | 判定 |
| --- | --- |
| `/docker/<64hex>` | docker，容器 id |
| `/system.slice/docker-<id或名字>.scope` | docker（systemd driver） |
| `/system.slice/libpod-<id>.scope` | podman |
| `/kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid>.slice/cri-containerd-<id>.scope` | K8s Pod（UID/QoS）+ containerd |
| `/kubepods/<qos>/pod<uid>/<id>` | K8s Pod（kubelet cgroupfs driver） |

- Pod UID 提取：systemd 形态取 `kubepods-<qos>-pod<uid>.slice` 中 `-pod` 之后的
  全部字符（含 UUID 里的连字符）；cgroupfs 形态取 `pod<uid>` 之后的部分。
- id 与名字的区分：长十六进制按 id，其它按名字（systemd driver 的行为随运行时而异，
  因此**不猜**：两者都给不出时标 `unsupported`）。
- 遍历范围：只在容器相关子树（`docker` / `kubepods*` / `system.slice` /
  `machine.slice` 等）内深挖，深度上限 6 层，跳过 `user-*` / `session-*`
  等用户会话，避免全量遍历 cgroup 树。

## 4. 资源身份口径

`resource_id = res_<运行时>_<容器 id 前 12 位或名字>`（派生口径，例如
`res_docker_6ee6e90999ad`）。

- 与主机级 `res_<host>` 并存：容器证据绑定**容器**资源，便于控制面按容器查询；
- 控制面 Resource Contract（manage-service#6）落地后应直接下发规范 ID，
  本仓接口已允许外部传入规范 ID。

## 5. 证据契约

kind 命名（全部 `container.*`）：

- 身份：`container.identity.runtime` / `container.identity.id` /
  `container.identity.name` / `container.identity.pod_uid` /
  `container.identity.pod_qos`
- 占用：`container.cpu.usage`（microseconds，cumulative）/
  `container.memory.usage`（bytes）/ `container.pids`（count）/
  `container.io.read_bytes` / `container.io.write_bytes`（bytes）
- 配额：`container.limits.cpu` / `container.limits.memory` /
  `container.limits.pids`
- 其它：`container.start_time` / `container.image` /
  `container.namespace.<ns>`（值形如 `4026531837:isolated`）

统一规则：拿不到 ⇒ `quality=unsupported` + `reason`（**不返回 0、不猜值**），
可用 ⇒ `quality=valid` + 读数 + 单位 + 窗口。

## 6. MCP 工具面

`container_list`（L0 只读，仅本机）：返回容器摘要 + 契约证据 + 计数；
远端请求直接拒绝并说明归属。三处同步：`mcp.rs::tools()`、
`mcppolicy::catalog()`、`skills/system-monitor/SKILL.md` 与 README 清单。

## 7. 已知限制与未验证项

- **cgroup 命名空间**：容器内默认只看得到自己的 cgroup（实测本机 Docker 需
  `--cgroupns=host` 才有宿主视图）；此时返回 0 个容器并显式说明原因，
  **不假装「没有容器」**。
- 镜像、容器名、K8s 命名空间不可得（需运行时元数据）。
- **命名空间维度**：实测（跨 user namespace 视图）发现 `/proc/<pid>/ns/*` 的 inode 对
  跨 user namespace 的进程不可读 ⇒ 该维度按契约标 `unsupported` + 原因，
  **不能被读成「容器没有命名空间」**；在同 user namespace 的真实主机上可正常读出。
- 远端容器观测未实现。
- 与 manage-agent#15 的分工：本仓负责 cgroupfs 采集与证据结构；#15 负责 eBPF 侧
  元数据注入；两侧共享同一套 `resource_id` 与证据结构。

## 8. 验证

- 单元测试：路径解析（docker/systemd/kubepods/crio/podman）、resource_id 口径、
  证据 quality 规则（unsupported 必须带原因且不带读数）；
- 容器内 e2e：MCP stdio `container_list`（宿主视图下应列出真实容器，
  命名空间视图下应显式说明看不到宿主容器）；
- 全量单测 + 两档 clippy + 证据契约脚本。
