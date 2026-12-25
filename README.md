# 系统监视器（system-monitor）

面向 Linux 的资源监控、性能诊断与调度工具，Rust + egui（eframe）原生 GUI，另带终端界面（TUI），单二进制运行，贴近 Raspberry Pi 等 ARM 桌面使用。

> **产品定位**：**专业系统性能诊断工具**（TuxBuddy 三条产品线之一，独立使用、无需部署控制面）。组织定位：AI-Native Linux 系统可观测与故障诊断生态（[TuxBuddy#8](https://github.com/TuxBuddy/TuxBuddy/issues/8)）。

## 功能

- **总览**：CPU / 内存 / 温度 / 告警聚合，本地与远程主机切换。
- **监控**：整机与每核 CPU、内存 / Swap、进程表（平铺 / 树形 / 按应用分组），支持排序、终止 / 杀死、nice 调整、CPU 与 pids cgroup 限额。核心数较多时以热力条汇总，逐核明细按需展开。
- **调度**：按 CPU 占用、温度、降频状态自动调节目标 cgroup 的 CPU 配额，带滞回与冷却时间，默认关闭。
- **性能**：分组卡片式趋势大盘（处理器 / 内存显卡 / 网络 / 磁盘 / 文件系统），可调告警阈值。
- **网络**：上下行吞吐趋势、连接统计与可过滤的连接列表。
- **探针**：基于 tracefs 的函数 / syscall kprobe / uprobe 挂载计数；本机与 SSH 远端均可用（远端需安装同一 helper），特权操作由 root helper 经 unix socket 代执行，GUI 本身不提权。
- **TUI**：`--tui` 终端界面，无桌面也能用；CPU / 每核 / 内存 / Swap / 温度 / 功耗 / GPU / 进程表，`H` 切换本地与 SSH 主机，支持结束进程、信号与暂停恢复。
- **资源管理器页**（GUI「资源」页，Ctrl/Cmd+7）：压力总览条（PSI some/full + 瓶颈提示）·
  归因表（进程 / 调度分组 / 容器三 Tab）· 深度信号面板（BPF 探针按需窗口，直方图或 top-N 明细）·
  容器资源占比；探针不可用时显示原因与处置提示，不伪造读数。
- **MCP 服务**：`system-monitor mcp` 以 stdio MCP 暴露 36 个工具（概览、负载、进程与详情、调度、网络、文件系统、PSI、能力探测、探针、eBPF 探针、容器与 Pod、容器瓶颈归因、诊断会话、策略），并提供 3 个诊断工作流 prompt，供 AI 客户端直接调用。
- **远程**：SSH 采集其它主机（远端零安装，需已配置免密登录），支持多主机汇总；监控、性能、网络、调度与结束进程均作用于所选主机。
- **平台档案**：内置 raspberry-pi / debian / ubuntu / kylin / uos / deepin / openEuler 等档案，可用 `~/.config/system-monitor/platform.conf` 覆盖。

默认只读采集，任何会改变进程或系统状态的操作都需要在界面中确认。

## 构建与运行

需要 Rust 1.85+（edition 2024）。图形版另需 Linux 桌面（X11 或 Wayland）。

```bash
# 桌面版（默认包含 GUI + TUI）
cargo build --release
./target/release/system-monitor          # 有桌面会话时打开图形界面
./target/release/system-monitor --tui    # 强制使用终端界面
```

无 `DISPLAY` / `WAYLAND_DISPLAY` 时自动进入 TUI，也可直接构建不含 egui 的纯 TUI 版本（服务器 / 树莓派无桌面场景，体积更小）：

```bash
cargo build --release --no-default-features
./target/release/system-monitor --tui
```

TUI 按键：`H` 切换主机、`Tab` 排序、`↑↓` 选择、`t`/`T` 结束/强制结束、`x` 结束进程树、`p` 暂停恢复、`空格` 暂停刷新、`?` 帮助、`q` 退出。

桌面界面：顶部为「监控 / 调度 / 性能 / 网络 / 总览 / 探针」导航；监控页的 KPI 大盘可一键收起（矮窗口自动收起），其它页面保留一行实时指标条，并显示趋势变化与最近采样时间。性能页趋势图支持 Y 轴刻度、2/5/15 分钟时间窗、悬停读数（当前值 / 均值 / 峰值）与告警阈值虚线；总览页以卡片展示机群健康度（CPU / 内存条、温度 / GPU / 负载 / 进程），远端失败时显示原因与上次成功时间。进程表支持 `user:` / `state:` / `cpu>50` 组合筛选、列显隐与本地 I/O/FD 列；网络连接可反查持有进程并双击跳转；调度分组显示实时 CPU 占用并可内联限速；顶栏「设置」集中管理告警阈值、大盘与平台配置。操作结果以浮动提示反馈。快捷键：`Ctrl+1–6` 切换页面、`F5` 刷新、`空格` 暂停、`Ctrl+F` 搜索进程、`↑/↓` 选择进程、`Del` 结束进程、`Esc` 取消/清除。

桌面入口见 `system-monitor.desktop`，其中 `Exec` 指向构建产物，按实际路径修改后复制到 `~/.local/share/applications/`。

## MCP 服务

```bash
system-monitor mcp          # stdio，换行分隔 JSON-RPC 2.0
```

在 MCP 客户端中注册为自定义 stdio 服务：

```json
{
  "type": "stdio",
  "command": "<repo>/target/release/system-monitor",
  "args": ["mcp"]
}
```

工具（按用途分组）：

- 主机与总览：`hosts_list`、`host_use`、`system_overview`、`system_load`、
  `host_capabilities`、`psi_status`、`ebpf_doctor`
- 进程：`process_list`、`process_details`、`process_signal`、`process_nice`
- cgroup 调度：`scheduler_groups`、`scheduler_status`、`scheduler_set_limit`、
  `scheduler_group_action`
- 网络与磁盘：`network_connections`、`filesystems`
- 容器与 Pod：`container_list`（本机 cgroup v2 解析：运行时 / 容器 id / Pod UID / 资源占用 / 命名空间隔离）
- 容器瓶颈归因：`container_bottleneck`（CPU 配额节流 / 宿主 CPU 饱和 / 内存压力 / 容器级 IO 时延 / 网络重传丢包，结论走证据契约）
- 探针（本机 / 远端）：`probe_status`、`probe_search`、`probe_attach`、`probe_poll`、`probe_detach`（均支持 `host`）；
  `ebpf_runqlat`（本机，L2，需 `ebpf` feature 构建）按需运行真实 BPF 的 sched.runqlat 窗口；
  `ebpf_probe`（本机，L2）按 kind 运行任一已实现探针（CLI 同款：`system-monitor ebpf-probe --kind <k>`）；
  已实现 kind（17 个）：延迟类 `sched.runqlat`、`sched.wakeup_latency`、
  `vfs.read/write/open/fsync`、`blockio.latency`（rq 指针配对）、`memory.direct_reclaim`、
  `irq.hardirq` / `irq.softirq`（按 (CPU,irq)/(CPU,vec) 精确配对，防嵌套串扰）；
  计数类 `blockio.error`、`memory.oom`（top-N 明细）、`memory.major_fault`
  （内核无区分 major/minor 的 tracepoint ⇒ 走 `/proc/vmstat` 权威计数增量并标注来源）、
  `net.tcp_retrans`、`net.skb_drop`、`sched.migrations`；
  Off-CPU 阻塞类 `sched.offcpu`（sched_switch 配对 + 等待类分级 + 内核阻塞栈，
  **走探针本地记录通道** `channel=probe-local`——`bpf-event/v1` 尚无 offcpu kind，
  与 manage-agent 的 offcpu 输出边界一致，不伪造契约事件）——
  kind 清单以 `monitor_linux::ebpfprog::registry` 为单一真相，CLI / MCP / 资源页三面同源
- 诊断会话：`diag_start`、`diag_add_evidence`、`diag_submit_plan`、`diag_approve`、
  `diag_execute`、`diag_verify`、`diag_status`、`diag_evidence_list`、`diag_abort`
- 策略：`policy_status`

客户端能力：

- 每个工具返回 `text` + `structuredContent`，错误为结构化 JSON；
- `prompts/list` 提供 `diagnose_high_cpu`、`diagnose_memory_pressure`、`host_health_check` 三个工作流；
- 输出带 `freshness`（采集年龄 / stale / 错误），远端失败时优先返回旧样本并标记 stale；
- 采集有分层缓存（CPU 2s、传感器 5s、文件系统与连接 3s），连续调用不会重复扫 `/proc` 或反复执行 `vcgencmd`。

- 所有读取类工具都接受可选 `host`（`user@host`），省略时用 `host_use` 选定的主机
- 探针工具默认作用于本机；用 `host` 可指向已安装 probe-helper 的远端主机，本机/远端都需要 root helper 服务
- 远端调度要求目标机存在可写的用户 cgroup 委派根
- 诊断会话持久化在 `~/.local/share/system-monitor/diag/`，MCP 重启后可继续
- 诊断证据按 **Evidence Contract** 结构化（能力矩阵、探针结果与诊断读数三面统一）：
  （`evidence_id` / `resource_id` / `kind` / `observed_at` / `value` / `unit` / `window` / `quality` / `reason` / `artifact_ref`）：
  `quality` 取 `valid` / `stale` / `unsupported` / `error`，非 `valid` 必须给 `reason`
  （采集失败、能力不支持、采样过期不会伪装成正常读数）；`resource_id` 绑定被观测资源，
  `diag_evidence_list` 按资源聚合，多主机场景不串味。详见
  `docs/superpowers/specs/2026-12-12-evidence-contract-design.md`
- eBPF 能力按**特性位**逐项探测（`bpf_syscall` / `tracepoint` / `kprobe` /
  `btf_core` / `ringbuf` / `perfbuf` / `fentry`），`ebpf_doctor` 同时给出
  `capability.ebpf.*` 证据，不支持的项带原因
- Qoder skill 见 `skills/system-monitor/SKILL.md`；运行 `scripts/install-skill.sh` 同步到 `~/.qoder-cn/skills/` 后可直接触发

## 离线诊断报告（diag-report，#85）

从**已有诊断会话存档**（`~/.local/share/system-monitor/diag/*.json`，即 MCP
`diag_*` 工具的持久化记录）离线生成可复盘的脱敏 Markdown 报告。值班交接、
事后复盘不需要启动 MCP/Manage，也不请求模型。

```bash
cargo build --release                      # 或 --no-default-features（纯 TUI 一样可用）
./target/release/system-monitor diag-report --list
./target/release/system-monitor diag-report --session diag-1766123400-4242-1 --out report.md
# 省略 --out 打到 stdout；--dir 可指向其他会话存档目录
./target/release/system-monitor diag-report --session diag-1766123400-4242-1 --include-exec-output --out report-with-echo.md
# ↑ 执行回显缺省不导出；显式加上才导出（脱敏后的）回显
```

- **只读**：读取报告不恢复执行、不发起采集、不改动会话存储、不联网、不提权；
  报告文件用 0600 权限原子写（与会话存档同级敏感级别）。
- **白名单输出**：报告模型只构造白名单字段——原始命令与执行参数
  （`plans.command`）、环境变量、审批令牌、制品正文与 `artifact_ref`
  整体不进报告；自由文本（事实/假设/原因/方案描述/回滚/验证说明）经
  `monitor_app::diag_report::sanitize_text` 脱敏：凭据键值、`Bearer`、私钥（PEM）
  块、无键名语境的已知令牌（`ghp_…`/`github_pat_…`/`glpat-…`/`xox?—…`/`sk-live-…`/
  `AKIA…`/`AIza…`/JWT/Slack webhook）、环境变量值、`user@host`、用户目录路径、
  IP/MAC 地址、域名形式的主机名命中即隐去。
- **执行回显缺省不导出**：`execution.message` 是被批准命令在主机上的真实输出
  （进程列表、连接端点、日志片段），内容不可控；脱敏按形态识别、无法穷举，
  所以缺省只保留成败与时间，`--include-exec-output` 才导出脱敏后的回显
  （外发前仍请人工复核）。
- **资源代号**：`resource_id`（可能内嵌 `user@host`）在报告内一律替换为稳定
  代号 `r-01`、`r-02`…；同名进程分属不同资源时靠代号区分，代号表不回显原始 id。
- **不伪造数据**：缺测写作「—」并保留 `quality` 与 `reason`（PSI 不可用、
  采样过期、会话中断/阶段未完成都带原因原样标示）；假设恒标注
  「未经证实」，不因置信度升级为结论；结论回指证据编号（`ev_001`）与时间窗。
- **默认关**：本能力没有后台/自动触发——只有显式执行 `diag-report` 子命令
  才生成报告（与 `mcp-approve` 同款 CLI 模式），不引入任何默认开启的行为，
  也不需要新依赖或新 cargo feature（默认与 `--no-default-features` 构建都覆盖）。

合成敏感数据生成的示例报告见 `docs/diag-report-example.md`；它与实现由
快照测试（`example_report_matches_docs`）锁定，重新生成：
`SM_REGEN_EXAMPLE=1 cargo test -p monitor-app example_report_matches_docs`。

## 指标导出（/metrics）

桌面版运行时会起一个只绑 `127.0.0.1` 的指标端口（默认 9876；`SM_METRICS_PORT` 改端口，
`SM_METRICS_DISABLED=1` 关闭）：

- `/metrics`：Prometheus 文本（`system_monitor_*`，固定指标集 + `host` 标签，基数有界）；
- `/metrics.json`：兼容 JSON。

**能力不支持时的行为（对齐证据契约）**：温度 / 功耗 / GPU 频率读不到时，
Prometheus **不输出该序列**（改由 `system_monitor_metric_available{metric="temperature_celsius"}`
标 `0`），JSON 输出 `null` 并列入 `unsupported` 数组——**不把「采不到」报成 0**，
消费方可以据此区分「没有这个能力」与「读数为 0」。

## 容器 / Pod 观测

`container_list` 从本机 cgroup v2 解析容器，不依赖运行时 SDK：

- **身份**：运行时（docker / containerd / crio / podman）、容器 id 与名字、
  Kubernetes Pod UID 与 QoS；
- **资源**：CPU 时间、内存、PIDs、IO 字节，以及 CPU / 内存 / PIDs 配额；
- **命名空间**：mnt / pid / net / uts / ipc / cgroup / user 的 inode 与是否与宿主共享；
- **启动时间**：由容器内最早进程的 starttime 推算；
- **证据**：按 Evidence Contract 产出 `container.*` 证据，容器级
  `resource_id`（如 `res_docker_6ee6e90999ad`）便于按容器归因。

**能力不支持时的行为**：镜像、容器名、K8s 命名空间需要运行时元数据（docker inspect /
CRI），本仓拿不到 ⇒ 标 `quality=unsupported` + 原因，**不返回占位值**；
命名空间 inode 读不到（需同 user namespace 权限或 CAP_SYS_PTRACE）时同样标
`unsupported` + 原因，**不会被读成「容器没有命名空间」**；
容器处于 cgroup 命名空间内时看不到宿主其它容器，会显式说明原因，而不是回答
「没有容器」。详见 `docs/superpowers/specs/2026-12-12-container-observation-design.md`。

## 探针与 eBPF 契约（与 manage-agent 对齐）

- **能力口径**：eBPF 能力按特性位逐项探测，不再用「内核 ≥ 5.8」整体放行或整体拒绝；
  必需特性（`bpf(2)` / `tracepoint` / `kprobe`）全绿才算可用，不可用项一律
  `quality=unsupported` + 原因。
- **事件契约**：BPF 事件线格式 `bpf-event/v1`，共享 kind 命名表
  `sched.runqlat` / `blockio.latency` / `net.tcp_retrans` / `memory.oom`；
  机器可读契约见 `docs/superpowers/specs/2026-12-12-bpf-event-schema.json`。
- **跨语言一致性**：黄金向量 `2026-12-12-bpf-event-vectors.json` 由 Rust
  （`crates/monitor-core/tests/bpf_schema_vectors.rs`）与 Go
  （`interop/bpf-schema-go/`，CI job `interop-go`）同跑，错误码一致才算契约没漂移。
- **探针所有权**：同机部署 manage-agent 与 system-monitor 时的所有权、互斥租约与
  资源预算见 `docs/probe-ownership.md`。
- **真实 BPF 加载（可选 `ebpf` feature，默认关闭）**：`system-monitor ebpf-runqlat
  [--secs N]` 按需挂载 `sched_wakeup` / `sched_switch` tracepoint，产出
  `sched.runqlat`（`bpf-event/v1`：value = p99 估计 + artifact_ref 完整直方图）；
  能力位 / 租约 / 预算不满足时报 `state=unsupported` + 原因，不伪造读数。
  构建需要 clang；设计记录见
  `docs/superpowers/specs/2026-12-13-ebpf-runqlat-design.md`。

## CI 产物（GitHub Actions）

`.github/workflows/build.yml` 在 push / PR / 手动触发时跑 clippy 与测试，并产出三份构建：

| 产物 | 内容 |
| --- | --- |
| `system-monitor-linux-x86_64-gui` | 桌面版（含 TUI，`--tui` 切换） |
| `system-monitor-linux-x86_64-tui` | 纯 TUI，不链接图形库 |
| `system-monitor-linux-aarch64-tui` | 树莓派 / ARM64 服务器用的纯 TUI（交叉编译） |

打 `v*` 标签时自动创建 GitHub Release 并附上三份压缩包与 sha256。

## 可选：特权探针 helper

探针需要读写 tracefs，由独立的 root systemd 服务承担：

```bash
cargo build --release --bin probe-helper
sudo scripts/install-probe-helper.sh     # 安装并启动 system-monitor-probe.service
sudo scripts/uninstall-probe-helper.sh   # 卸载
```

远端探针：在目标机的仓库里执行同一安装脚本；GUI/MCP 通过 `ssh <host>` 调用 helper 的
`--one-shot` 代理（命令走 stdin/参数，不开放 TCP 端口），无需在远端额外部署服务端监听。

目标机没有 Rust 工具链时，可交叉编译 x86_64 静态 helper（musl + 自带 rust-lld）：

```bash
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(find "$(rustc --print sysroot)" -name rust-lld | head -1)" \
  RUSTFLAGS="-C link-self-contained=yes" \
  cargo build --release --target x86_64-unknown-linux-musl \
  --bin probe-helper --no-default-features --features probe-helper
```

复制到目标机 `/usr/local/libexec/system-monitor/probe-helper`，用同一 systemd unit 启动即可。

## 配置

| 文件 | 内容 |
| --- | --- |
| `~/.config/system-monitor/config.conf` | 排序、刷新间隔、表格视图、告警阈值、大盘展开状态、进程列、图表时间窗 |
| `~/.config/system-monitor/platform.conf` | 平台采集档案覆盖 |
| `~/.config/system-monitor/hosts.conf` | 远程主机列表（每行一个 SSH 目标） |

## 测试

```bash
cargo test                                    # 桌面版（含 GUI 模块）
cargo test --no-default-features --bin system-monitor   # 纯 TUI 版
cd interop/bpf-schema-go && go test ./...      # BPF 事件契约跨语言一致性（#43）
```

## 设计文档

`docs/superpowers/specs/` 按版本记录了设计与演进：

- `2026-11-10-cpu-manager-design.md` — v1 基础监控与调控
- `2026-11-11-cpu-manager-v2-design.md` — 内存监控与历史曲线
- `2026-11-11-cpu-manager-v3-design.md` — 能效 / 供电与平台档案
- `2026-11-12-scheduler-center-design.md` — v4 调度中心、探针与远程主机
- `2026-12-12-evidence-contract-design.md` — 证据契约（#39）
- `2026-12-12-contract-alignment-design.md` — 契约对齐与指标面不变量
- `2026-12-12-probe-contract-alignment-design.md` — 探针契约对齐（#43）
- `2026-12-12-container-observation-design.md` — 容器 / Pod 关联观测（#42）

## 许可证与安全

- 许可证：[MIT](LICENSE)。
- 安全问题请勿公开提 issue，参见 [SECURITY.md](SECURITY.md) 的私下报告渠道与响应时限。
- MCP 服务默认只读；写操作需 `--mcp-policy=confirm|trusted`，L3 动作需一次性审批凭证（`system-monitor mcp-approve`）。全部写操作（含被拒绝的）记录于 `~/.local/share/system-monitor/mcp-audit.jsonl`。
- 发布产物附 sha256 校验和；CI 通过 `cargo-audit`（RUSTSEC 漏洞）与 `cargo-deny`（许可证/重复依赖）门禁。
