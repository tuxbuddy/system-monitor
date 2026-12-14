# 探针所有权与共存（#43）

同机部署 manage-agent（Go 侧 ebpf-sensor）与 system-monitor（Rust 侧 eBPF 实验 +
tracefs probe-helper）时的口径。**这是两侧的约定，不是单方面实现**：本仓只落地
「能力判定口径」「事件与证据格式」「本仓侧的行为」，租约服务与 BPF 程序加载由
宿主侧承担（见文末边界）。

## 1. 为什么需要这份规则

两侧都可能挂 sched/sched_switch、block I/O、kprobe。若没有约定，会同时出现：

- 重复 attach：同一 tracepoint 被两个进程挂载，事件重复且开销翻倍；
- 能力判定不一致：一侧说「支持 CO-RE」，另一侧说「不支持」，AI 侧无法归因；
- 事件格式不互通：同一类延迟在两侧是两种 kind 与两种单位，下游没法聚合；
- 资源超卖：map / ringbuf / 采样日志各占一份，节点内存被吃满。

## 2. 结论

### 2.1 常驻探针所有权归宿主

- **常驻**内核探针（长期 attach 的 tracepoint / CO-RE 程序）由 manage-agent 统一持有，
  它是节点级组件，负责 map/ringbuf 预算与生命周期。
- system-monitor **默认不常驻 attach**：它以「按需诊断 + 限时窗口」方式使用，
  诊断结论引用宿主产出的事件（artifact_ref 指回共享产物目录）。
- 需要 system-monitor 独占挂载时（例如节点上没有 manage-agent），由本仓的
  tracefs probe-helper 承担，且挂载目标由用户显式指定（kprobe/uprobe/syscall）。

### 2.2 互斥与租约

- 同一符号/事件被两侧同时需要时，由**宿主侧的本地租约**保证互斥；
  租约文件约定在 `/run/system-monitor-probe/probe.lease`。
- 本仓读到租约被占用时，明确返回 `quality=unsupported` + `reason`
  （说明被谁占用），**不静默降级、不假装采到了**。
- ✅ **读取端已实现**（issue #50）：`crates/monitor-linux/src/probelease.rs`
  - 状态机 `free`（无文件）/ `held`（未过期且持有者 pid 存活）/ `expired`（已过期）/
    `stale`（持有者进程已退出）/ `invalid`（不可解析、缺必填字段或读取失败）；
  - **fail closed**：`held`（租约未列出探针范围，或目标符号在占用列表内）与
    `invalid` 一律拦截挂载；`expired` / `stale` 不拦截但如实标注状态，不报成「从未存在」；
  - `probe_attach`（本机）在触碰既有活动探针**之前**先判租约，冲突即拒；
    `ebpf_doctor` payload 返回 `probe_lease` 状态块（不进 evidence，
    保持 `capability.ebpf.*` 口径）；
  - 路径 `/run/system-monitor-probe/probe.lease`，可用 `SM_PROBE_LEASE` 覆盖
    （单测与容器 e2e）；
  - **远端同样判租约**（issue #55）：helper 新增 `lease` 命令，在目标机上读它
    自己的租约文件并回状态块（pid 存活判定也发生在目标机），`probe_attach` 远端
    路径先查再挂，与本机共用同一 `classify` / `conflict`，不写第二套口径；
    只有查询失败（如旧版 helper 无此命令）才如实标
    `probe_lease: {state: "not_checked", reason}` 并继续挂载。
- ⚠️ **写入端**（租约服务：原子创建 / 续约 / 释放）仍归宿主侧
  （manage-agent#6 / #9 / #20）；两侧真实联调待写入端落地后进行。

### 2.3 能力判定口径统一（特性位探测）

不再用「内核 ≥ 5.8」整体放行/拒绝，而是逐特性位探测；两侧在相同内核上必须给出
一致结论，不支持时都输出 `quality=unsupported` + `reason`。

| 特性位 | 判定依据 | 首批实验是否必需 |
| --- | --- | --- |
| `bpf_syscall` | `bpf(2)` 可达（ENOSYS 判为不可用，EPERM/EINVAL 视为可达） | 必需 |
| `tracepoint` | tracefs 已挂载且 `available_events` 含 `sched:sched_switch` | 必需 |
| `kprobe` | tracefs 下 `kprobe_events` 存在 | 必需 |
| `btf_core` | `/sys/kernel/btf/vmlinux` 存在 | 可选（CO-RE 前提） |
| `ringbuf` | 内核 ≥ 5.8（ring buffer 上游引入版本） | 可选 |
| `perfbuf` | 内核 ≥ 4.18 且 `perf_event_paranoid` 存在 | 可选 |
| `fentry` | BTF 可用且内核 ≥ 5.5 | 可选 |

- 本仓实现：`crates/monitor-linux/src/ebpf.rs` 的 `detect()`。
- MCP `ebpf_doctor` 直接输出这些特性位，并按证据契约给出
  `capability.ebpf.<特性>` 记录（可用=valid，不可用=unsupported+原因）。
- 对端：manage-agent 的 ebpf-sensor 必须用**同一张表**判定（manage-agent#1）。

### 2.4 事件与证据格式统一

- 线格式：`bpf-event/v1`（机器可读契约
  `docs/superpowers/specs/2026-12-12-bpf-event-schema.json`）。
- kind 命名表（两侧同一份）：`sched.runqlat`（nanoseconds）、
  `blockio.latency`（microseconds）、`net.tcp_retrans`（count）、
  `memory.oom`（count）。
- **P1 已实现 kind**（本仓侧，issue #61）：`sched.runqlat`、`blockio.latency`、
  `blockio.error`、`memory.oom`——清单以
  `monitor_linux::ebpfprog::registry::SPECS` 为**单一真相**，CLI / MCP / 资源页三面同源；
  本仓的 blockio 用 **rq 指针配对**（禁用 (dev,sector)，见 manage-agent#46），
  该内核无 `rq` 字段时按 unsupported 降级，**不产出可能错配的读数**。
- **唯一例外：`sched.offcpu`（issue #74）走探针本地记录通道**——`bpf-event/v1`
  尚无 offcpu kind，manage-agent 的 offcpu 同样只发 `offcpu.stats` / `offcpu.top` /
  `offcpu.stacks` 本地记录（其包注释「输出边界」）。本探针产出
  `histogram` / `wait_ns` / `wait_count` / `top` / `stacks` 并显式带
  `channel: probe-local`，**不伪造契约事件**；日后若要加 kind，必须走
  `#19` 四文件轮（schema / vectors / `EVENT_KINDS` / `schema.go`）并同步两侧。
- **等待类（wait_class）两仓同口径**：命名表、`prev_state` 位与判定顺序、
  对照 cases 固化在 `docs/superpowers/specs/2026-12-15-offcpu-wait-class.json`
  （Rust `monitor_core::waitclass` 与 Go `interop/bpf-schema-go/waitclass.go` 同跑；
  manage-agent 侧镜像路径见该文件 `mirror` 段）。
- 直方图桶定义共享：`buckets[]` 的 `le` 严格升序、`count` 为累计值且不回退。
- **直方图批次承载方式（manage-agent#19 第 3 条的书面结论）**：延迟类批次以
  「单值代表 + 产物引用」承载 —— `value` = 代表分位（**p99**，桶上界近似，保守不夸大），
  完整直方图（`buckets`）走 `artifact_ref` 指向的文件；**不把 buckets 内联进 value**
  （Evidence Contract 规定 `quality=valid` 必须带 `value`，内联会逼出「有直方图就没
  value」的特例）。两侧的**批次构造器**必须同口径：Rust
  `probeschema::histogram_to_event` 与 Go `HistogramBatchEvent` 算出同一个 `value`，
  黄金向量 `histogram_batches` 段即该一致性样本。
- `source` 区分产出方：`manage-agent/ebpf-sensor` 与 `system-monitor`；
  它与 `resource_id` 一样是**可选身份字段**——不参与校验（错误码仍是 13 + 6 个），
  产出侧构造器负责填（manage-agent 的 `bpfevent.NewEvent`），消费侧转证据时优先用
  事件里的（Rust 的 `probeschema::event_to_evidence`）。
- `resource_id` 同一口径：控制面下发规范 ID 时直接用；本机场景用派生口径
  `res_<sanitized_host>`（本机为 `res_local`）。
- `artifact_ref` 指回共享产物（原始事件文件 / 直方图 / 火焰图），
  本仓不强制格式，建议 `artifact_<kind>_<seq>`。

### 2.5 跨语言一致性如何保证

- 黄金向量：`docs/superpowers/specs/2026-12-12-bpf-event-vectors.json`。
- Rust 侧：`crates/monitor-core/tests/bpf_schema_vectors.rs`。
- Go 侧参考实现：`interop/bpf-schema-go/`（stdlib 零依赖，CI job `interop-go`）。
- 两侧对同一份向量必须给出一致的通过/拒绝结论与**相同的错误码**
  （错误码定义在 Rust 的 `EventError::code()` 与 Go 的 `Error.Code`）。

## 3. 资源预算

| 项 | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| 每场景 map 条目上限 | `SM_EBPF_MAX_ENTRIES` | 16384 | 单场景 BPF map 上限 |
| 单会话最长秒数 | `SM_EBPF_MAX_SECS` | 300 | 超时自动收尾并回收 attach |
| 事件采样率 | `SM_EBPF_MAX_SAMPLE_RATE` | 1 | 每 N 次事件采 1 条 |

- 同机共存时，宿主侧持有总预算；本仓只申请**自己的场景预算**，不越界占用宿主的
  常驻 map/ringbuf。
- 本仓不实现配额服务，只保证自身上限可配置且默认有界。

## 4. 边界（本仓不做什么）

- 默认不实现 BPF 程序加载（仍是 tracefs 实验路径）；可选 **`ebpf` feature**
  （issue #53，默认关闭）经 Aya 加载真实 BPF 程序：按需 / 限时窗口的
  `sched.runqlat`，挂载前过能力位与 probe.lease，资源预算走 §3，
  产出走 bpf-event/v1（见
  `docs/superpowers/specs/2026-12-13-ebpf-runqlat-design.md`）。
- 不实现租约服务、不做宿主调度、不做 CRI 元数据注入。
- 不代替 manage-agent 产出常驻探针事件；本仓只消费/校验共享格式。

## 5. 未验证项（诚实标注）

- 租约互斥：读取端已实现（issue #50，Rust 单测 + `verify-evidence-contract.py`
  租约段容器 e2e 覆盖 free / held 拦截 / 未冲突放行 / expired / invalid fail closed /
  stale 六种路径）；**与 manage-agent 写入端的联调未做**（写入端未落地，manage-agent#20）。
- Go 侧真实 ebpf-sensor 尚未落地（manage-agent#1）；当前只有本仓的 Go 参考实现与
  黄金向量作为一致性基线。
- 探针字段语义（rq 缺失场景）：已验证走 unsupported 降级（真机 kernel 7.0.14 的
  `block_rq_issue` 无 rq 字段）；**真实坏盘注入（blockio.error > 0）未实测**，
  列入手工清单（见 `docs/superpowers/specs/2026-12-13-resource-manager-and-ebpf-probes-design.md` §8）。
- 多内核矩阵（4.18 / 4.19 / 5.4 / 5.8+）上的**双侧一致性**尚未实测：
  本仓的 Rust 侧探测已在容器内 Linux 环境跑通，跨内核一致性依赖 manage-agent#1。
