# eBPF 诊断实验（#27）

## 前提与边界

- eBPF 是**实验特性**,不替代现有 tracefs 路径;默认构建**不引入** eBPF 依赖。
- 能力不满足时明确报 `unsupported`（MCP `ebpf_doctor` 工具），绝不伪造数据。
- 权限模型与 probe-helper 一致：特权操作在独立 root 服务完成。

## 能力矩阵（`system_monitor ebpf_doctor` / MCP `ebpf_doctor`）

**逐特性位探测**（#43）：不再用「内核 ≥ 5.8」整体放行或整体拒绝；每个特性位单独
给结论与探测依据，不可用时按证据契约输出 `quality=unsupported` + `reason`。

| 特性位 | 判定依据 | 必需 | 不满足时 |
| --- | --- | --- | --- |
| bpf_syscall | bpf(2) 可达（ENOSYS 判不可用，EPERM/EINVAL 视为可达） | 是 | 报告被禁，unsupported + 原因 |
| tracepoint | tracefs 已挂载且 available_events 含 sched:sched_switch | 是 | 实验路径不可用，unsupported + 原因 |
| kprobe | tracefs 下 kprobe_events 存在 | 是 | 报告缺失，unsupported + 原因 |
| btf_core | /sys/kernel/btf/vmlinux 存在 | 否 | CO-RE 不可用，unsupported + 原因 |
| ringbuf | 内核 ≥ 5.8（上游引入版本） | 否 | 回退 perf buffer，unsupported + 原因 |
| perfbuf | 内核 ≥ 4.18 且 /sys/kernel/perf_event_paranoid 存在 | 否 | 报告缺失，unsupported + 原因 |
| fentry | BTF 可用且内核 ≥ 5.5 | 否 | 报告不可用，unsupported + 原因 |

必需特性全绿才判 `supported`；版本号只作为「该特性的上游引入版本」参与判定。

## 共享事件契约（#43，与 manage-agent 的 ebpf-sensor 同一份）

- 线格式：`bpf-event/v1`，机器可读契约
  `docs/superpowers/specs/2026-12-12-bpf-event-schema.json`；
- kind 命名表：`sched.runqlat`（nanoseconds）、`blockio.latency`（microseconds）、
  `net.tcp_retrans`（count）、`memory.oom`（count）；
- 直方图桶定义共享：`le` 严格升序、`count` 累计且不回退；
- 黄金向量 `2026-12-12-bpf-event-vectors.json` 由 Rust 与 Go 两侧同跑
  （`interop/bpf-schema-go/`），错误码一致才算契约没漂移；
- 探针所有权与共存规则见 `docs/probe-ownership.md`。

## 探针家族（P1，issue #61）

`ebpf` feature（默认关闭）下的探针由 **kind 注册表**（`crates/monitor-linux/src/ebpfprog/registry.rs`）
驱动，CLI / MCP / 资源页三面同源：

| kind | 承载 | 挂载点 | 说明 |
| --- | --- | --- | --- |
| `sched.runqlat` | 延迟类（直方图 + p99） | sched_wakeup + sched_switch | 运行队列等待延迟 |
| `blockio.latency` | 延迟类 | block_rq_issue + block_rq_complete | **rq 指针配对**（见下） |
| `blockio.error` | 计数类（top-N） | block_bio_complete | 块设备 I/O 错误（坏盘预警，manage-agent#44 同表） |
| `memory.oom` | 计数类（top-N） | oom:oom_mark_init / oom:mark_victim | OOM 触发次数（事件名跨内核候选） |
| `sched.wakeup_latency` | 延迟类 | sched_waking + sched_switch | 唤醒→上核延迟（与 runqlat 的 wakeup→switch 区分） |
| `vfs.read/write/open/fsync` | 延迟类 | sys_enter_* + sys_exit_* | 系统调用延迟（按 tid 配对；**不记完整路径**，只按任务名聚合） |
| `memory.direct_reclaim` | 延迟类 | vmscan:mm_vmscan_direct_reclaim_begin/_end | 直接回收耗时（begin/end 按 pid 配对） |
| `memory.major_fault` | 计数类（内核计数） | —（无 BPF 事件） | **内核没有区分 major/minor 的 tracepoint**（实测无 `exceptions:` 组）⇒ 走 `/proc/vmstat` 的 `pgmajfault` 权威计数增量，产出标注 `source=kernel-vmstat`，不伪装成 BPF 观测 |
| `net.tcp_retrans` | 计数类 | tcp:tcp_retransmit_skb | TCP 重传段（对账：`/proc/net/snmp` 的 `Tcp: RetransSegs` 增量） |
| `net.skb_drop` | 计数类 | skb:kfree_skb | 协议栈丢包（按 `skb_drop_reason` 归类；老内核无 reason 字段 ⇒ 降级，不伪造原因名） |
| `sched.migrations` | 计数类 | sched:sched_migrate_task | 任务跨 CPU 迁移次数 |
| `irq.hardirq` | 延迟类 | irq:irq_handler_entry/_exit | 硬中断耗时；**配对键 = (CPU, irq 号)** ⇒ 同 IRQ 跨 CPU 并发不串扰、同 CPU 不同 IRQ 嵌套不串扰（manage-agent#48 的正确性要求） |
| `irq.softirq` | 延迟类 | irq:softirq_entry/_exit | 软中断耗时；**配对键 = (CPU, vec)**（对账：`/proc/softirqs` 增量） |
| `sched.offcpu` | Off-CPU 阻塞类（直方图 + 等待类 + 阻塞栈） | sched:sched_switch | Off-CPU 阻塞时长；`prev_state != 0` 才计（被抢占归 runqlat），等待类分级与内核阻塞栈见下（system-monitor#74，语义对齐 manage-agent#16） |

- **`sched.offcpu` 走探针本地记录通道**：产出 `histogram` / `wait_ns` / `wait_count` /
  `top` / `stacks`（`channel: probe-local`），**不产出 `bpf-event/v1` 事件**——共享契约
  尚无 offcpu kind，manage-agent 的 offcpu 同样只发 `offcpu.stats` / `offcpu.top` /
  `offcpu.stacks` 本地记录（其包注释「输出边界」）；要加 kind 必须走两侧契约轮
  （schema / vectors / `EVENT_KINDS` / `schema.go` 并同步 manage-agent、manage-service）。
- **等待类口径两仓一致**：分级表与 `prev_state` 判定顺序写在
  `docs/superpowers/specs/2026-12-15-offcpu-wait-class.json`，Rust
  （`monitor_core::waitclass`）与 Go（`interop/bpf-schema-go/waitclass.go`）跑同一份
  cases；manage-agent 侧权威实现与同口径单测见该文件 `mirror` 段。
  诚实边界：`prev_state` 层级**分不出「锁等待 vs 磁盘 IO」**，也不识别具体锁，
  direct-reclaim 归因需与 reclaim 探针同窗口对照，本层绝不臆造等待原因。
- **阈值以下的快速切换零事件量**：默认 10ms（`SM_EBPF_OFFCPU_THRESHOLD_MS`）以下的
  切换只进 `wait_ns`/`wait_count`，不进直方图 / Top-K / 阻塞栈；栈图不可用时
  自动降级无栈变体（`stack_quality=unsupported` + 原因，不伪造栈内容）。

- **blockio 配对键 = request 指针（rq）**，禁用 (dev, sector)：并发同扇区 / 拆分合并 /
  部分完成都会让 (dev,sector) 错配（manage-agent#46 的 P0 正确性问题）。
  该内核若无 `rq` 字段 ⇒ **unsupported + 原因**，不产出读数。
- **字段偏移不硬编码**：tracepoint 布局随内核变化 ⇒ 用户态解析 tracefs `format` 后经
  `offsets` map 下发，C 侧用 `bpf_probe_read_kernel` 按偏移读取。
- **计数类**产出：`value` = 窗口总计数，完整 top-N 明细走 `artifact_ref`。
- **真机校验**：`scripts/verify-ebpf-kernel.sh`（特权容器 + tracefs，CI job `ebpf-kernel`）。

## 资源上限（可配置）

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| SM_EBPF_MAX_ENTRIES | 16384 | 每场景 map 条目上限 |
| SM_EBPF_MAX_SECS | 300 | 单会话最长秒数 |
| SM_EBPF_SAMPLE_RATE | 1 | 每 N 次事件采样 1 条 |
| SM_EBPF_OFFCPU_THRESHOLD_MS | 10 | offcpu 计入阈值（毫秒）：低于它的快速切换不进直方图 / Top-K / 阻塞栈 |

## 三个首批场景的可复现实验

当前实现走 **tracefs 路径**（probe-helper 协议已就绪，输出结构化事件可作诊断
会话的 Evidence）；eBPF 版本（aya，feature `ebpf`）为后续演进,输出同构。

### 1. 调度延迟（sched_delay）

```bash
# tracefs 路径：sched_switch tracepoint 采样
sudo scripts/install-probe-helper.sh
# 挂载 tracepoint:sched_switch 观测 prev_comm 的运行队列等待
# （MCP: probe_attach kind=syscall/kprobe 亦可;此处为事件计数验证）
cat /sys/kernel/tracing/events/sched/sched_switch/enable  # 确认可写
# 采集 60s,对比 psi.cpu.some avg10(应同向)
```

### 2. 块 I/O 延迟（block_io_latency）

```bash
# block_rq_issue / block_rq_complete kprobe 配对
grep block_rq /sys/kernel/tracing/available_events
# issue 与 complete 时间差 = 延迟;tracefs 路径用 timestamp 字段做对账
```

### 3. TCP 重传（tcp_retrans）

```bash
# tcp_retransmit_skb tracepoint 计数
nstat -az TcpRetransSegs   # /proc/net/snmp 交叉验证
# 实验会话内两次读数差 = 会话期重传数;与 tracepoint 计数对账
```

## eBPF 版本演进约定

- feature `ebpf`（默认关）；独立子命令加载,不进常驻进程。
- map/直方图上限沿用 ResourceLimits;加载失败降级 tracefs 并在输出中标注 `fallback: tracefs`。
