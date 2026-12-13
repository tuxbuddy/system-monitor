# ebpf feature：Aya 真实 BPF 加载与按需 sched.runqlat（issue #53）

日期：2026-12-13 ｜ 状态：已实现（feature 默认关闭）

## 1. 背景与目标

本仓 eBPF 面此前只有**能力探测**（`ebpf::detect` 特性位）与 **tracefs 实验路径**
（root probe-helper 挂 kprobe/uprobe/syscall 计数）；`docs/probe-ownership.md` §4 一直
标注「不实现 BPF 程序加载（`ebpf` feature 后续演进）」。issue #53 把这条演进线落地：

- `ebpf` feature（默认关）下经 **Aya** 加载真实 BPF 程序；
- 首个探针 `sched.runqlat`（tracepoint + ringbuf），产出严格走 `bpf-event/v1`；
- 挂载前过能力位与 `probe.lease` 租约，资源预算走 §3 的三个环境变量；
- 默认不常驻：一次调用 = 一个限时窗口，出作用域即卸载。

## 2. 关键决策

### 2.1 路线：C 源码 + 构建期 clang + Aya 0.14（spike 实证）

- **许可证**：aya 0.14/0.15/0.16 均为 `MIT OR Apache-2.0`（crates.io 核对），
  在 deny.toml 白名单内，无 GPL 问题；
- **工具链**：aya 0.15+ 的 MSRV 是 rustc 1.98（尚未发布），本仓 CI/容器是 1.97 ⇒
  **钉 `aya = "=0.14.0"`**（MSRV 1.87）；
- **BPF 源码用 C 而非 aya-ebpf**：避免 bpfel target + bpf-linker 的额外工具链；
  clang（`-target bpf -O2 -g`）在发行版里普遍可得，**零头文件**写法
  （只用稳定 UAPI 常量）规避 `-target bpf` 的 asm/types.h 交叉包含问题；
- **spike 实证**（本机 privileged 容器，内核 7.0.14-linuxkit，BTF 可用）：
  clang 编译 → `Ebpf::load` → `TracePoint::load/attach` → ringbuf/map 读取 →
  800ms 窗口读到 10972 次真实 sched_switch 事件（aya0.14 API 要点：
  attach 需 `load()` 后 `attach("sched", "sched_switch")`，`Array<&mut MapData, V>`、
  `RingBuf::next()`、`take_map`）。

### 2.2 探针设计（bpf/runqlat.c）

- `sched_wakeup`：`bpf_ktime_get_ns` 记 `wake_ts[pid]`（hash，16384 槽）；
- `sched_switch`：next 任务命中 `wake_ts` ⇒ delta = now − wake_ts，> 60s 视为
  残留/异常直接丢弃，否则 `bpf_ringbuf_reserve/submit` 发 32B 事件；ringbuf 满时
  `dropped` 计数器自增（内核侧丢弃必须可见，不静默）；
- tracepoint 上下文按 **TRACE_EVENT ABI 固定偏移**（sched_wakeup 的 target_pid@24、
  sched_switch 的 next_pid@56；字段布局长期稳定）——64 位平台假设，不做 CO-RE；
  正向验证用真实窗口的 delta 分布兜底（p99 合理性），后续如需 32 位/跨版本再引 BTF；
- map：`wake_ts`(hash) / `events`(ringbuf 64KiB) / `dropped`(array)——
  BTF 风格 `SEC(".maps")`，Aya 原生解析。

### 2.3 用户态（src/ebpfprog.rs + loader.rs）

- **纯逻辑常编译**（分桶 / p99 / 预算 / 租约 / 能力位门禁）⇒ CI feature-off
  也能跑它的单测；`loader` 子模块仅 feature 编译；
- 分桶：桶 i 覆盖 [2^i, 2^(i+1)-1] ns（63 桶，`le_i = 2^(i+1)-1`），
  p99 = 累计 99% 首桶的**桶上界**（估计口径写在产物里）；
- **x-histogram-batch 口径**（#47）：事件 `value = p99`，完整直方图写
  `artifact_ref` 指向的 JSON（buckets/count/observed/sample_rate/dropped/
  out_of_range/budget_hit/kernel）；
- 事件写完即用 `probeschema::validate_event` 自校验，不过校验算 Internal；
- 预算（§3）：`SM_EBPF_MAX_SECS` 超限 ⇒ unsupported；`SM_EBPF_MAX_ENTRIES` ⇒
  累计条目上限提前收窗（budget_hit 如实标注）；`SM_EBPF_MAX_SAMPLE_RATE` ⇒
  用户态每 N 取 1（均匀采样不改 p99，计数在产物中带 rate 注记）；
- 门禁顺序（#61 起）：**预算**（纯本地、可确定性断言，e2e/单测不依赖环境能力位）
  → 能力位（bpf_syscall/tracepoint/ringbuf，ringbuf ⇒ 内核 ≥5.8，v1 不做 perfbuf 降级）
  → 租约（sched 相关四种写法查同一 `conflict`，fail closed）→ 采集。

### 2.4 接入面与构建

- CLI：`system-monitor ebpf-runqlat [--secs N]`，单行 JSON
  `state = ok | unsupported | error`（unsupported 退出码 0 = 合法结论；error = 1）；
- **不新增 MCP 工具**（避免三处同步面扩张）；MCP 接入另立后续单；
- build.rs 仅在 `CARGO_FEATURE_EBPF` 时调 clang，缺 clang 给出可操作的报错；
- CI：contract-e2e job 改为 **feature-on 构建**（容器装 clang），契约脚本第 10 段
  在无 tracefs 容器里断言 unsupported + reason —— 默认 feature 的 test/build 矩阵
  不受影响（feature-off 零新依赖）。

## 3. 边界与后续

- 仅 64 位；tracepoint 固定偏移不做 CO-RE；v1 只支持 ringbuf（内核 ≥5.8），
  perfbuf 降级与 32 位对齐为后续；
- 正向路径（特权环境）证据见 issue #53 验收评论；
- MCP 工具面接入已由 issue #61 落地（`ebpf_runqlat`，L2 定级与 probe_attach 同级，
  unsupported 走 Ok + state 字段）；更多探针（blockio.latency 等）仍为后续。
