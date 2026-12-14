# 资源管理器页面 + BPF 探针家族（共享表全 kind）设计

日期：2026-12-13 ｜ 状态：已评审通过（方案 A+1）｜ 前置：#50/#52/#53/#55/#56/#61 已落地

## 0. 背景与决策记录

- **需求**（用户原话拆解）：好好测试；好好设计资源管理器页面；好好设计对应的
  Linux eBPF/BPF 探针。
- **已定决策**：
  1. 页面 = **GUI 新增独立视图** `View::Resources`，与现有「调度」页（限额/节流）并存；
  2. 探针 = **共享 `bpf-event/v1` 表全部 kind 在本仓实现**（本档按 16 个设计：
     2026-12-13 扩表 `blockio.error` 后；kind 数随共享表演进，**以实现时表为准**，
     扩表走既有跨仓流程；当前仅 `sched.runqlat` 一个已实现）；
  3. 测试 = 三类全做：真实内核正确性测试方案 + 现有实现的更大测试矩阵 + 页面行为自动化。
- **方案选择**：探针家族框架（A，非逐 kind 复制 B、非原始事件流 C）+ 四段式资源页（1）。

## 1. 总体架构与改动面

| 层 | 改动 |
| --- | --- |
| monitor-linux `bpf/` | `runqlat.c` 迁入 `bpf/probes/<kind>.c`（每 kind 一个 C 模块）+ 共享头 `bpf/common.h`（本仓宏与 helper 声明，**仍零系统头文件**，避免 `-target bpf` 交叉包含问题） |
| monitor-linux `build.rs` | feature 触发时编译 `probes/*.c` 全部产出 `OUT_DIR/<kind>.o`；缺 clang 报可操作错误（已有） |
| monitor-linux `src/ebpfprog/` | 扩展为探针框架：`registry.rs`（kind 注册表）+ 泛化 loader（按 kind 选 ELF/attach 点/解析器）；**复用已验证的纯逻辑**（门禁、log2 分桶、p99、契约自校验） |
| monitor-app | 新增 `View::Resources`；视图模型抽到新模块 **`resources.rs`**（纯逻辑、不依赖 egui 渲染、可单测）——`app.rs` 已 5521 行，页面逻辑不再堆入 |
| apps/monitor CLI | 新增 `ebpf-probe --kind <k> [--secs N]`；`ebpf-runqlat` 保留为 `kind=sched.runqlat` 别名 |
| MCP | 新增 `ebpf_probe {kind, secs}`（L2）；`ebpf_runqlat` 保留为别名；工具数 34→**35**，三处同步（tools()/catalog()/SKILL+README）照旧 |

**不动**：调度页职责、TUI 单页结构、常驻探针（probe-ownership §2.1 归宿主）、共享 kind 表本身。

## 2. 探针家族框架

### 2.1 统一管道

```
门禁（预算 → 能力位 → 租约）→ 按注册表挂载（tracepoint/kprobe，有的 kind 两个挂载点）
→ ringbuf 事件 → 按 kind 解析样本 → 聚合 → bpf-event/v1 自校验 → artifact 落盘
```

- 门禁顺序沿用 #61 定案（预算最先，可确定性断言）；
- 所有失败三态：`unsupported`（能力位/租约/预算/权限/字段缺失，必带 reason）|
  `internal`（加载/挂载失败）| `ok`；**不伪造**不变量贯穿页面与 MCP 同一口径。

### 2.2 kind 注册表

kind → { 单位, 承载类别, C 模块, attach 点集合, 样本解析器 }。未知 kind →
`unsupported + reason`（CLI/MCP/页面同一入口拒绝）。

### 2.3 kind 语义表（按承载分两类，下表为 16 kind 全量）

**延迟类 10 个**——log2 直方图 + p99（沿用 runqlat 口径，value=p99、完整直方图走
artifact_ref，x-histogram-batch）：

| kind | 挂载点 | 配对键 | 单位 | 备注 |
| --- | --- | --- | --- | --- |
| sched.runqlat | sched_wakeup + sched_switch | pid | ns | 已实现（#53），迁入框架 |
| sched.wakeup_latency | sched_waking + sched_switch | pid | ns | 从 waking 起算（与 runqlat 的 wakeup 起算区分，manage-agent#23 口径） |
| blockio.latency | block:block_rq_issue + block:block_rq_complete | **request 指针（rq）** | µs | 见 §3 P0-1 |
| vfs.read / vfs.write | syscalls:sys_enter_{read,write} + sys_exit_* | tid | µs | 只按挂载点/文件系统类型聚合，**不记完整路径**（隐私口径同 manage-agent#21） |
| vfs.open | sys_enter_openat + sys_exit_openat | tid | µs | 同上 |
| vfs.fsync | sys_enter_fsync/fdatasync + sys_exit_* | tid | µs | 同上 |
| memory.direct_reclaim | vmscan:mm_vmscan_direct_reclaim_begin + _end | pid | µs | begin/end 按 pid 配对，防泄漏（同 manage-agent#22 要点） |
| irq.hardirq | irq:irq_handler_entry + irq_handler_exit | **CPU + irq 号（栈式）** | µs | 见 §3 P0-3 |
| irq.softirq | irq:softirq_entry + irq_softirq_exit | **CPU + 类型（栈式）** | µs | 同上 |

**计数类 6 个**——value=窗口总计数 + artifact 按 comm/pid/reason/dev 的 **top-N 明细（N=10，可配）**：

| kind | 挂载点 | 单位 | 备注 |
| --- | --- | --- | --- |
| memory.oom | oom:oom_mark_init | count | 按 comm top-N |
| memory.major_fault | 见 §3 P0-2（以对账为准绳） | count | 对账 /proc/vmstat pgmajfault |
| blockio.error | block:block_bio_complete（error≠0 计数） | count | 坏盘预警（manage-agent#44 同表）；对账用注入档（dm-flakey/scsi_debug 已知错误数）或形状断言 |
| net.tcp_retrans | kprobe tcp_retransmit_skb（或 tcp tracepoint） | count | 对账 /proc/net/netstat |
| net.skb_drop | skb:kfree_skb | count | ≥5.17 读 reason 枚举；老内核降级调用点符号化并标注（manage-agent#22 同口径） |
| sched.migrations | sched:sched_migrate_task | count | 按 comm/pid top-N |

## 3. 三个 P0 语义避坑（manage-agent #46/#47/#48 正踩的坑）

1. **blockio 配对键 = request 指针（rq），绝不用 (dev, sector)**——并发同扇区、
   拆分合并、部分完成都会错配。**字段级能力探测**：读 tracefs
   `events/block/block_rq_*/format` 确认 rq 字段存在；老内核无该字段 →
   `unsupported + reason` 降级，**绝不产出错数据**。
2. **major_fault 语义**：不把普通用户态缺页等价 major（x86 错误码不足以区分）。
   实现期以**对账测试为准绳**选配对源（候选：filemap_fault 类路径计数 vs
   `/proc/vmstat pgmajfault` 增量严格对账）；真机对不上 → 该 kind 降级
   `unsupported + reason`（语义无法严格对齐时如实报告；同类问题见 manage-agent#47）。
3. **irq 按 CPU 维度栈式配对**：entry/exit 在同一 CPU 上按类别维护深度栈，
   嵌套/并发不串扰、不丢不重；与 `/proc/interrupts`、`/proc/softirqs` 增量对账。

> 本仓按**修正后语义**实现，并把对账断言写进正确性套件——不等 manage-agent 修，
> 也不复制他们的 bug；同一张 kind 表两边各自实现，语义以本设计 + 黄金向量为准。

## 4. 资源管理器页面（View::Resources，四段式）

1. **压力总览条**：PSI（cpu/memory/io 的 some/full）+ 负载 + 瓶颈提示
   （哪个资源 some 最高）。数据来自现有 `psi_status` 采集，无新增常驻采样。
2. **归因表**（三 Tab）：
   - **进程**：CPU 降序（P1 口径；MEM/IO 排序与筛选、双击下钻详情**沿用监控页**，
     资源页只做只读归因，不重复实现交互）；
   - **调度分组**：pids、cpu.max、实际用量与节流比（`CgStats`），可跳调度页改限额；
   - **容器**：runtime、container_id、pod_uid、cpu/mem/io 与 limits
     （`ContainerInfo` 字段现成，#56 已验真实 K8s 布局）。
3. **深度信号面板**：15 kind 按域分五组 chips（调度/存储/内存/网络/中断）→
   选中 + 窗口时长（1/3/5/10s）→ **后台 worker 线程跑窗口**（与现有 2 秒采样线程
   同模式，UI 不阻塞）→ 结果区：延迟类画桶直方图 + p99 标线；计数类显示总数 + top-N 表；
   `unsupported` 显示 reason 与处置提示（需 root / 能力位缺失 / 被租约占用并给占用者）。
   **权限口径**：GUI 非 root attach 失败 → 如实 `unsupported + reason` +
   「sudo system-monitor ebpf-probe ...」提示；v1 不引 pkexec 提权，不伪造。
4. **容器资源占比**：本机 CPU/内存按容器占比条（top 容器），与容器 Tab（明细）互补。

**下钻数据流**：页面只消费现有采集（Usage / 分组 / container_list / PSI）+ 新探针
窗口结果；不引入新的常驻数据源。

## 5. 对外面与契约

- MCP `ebpf_probe {kind, secs}`：L2（与 probe_attach 同级）；`Ok + state` 承载
  unsupported；`ebpf_runqlat` 保留为 `kind=sched.runqlat` 别名（不破坏 #61 交付面）。
- CLI `ebpf-probe --kind <k> [--secs N]`；输出单行 JSON（同 CLI 三态）。
- 黄金向量按 kind 分批扩展（每 kind 至少一正一反），Rust + Go 双侧同跑不变。
- `verify-evidence-contract.py` 新增段：kind 枚举、未知 kind 拒绝、unsupported 口径、
  直方图/计数两类产出形状；三处同步测试把关工具面。

## 6. 测试方案（三类全做）

### 6.1 真实内核正确性（新 `scripts/verify-ebpf-kernel.sh`，特权容器 + tracefs）

- **对账断言**（严格增量相等或同向，按 kind 注释写明口径）：
  major_fault ↔ `/proc/vmstat pgmajfault`；irq.hardirq/softirq ↔
  `/proc/interrupts`、`/proc/softirqs`；blockio ↔ `/proc/diskstats`；
  tcp_retrans ↔ `/proc/net/netstat`；direct_reclaim ↔ vmstat 相关字段（实现期定精确字段）。
- **配对压测**：并发同扇区 dd/fio（blockio）、中断压测（irq）、
  stress-ng/cgroup 内存压力（direct_reclaim、oom）。
- **降级路径**：无 rq 字段 / 无 tracefs / 租约占用 / 预算超限 → 断言
  `unsupported + reason`。

### 6.2 更大测试矩阵

- 五发行版矩阵保留（纯 TUI 测试）；
- 新增 **privileged eBPF CI job**（x86_64 runner 特权容器跑正确性子集）；
- 本机 arm64（Apple Silicon VM 内核 7.0）跑同套 → 双架构覆盖；
- 国产 Linux / 真实 ARM64 机器手工清单列为**发布门槛**（对齐 manage-agent#30 口径）。

### 6.3 页面行为自动化

- 视图模型纯函数化（排序/筛选/直方图→条形映射/unsupported 状态数据）→ 单测；
- MCP 契约 e2e 段（§5）；
- 真机目检清单（真实入口复验，用户既定规则）写进验收。

## 7. 分期

> **2026-12-14 状态：P1 / P2 / P3 三期全部落地**（#66 / #69 / #75）——
> 共享契约表 **16 个 kind 全部实现**，P3 的网络域与中断域带**内核计数对账**
> （tcp_retrans ↔ netstat RetransSegs 严格相等；hardirq ↔ /proc/interrupts；
> softirq ↔ /proc/softirqs），对账段已进 CI `ebpf-kernel` 门禁。

| 期 | 内容 |
| --- | --- |
| P1 骨架 | 探针框架泛化（runqlat 迁入）+ 资源页四段（归因/总览用现有采集即可用）+ 3 个代表 kind（延迟 `blockio.latency` 含 rq 字段降级、计数 `blockio.error`、`memory.oom`）+ 视图模型单测 + 契约段 || P1 骨架 | 探针框架泛化（runqlat 迁入）+ 资源页四段（归因/总览用现有采集即可用）+ 3 个代表 kind（延迟 `blockio.latency` 含 rq 字段降级、计数 `blockio.error`、`memory.oom`）+ 视图模型单测 + 契约段 | ✅ 已交付
| P2 调度+内存域 | wakeup_latency、vfs×4、direct_reclaim、major_fault（含 pgmajfault 对账）+ 对应用例 |
| P3 网络+中断域 | tcp_retrans、skb_drop、migrations、irq×2 + 黄金向量全量 + CI privileged job 全量 |

每期独立可交付：PR → 容器/真机验证 → 合并 → 关单取证（沿用既有闭环）。

## 8. 边界与后续

- 不做火焰图 / On-CPU / Off-CPU（manage-agent#16 归属）；
- 不做远程主机探针窗口（本机 only，同 container_list 口径）；
- 不改共享 kind 表本身（扩表走既有跨仓流程）；
- 与 manage-agent 各自实现同一张 kind 表，语义按本设计 §3 修正版 + 黄金向量；
- TUI 不加资源页（单页结构，GUI 优先；如需后续另立单）。

## 9. 验收标准（总）

- [ ] 共享表全部 kind（当前 16）经框架实现，CLI/MCP/页面三面同口径，未知 kind 拒绝；
- [ ] 三个 P0 语义（rq 配对、major_fault 对账、irq CPU 维度）有真机对账/压测证据，
      达不到即降级 unsupported + reason（有记录）；
- [ ] 资源页四段可用，视图模型单测 + 契约 e2e 段 + 真机目检清单全过；
- [ ] privileged eBPF CI job 上线并在 PR 上自动跑；
- [ ] 三处同步（35 工具）与黄金向量双侧一致全绿。


## 10. P1 取证记录（2026-12-13）

### 10.1 交付范围

| 项 | 状态 |
| --- | --- |
| 探针框架（kind 注册表 + 动态字段偏移 + 多探针构建） | ✅ `crates/monitor-linux/src/ebpfprog/registry.rs` + `bpf/probes/*.c` + `build.rs` |
| P1 三个 kind | ✅ `sched.runqlat`（延迟类，既有）、`blockio.latency`（延迟类，rq 指针配对）、`blockio.error` / `memory.oom`（计数类，top-N） |
| 对外面 | ✅ CLI `ebpf-probe --kind`、MCP `ebpf_probe`（L2，工具数 34→35，三处同步） |
| 资源页 | ✅ GUI `View::Resources`（压力总览 / 归因表三 Tab / 深度信号面板 / 容器占比），模型抽 `resources.rs` 可单测 |
| 测试 | ✅ 契约 e2e 新增 11 项探针家族断言；`scripts/verify-ebpf-kernel.sh` + CI job `ebpf-kernel`（特权容器） |

### 10.2 本机验证证据（rust:1.97-bookworm 容器，内核 7.0.14-linuxkit）

- feature-off：`cargo test --workspace --no-default-features` → **15 个测试套件全绿**；
- feature-on：构建 + 测试 + clippy（两档）**全绿**，clippy 零告警；
- 契约 e2e：**命名空间视图 / 宿主 cgroup 视图两档全过**（含探针家族 11 项新断言）；
- **真机校验脚本 6/6 PASS**：
  - `sched.runqlat` 产出 ok 且窗口内有事件（真实 sched_switch 事件）；
  - `blockio.latency` → **本机内核 `block_rq_issue` 无 `rq` 字段 ⇒ unsupported + 原因**（fail-closed 预期行为；rq 正向路径需带该字段的内核，见 §8 手工清单）；
  - `blockio.error` / `memory.oom` 产出 ok（计数 0 = 无坏盘 / 无 OOM，事件形状正确）。

### 10.3 执行期抓出并修掉的问题（真实内核/编译期暴露）

1. **requires 判定缺陷**：配对键分散在两个事件（runqlat 的 `pid` 在 wakeup、`next_pid` 在 switch）⇒ 原按首事件判定会**误降级** runqlat；改为按**所有 attach 事件字段并集**判定（真机验证抓出）。
2. **tracepoint 偏移不可硬编码**：实测 `block_rq_issue` 无 rq、`dev` 是 u32@8、`error`@28、`comm` 为 `__data_loc`、`oom_mark_init` 改名 `mark_victim` ⇒ 全部改为运行时解析 tracefs `format` + `offsets` map 下发 + `bpf_probe_read_kernel`。
3. **事件包长度守卫**：计数类读 comm 需要 32B，原守卫 16B 会越界切片 → 改 32。
4. **直方图画图口径**：累计直方图直接画条会让末桶恒 100% → 改按相邻差值画增量。
5. **容器 CPU 占比**：`cpu_usage_usec` 是累计值，单次采样无法给百分比 ⇒ 两次采样差值；首次无上次采样显式 `None`（页面显示 n/a，不猜数）。

### 10.4 GUI 真机目检（Xvfb + Linux 容器，1600×1000）

资源页在**真实入口**下渲染通过（四段全部就位）：

- **压力总览条**：CPU / 内存 / 温度 / 功耗 / GPU / 网络 / 磁盘 —— 不可用项显示
  `–`（**不显示 0 冒充**，如温度、功耗、GPU 在该容器内无数据）；
- **瓶颈提示**：`瓶颈：cpu（some 3.2%）`（PSI some 最高者）；
- **归因表**：进程 / 分组 / 容器 三 Tab + 「按 CPU 降序」提示；进程行按 CPU 降序
  （system-monitor 13.7% → Xvfb 0.0% …）；
- **深度信号面板**：域分组 chips（调度 `sched.runqlat`；存储 `blockio.latency`、
  `blockio.error`；内存 `memory.oom`）+ 窗口时长 1s/3s/5s/10s（默认 3s 选中）+
  「采集窗口」按钮；
- **导航**：顶部导航栏 7 个标签（监控/调度/性能/网络/总览/探针/**资源**），
  「资源」高亮可点。

> 已知未覆盖：**Ctrl/Cmd+7 快捷键**在无窗口管理器的 Xvfb 环境里未能确证
> （按键事件未送达窗口），本环境改用点击导航标签达成切页；快捷键路径由代码与
> 单测覆盖，真机键盘切换待有 WM 的桌面环境复验。

**段 4（容器资源占比）与容器 Tab（已目检通过，宿主 cgroup 视图）**：
容器 Tab 列出 5 个容器（`res_docker_ff43dd240b94` / `77359f57f064` / `d42456ff39f8` /
`6ef41be6358b` / `3d07bc472149`），运行时 docker、Pod UID 显示 `-`（无 K8s 上下文，
不伪造）、**CPU% 显示 `n/a`**（首次采样无上次累计值 ⇒ 不猜数）、内存% 10.8 / 10.5 / 5.2 /
1.8 / 0.3；段 4 占比条长度与百分比一致。

**核心交互链路（已目检通过）**：点击「采集窗口」→ 后台作业 → 能力位门禁 →
`unsupported` → 页面渲染原因 + 处置提示，页面上可见：

- 「不可用：能力位 tracepoint 不可用：tracefs 目录存在（/sys/kernel/tracing）但读不到
  available_events」（橙色警告）；
- 「tracefs 未挂载或该内核缺少所需事件：确认 /sys/kernel/tracing 可读」
  （`resources::unsupported_hint` 给出的处置提示）。

即**不伪造能力**在 GUI 面同样成立：探针不可用时给出原因与怎么拿到能力，而不是显示 0 或静默失败。

> 交互改进（本次目检驱动）：采集按钮原先在未选 kind 时 disabled（需先点 chip），
> 改为**默认选中注册表首个 kind**、按钮开箱可点。

### 10.5 可执行测试清单（尚未在本机覆盖）

以下项**需要真实目标环境**（本机无法覆盖），发布前逐条执行并把输出贴回本单：

| 项 | 目标环境 | 命令 / 步骤 | 判据 |
| --- | --- | --- | --- |
| 国产 Linux eBPF 兼容 | 麒麟 / 统信 / 欧拉真机 | `scripts/verify-ebpf-kernel.sh`（特权容器或本机 root） | 全部 PASS；不支持的 kind 走 unsupported + 原因 |
| 真机 ARM64（树莓派等） | ARM64 Linux 主机 | 同上 + `uname -m` = aarch64 | 同上 |
| `blockio.latency` **正向路径** | 带 `rq` 字段的内核（≥ 5.x 多数有；6.x 需确认） | `ebpf-probe --kind blockio.latency` | `state=ok` 且直方图有值（**本机 7.0.14 无 rq ⇒ 只验到降级**） |
| 真实坏盘注入 | `dm-flakey` / `scsi_debug` 造 I/O 错误 | `ebpf-probe --kind blockio.error` | `count > 0` 且 top-N 里有对应 comm |
| OOM 触发 | cgroup 内存限制 + `stress-ng --vm` | `ebpf-probe --kind memory.oom` | `count > 0`，top-N 命中被 OOM 的任务名 |
| 中断/软中断对账 | 压测机（`iperf3`/`pktgen`） | `/proc/interrupts`、`/proc/softirqs` 增量对比 | P3 的 irq kind 落地后对账（P1 未实现 irq） |
| GUI 键盘快捷键 | 带窗口管理器的桌面 | `Ctrl/Cmd+7` 切「资源」页 | 切页成功（Xvfb 无 WM 时按键不送达窗口，未能确证） |

> 第 1 行「国产 Linux eBPF 兼容」已于 2026-12-15 闭环（openEuler 24.03 LTS / 内核
> 6.6.0-28.0.0.34.oe2403.aarch64，QEMU 等价环境），跑测记录与诚实缺口见 §13；
> 其余行仍 open。

### 10.6 尚未覆盖（P2/P3 或 v1 边界）

vfs×4、direct_reclaim、major_fault、tcp_retrans、skb_drop、migrations、irq×2；perfbuf 降级与 32 位；
真实坏盘注入（blockio.error > 0）；带 rq 字段内核上的 blockio.latency 正向路径；
On-CPU/Off-CPU（manage-agent#16）；远程主机探针窗口。

## 11. 容器级瓶颈证据（issue #72，2026-12-14）

### 11.1 问题与范围

`container.rs` 读 `cpu.stat` 只取 `usage_usec`，丢掉 `nr_throttled`/`throttled_usec`；未读
`memory.high`、`memory.pressure`；IO 只有累计字节无时延 ⇒ 容器变慢时说不清「是自己配额不够，
还是宿主饱和 / 内存压力 / IO 慢」。范围按确认口径：**cgroup 文件级指标 + IO 时延归因（BPF 事件
加 cgroup_id 维度）+ 结论呈现（证据 + 容器 Tab 一列）**；容器级网络指标不在本期。

### 11.2 数据面

- **cgroup 文件级**（`container.rs`）：`cpu.stat` 补 `nr_throttled`/`throttled_usec`；
  `memory.high`、`memory.pressure`（some/full 的 `avg10`/`total`，`parse_pressure`）；
  **`cgroup_id` = cgroup 目录 inode**（kernfs id，与内核 `bpf_get_current_cgroup_id()` 同源；
  本机容器 cgroup 下没有 `cgroup.id` 文件，实测取 inode）。缺失字段走 unsupported + reason。
- **BPF 事件**（`bpf/common.h`）：`sm_ev` 32B→**40B**，尾部加 `cgroup_id`（helper id=80，
  5.7+ 可用；不可用时为 0，上层忽略该维度）。15 个探针 C 统一补
  `e->cgroup_id = bpf_get_current_cgroup_id();`。这是**内部 ringbuf 格式**，不改共享契约
  `bpf-event/v1` 的 JSON 面。
- **聚合**（`ebpfprog/loader.rs`）：延迟类结果新增 `per_cgroup: Vec<(cgroup_id, count, p99_ns)>`
  （事件长度 ≥40B 才读 cg 维度，旧长度安全跳过）。

### 11.3 归因判定（`container_bottleneck.rs`）

判定链（优先级从高到低；**某维度数据不足只记 `insufficient`，不提前返回**，避免掩盖其它结论）：

1. `throttling`：窗口内 `nr_throttled` 增量 > 0 ⇒ 自身 CPU 配额节流；
2. `host_saturation`：宿主 CPU% ≥ 85（`HOST_CPU_SATURATED_PCT`）且未节流；
3. `memory`：`memory.high` 存在且用量 ≥ 90%（`MEM_HIGH_RATIO`），或 PSI some/full 活跃；
4. `io_latency`：容器 p99 ≥ 3× 宿主同窗口 p99（`IO_LATENCY_RATIO`）且有事件；
5. `none`：都不成立。

结论走 Evidence Contract：`attribution_evidence()` 每容器产出证据（quality 标注，
unsupported 必带 reason），GUI 悬停展示 basis。

### 11.4 对外面

- MCP `container_bottleneck {secs?=3}`（**L2**：要跑 blockio.latency 窗口挂 tracepoint，
  与 `probe_attach` 同级；三处同步 `tools()` / `mcppolicy` / SKILL+README，工具数 35→36）；
  本机 only，远端 target 显式拒绝；无容器 ⇒ unsupported + reason。
- GUI 资源页容器 Tab 新增**「瓶颈」列**（hover 显示判据）；归因作业内跑 IO 窗口、
  主线程判定（需与上次节流基线比对），每 30s 刷新一次（`container_attribution_running`
  防重入——首版误写成 `is_none()` 守卫导致只跑一次，执行期修掉）。

### 11.5 验证记录（2026-12-14，本机 rust:1.97-bookworm 容器 + 特权容器）

- **全量测试**：`cargo test --workspace --no-default-features` → **319 通过 / 0 失败**
  （含 container_bottleneck 判定链 6 项、容器字段采集 2 项、MCP 结论面 1 项）；
- **clippy**：`-D warnings` 两档（feature-off / GUI+ebpf 构建）零告警；
- **契约 e2e 两档全过**（bare + 宿主 cgroup 视图 `SM_EXPECT_CONTAINERS=1`，rc=0），新增断言：
  readonly 拒 L2、trusted 结论面（ok/unsupported 合法）、每容器 kind/label/basis 不省略、
  quality 两态、证据链字段齐、非 valid 必带 reason、io_window 说明；
- **真机节流场景**（`docker run --cpus 0.2` 忙循环 + MCP trusted 两次采样、间隔 4s）：
  首次 `quality=unsupported` +「需要两次采样才能判断节流增量」（不猜数）；
  第二次 → `container.bottleneck.cpu_quota_throttled`，basis「窗口内被限速 39 次（占配额周期 53.4%）」；
  IO 窗口能力位不足 → `io_window=unsupported + reason`（不伪造）；
- **真机 eBPF**：`scripts/verify-ebpf-kernel.sh`（特权容器）**全 PASS**；
  `ebpf-probe --kind sched.runqlat` 正向 `state=ok` 且 **`per_cgroup` 两个条目**
  （root cgroup 484 事件 / 容器 cgroup 2 事件）⇒ 40B 事件的 cgroup_id 维度贯通；
- **GUI 目检**（Xvfb 1600×1000 + Droid 中文字体 + 宿主 cgroup 视图）：
  资源页容器 Tab 新增「瓶颈」列，节流容器显示 **CPU 配额节流**、其余显示无明显瓶颈，
  悬停展示判据（basis）；截图 `shots/12-container-tab-round1.png`；
- **执行期抓出并修掉的问题**：
  1. 归因触发守卫误写 `is_none()` ⇒ 一个会话只跑一次；改 `running` 标志 + 完成时清零；
  2. merge/reset 后 loader 的 per-cgroup 累加器与 15 个探针 C 的 `e->cgroup_id` 赋值丢失
     （编译期 E0425 + 回读 grep 抓出）⇒ 重打并逐文件校验；
  3. MCP 归因条目缺 `container_name`（对不上容器、也不便人读）⇒ 补齐。

## 12. 容器级网络指标与网络归因（issue #81，2026-12-14，承接 #72 网络维度缺口）

### 12.1 数据面

- **容器网络速率**（`container.rs`）：`net_rx_bytes`/`net_tx_bytes` =
  容器 netns 的 `/proc/<pid>/net/dev` 全接口累计求和（取 cgroup 首个进程的视角；
  读不到 ⇒ None + 证据 `container.net.*` unsupported + reason，不伪造 0）；
  速率 = 两次累计差值 / 1024 / 间隔（`container_shares` 加 `prev_net`，首次 ⇒ n/a）。
- **计数类 per-cgroup**（`loader.rs` / `ebpfprog.rs`）：count 聚合补
  `per_cgroup: Vec<(cgroup_id, count)>`（事件 ≥40B 才读 cg，与延迟类同规），
  `CountResult.to_json` 输出 `per_cgroup`（cgroup_id 字符串化防 JSON 精度丢失）。

### 12.2 归因判定（执行期修正：BPF cgroup_id 不可用 → netns snmp 差值）

**为什么不用 BPF per-cgroup（真机证据）**：原设计按 issue「复用 cgroup_id 维度」跑
`net.tcp_retrans` 探针，实测 per-cgroup 落在 **`cgroup_id=1`（root）+ comm=swapper/0**——
重传在 **softirq 上下文**触发，`current` 是被中断的 idle 线程，cgroup_id 不可归因。
`CountResult.per_cgroup` 保留（对进程上下文的 kind 有意义），但网络归因改走：

- **per-netns snmp 差值**（`container::net_retrans_window(secs)`）：T0 采样
  各容器 `/proc/<pid>/net/snmp`（Tcp `RetransSegs` + Ip `InDiscards+OutDiscards`）
  → sleep → T1 → 差值；snmp 按 **netns** 维护，天然就是容器维度（issue 判据点名的
  RetransSegs 对账同源）。
- **分母 = 全系统同窗口总量**（`system_net_total`）：宿主 netns + 独立 netns 容器之和，
  与宿主共享 netns 的容器去重——宿主 netns 的 snmp **不含**容器独立 netns 计数，
  拿宿主当分母实测恒为 0。

- `Bottleneck::Network`（kind `container.bottleneck.network`，标签「网络重传/丢包」）：
  窗口内容器 `RetransSegs + IP 丢弃` ≥ **5 次**（`NETWORK_MIN_EVENTS`）且占全系统同窗口
  ≥ **50%**（`NETWORK_SHARE_RATIO`）⇒ 判网络，basis 写明重传/丢弃数与占比。
- 链上位置：节流 > 宿主饱和 > 内存 > IO 时延 > **网络** > none；
  **数据缺席只在「即将落回 none」时记 insufficient**（正结论不被网络缺席推翻，与 #72 同则）；
  数据可得且不达标 ⇒ none 且不标 insufficient（小样本不误报）。
- 窗口来源：MCP/GUI 归因调 `net_retrans_window`（GUI 2s、MCP 随 `secs`）；
  输出带 `net_window` 说明（state + system_retrans/system_ip_discards/containers_covered，
  或 unsupported + reason）。

### 12.3 对外面与验证

- GUI 容器 Tab 新增**「↑↓KB/s」列**（收/发速率，两次累计字节差值，首次采样 n/a）；
- e2e 新增断言：`net_window` 形态（ok/unsupported）、归因/列表条目带
  `net_rx_bytes`/`net_tx_bytes` 字段；
- 单测：`parse_net_dev` 求和/畸形行、`parse_net_snmp` 提取、`system_net_total` 去重、
  网络速率两帧、判定链 3 项（主导触发 / 阈值下 none / 缺席的两种归宿）；
- **真机正向**（本机 docker，netem 30% 丢包 + 持久 TCP 流生成器）：
  容器 `RetransSegs` +41/3s → MCP `container_bottleneck` 对该容器产出
  `container.bottleneck.network`，basis「窗口内重传 37 / IP 层丢弃 0（合计 37），
  占全系统同窗口 37 的 100%」；其余容器 none、读不到 netns 的容器缺席（诚实降级）。

## 13. 国产 Linux eBPF 兼容跑测记录（issue #73，2026-12-15）

§10.5 第一行「国产 Linux eBPF 兼容」的闭环记录：在**国产发行版内核**上跑通
`scripts/verify-ebpf-kernel.sh`。本机（macOS arm64）无国产 Linux 真机，按等价环境
口径用 QEMU 虚拟机跑**完整 openEuler 内核**（非共享宿主内核的容器近似）。

### 13.1 环境

- **发行版**：openEuler 24.03 (LTS)，官方虚拟机镜像
  `openEuler-24.03-LTS-aarch64.qcow2.xz`（mirrors.huaweicloud.com/openeuler，
  sha256 `b013eed7…c5f667` 校验通过），cloud-init NoCloud seed 注入 ssh 密钥；
- **内核**：`6.6.0-28.0.0.34.oe2403.aarch64`（`uname -m` = `aarch64`）；
- **虚拟化**：macOS arm64 主机 + `qemu-system-aarch64 -accel hvf -cpu host`
  （HVF 硬件虚拟化直通，非 TCG 模拟；guest 为独立完整内核）；
- **被测二进制**：`rust:1.97-bookworm` 容器内
  `cargo build --release --workspace --no-default-features --features ebpf`
  （clang 编译 15 个 BPF 探针 ELF），aarch64 动态链接产物 scp 进 VM；
- **执行**：VM 内 root（免密 sudo）
  `SM_BIN=/tmp/system-monitor bash scripts/verify-ebpf-kernel.sh`，
  2026-12-14T17:31Z（UTC）。

### 13.2 结论

**全部 PASS（exit 0，尾行「真实内核校验通过」）**。16 kind 中 15 个 `state=ok`；
`blockio.latency` 按契约走 **`unsupported` + reason**（该内核 tracefs 事件缺 `rq`
字段），显式降级、不产出读数 —— 与探针能力矩阵一致（判据②）。
`runqlat` 窗口内有事件、`tcp_retrans` ↔ `/proc/net/snmp RetransSegs`、
`irq.hardirq` ↔ `/proc/interrupts`、`irq.softirq` ↔ `/proc/softirqs` 对账全部通过。

### 13.3 原始输出（`verify-ebpf-kernel.sh` 全文）

```text
== 环境 ==
tracefs ok
kernel: 6.6.0-28.0.0.34.oe2403.aarch64
== sched.runqlat（任何负载下应有事件）==
[PASS] runqlat 产出 ok
[PASS] runqlat 窗口内有事件
== blockio.latency（rq 字段探测 + 降级口径）==
{"reason":"tracefs 事件缺少字段 rq（该内核/回移端口不支持）——按契约降级，不产出可能错配的读数","state":"unsupported"}
[PASS] 无 rq 字段时降级且说明原因
== P2 批次（调度/存储/内存域）==
[PASS] sched.wakeup_latency 产出可解析状态
[PASS] vfs.read 产出可解析状态
[PASS] vfs.write 产出可解析状态
[PASS] vfs.open 产出可解析状态
[PASS] vfs.fsync 产出可解析状态
[PASS] memory.direct_reclaim 产出可解析状态
[PASS] memory.major_fault 产出可解析状态
== P3 批次（网络域 + 中断域）==
[PASS] net.tcp_retrans 产出可解析状态
[PASS] net.skb_drop 产出可解析状态
[PASS] sched.migrations 产出可解析状态
[PASS] irq.hardirq 产出可解析状态
[PASS] irq.softirq 产出可解析状态
== P3 对账：tcp_retrans ↔ /proc/net/snmp RetransSegs ==
[PASS] tcp 重传计数与内核 netstat 增量一致
== P3 对账：irq.hardirq ↔ /proc/interrupts ==
[PASS] 硬中断事件与 /proc/interrupts 同为正（探针按 (CPU,irq) 精确配对，为其子集）
== P3 对账：irq.softirq ↔ /proc/softirqs ==
[PASS] 软中断事件与 /proc/softirqs 同为正（探针按 (CPU,vec) 精确配对，为其子集）
== 计数类（无错误/无 OOM 时应为 0，不报错）==
[PASS] blockio.error 产出可解析状态
[PASS] memory.oom 产出可解析状态
== 对账基准快照（供人工对账）==
pgmajfault 700
真实内核校验通过
```

### 13.4 逐 kind 状态快照（判据②对账，2026-12-14T17:32:06Z）

```text
sched.runqlat state=ok
blockio.latency state=unsupported reason=tracefs 事件缺少字段 rq（该内核/回移端口不支持）——按契约降级，不产出可能错配的读数
blockio.error state=ok
memory.oom state=ok
sched.wakeup_latency state=ok
vfs.read state=ok
vfs.write state=ok
vfs.open state=ok
vfs.fsync state=ok
memory.direct_reclaim state=ok
memory.major_fault state=ok
net.tcp_retrans state=ok
net.skb_drop state=ok
sched.migrations state=ok
irq.hardirq state=ok
irq.softirq state=ok
```

### 13.5 诚实缺口（本条闭环后 §10.5 仍 open 的部分）

- 等价环境是 **QEMU 虚拟机**（openEuler 官方云镜像），不是麒麟/统信/欧拉**物理真机**；
  发行版只覆盖欧拉（openEuler 24.03 LTS），麒麟（Kylin）、统信（UOS）、deepin 未覆盖；
- `blockio.latency` **正向路径**（带 `rq` 字段的内核）在 6.6.0-28.0.0.34.oe2403 上
  同样无 `rq` ⇒ 仍只验到降级路径（§10.5 第三行仍 open）；
- aarch64 虚拟机 ≠ 树莓派物理真机（§10.5 第二行仍 open，仅部分佐证 ARM64 Linux 路径）；
- 本次为一次性本地跑测，**未把 openEuler 档进 CI**：`ebpf-kernel` job 仍跑
  ubuntu-24.04 宿主内核，CI 不自动回归本条。
