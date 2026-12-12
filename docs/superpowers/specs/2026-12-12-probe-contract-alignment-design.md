# 探针契约对齐（#43）设计记录

日期：2026-12-12
关联 issue：tuxbuddy/system-monitor#43（feat(probe)）
关联：#27（eBPF 实验）、#39（Evidence Contract）、#16（HostCapabilities）

## 1. 问题

同机部署 manage-agent 与 system-monitor 时，两侧都可能挂内核探针，且各自的能力判定、
事件格式、证据结构互不认识。#43 要求在落地前把四件事定下来：探针所有权与共存规则、
BPF 产物与事件 Schema 复用、能力探测口径对齐、Evidence Contract 端到端对齐。

## 2. 本仓落点

| #43 的问题 | 本仓落点 | 对端（不在本仓实现） |
| --- | --- | --- |
| ① 探针所有权与共存 | `docs/probe-ownership.md`（规则文档）；本仓默认不常驻 attach，按需限时使用 | 租约服务与常驻探针持有方：manage-agent#6 / #9 |
| ② BPF 产物与事件 Schema 复用 | `crates/monitor-core/src/probeschema.rs`（线格式 v1 + kind 命名表 + 直方图桶定义）；机器可读契约 `docs/superpowers/specs/2026-12-12-bpf-event-schema.json` | CO-RE ELF 产物与 loader：manage-agent#1（Aya / cilium-ebpf 各不共享 loader，只共享产物约定） |
| ③ 能力探测口径对齐 | `crates/monitor-linux/src/ebpf.rs` 改为**逐特性位探测**（bpf_syscall / tracepoint / kprobe / btf_core / ringbuf / perfbuf / fentry），MCP `ebpf_doctor` 按契约产出 `capability.ebpf.*` 证据 | Go 侧用同一张表判定：manage-agent#1 |
| ④ Evidence Contract 端到端 | 共享 kind 表进入证据契约（`sched.runqlat` / `blockio.latency` / `net.tcp_retrans` / `memory.oom`）；`scripts/verify-evidence-contract.py` 覆盖新 kind 与特性位证据 | manage-service / ai-service 消费同一结构 |

## 3. 能力探测：从「内核版本门限」到「特性位」

旧口径：`kernel >= 5.8` 一条硬门限，不满足就整体 unsupported。这对 manage-agent
要覆盖的 4.18 / 4.19 / 5.4 太粗——这些内核**部分**能力可用，却被整体否掉。

新口径：每个特性位独立探测、独立给依据、独立标 quality：

- 必需特性（bpf(2) / tracepoint / kprobe）全绿 ⇒ `supported`；
- 可选特性（BTF / ringbuf / perfbuf / fentry）单独报；
- 任一不可用特性 ⇒ `quality=unsupported` + `reason`（含探测依据），
  不返回「看起来正常」的结果。

版本号仍然参与判定，但**下沉为「该特性的上游引入版本」**（ringbuf ≥ 5.8、
perfbuf ≥ 4.18、fentry ≥ 5.5 + BTF），不再作为整仓门限。

## 4. 共享事件契约（三层真相源）

| 层 | 载体 | 作用 |
| --- | --- | --- |
| 可执行 | `crates/monitor-core/src/probeschema.rs` | Rust 侧校验与证据映射，可单测 |
| 机器可读 | `docs/superpowers/specs/2026-12-12-bpf-event-schema.json` | JSON Schema，供 Go 侧与其它消费方对齐 |
| 黄金向量 | `docs/superpowers/specs/2026-12-12-bpf-event-vectors.json` | 跨语言一致性判定样本（含非法用例与稳定错误码） |

关键设计：**错误码稳定**。校验失败返回错误码（如 `unknown_kind`、
`unit_mismatch`、`histogram_le_not_ascending`），中文说明只用于展示。
这样 Go 与 Rust 能对同一份向量给出「同样通过 / 同样拒绝 + 同样错误码」的结论，
而不受文案差异影响。

## 5. 跨语言一致性测试

- Rust：`crates/monitor-core/tests/bpf_schema_vectors.rs`（读黄金向量，核对 kind 表 +
  逐用例判定 + 证据映射）。
- Go：`interop/bpf-schema-go/`（stdlib 零依赖的参考实现 + 同一份向量的测试）。
- CI：`build.yml` 新增 `interop-go` job 跑 Go 侧测试；
  Rust 侧由既有 `test` job 覆盖。

> 本仓的 Go 模块是**契约参考实现**，不是生产代码：manage-agent 的 ebpf-sensor 落地后
> 应把自身类型对齐本包（字段、错误码、单位），并继续跑同一份向量。

## 6. 边界（本仓不做）

- 不实现 BPF 程序加载（仍是 tracefs 实验路径；`ebpf` feature 后续演进）。
- 不实现租约服务、宿主调度、CRI 元数据注入。
- 不替 manage-agent 产出常驻探针事件；只定义并校验共享格式。

## 7. 验证

- 容器内（Linux）：`cargo test --workspace --no-default-features` 全绿；
  两档 clippy `-D warnings` 全绿。
- Go 侧：`cd interop/bpf-schema-go && go test ./...` 全绿（CI 同款）。
- MCP 端到端：`scripts/verify-evidence-contract.py` 覆盖 `ebpf_doctor`
  的特性位证据（可用=valid，不可用=unsupported+原因）。
