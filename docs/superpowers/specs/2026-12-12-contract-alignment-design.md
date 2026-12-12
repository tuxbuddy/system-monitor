# 四套契约对齐说明（Resource / Task / Evidence / Capability）

> 版本：2026-12-12 ｜ 关联：TuxBuddy#3（四套统一契约规范）、manage-service#6（Resource Contract）、
> manage-agent#3（Outbox 幂等）、manage-agent#6（Capability Contract）、本仓 #39 / #38
> 状态：本仓侧落点已实现；跨仓部分仍由对应仓的 issue 承担。

## 为什么需要这张表

组织层面要求「诊断证据、指标、日志、探针结果统一表达」，落地为四套契约：
**Resource**（资源身份）、**Task**（任务与幂等）、**Evidence**（证据表达）、**Capability**（能力边界）。

system-monitor 是**深度诊断插件**：它不拥有资源注册表、不签发证书、不调度任务，
但它产出的证据必须能被控制面与 AI 统一消费。本表说明四套契约在**本仓**的落点，
以及哪些部分明确属于其它仓（不在本仓重复实现）。

| 契约 | 本仓落点 | 归属仓的 issue | 本仓口径 |
| --- | --- | --- | --- |
| Resource | 证据的 `resource_id` 字段；`resource_id_for_host(host)` 派生 | manage-service#6 | 派生口径 `res_<sanitized_host>`（`local` → `res_local`）；**控制面下发规范 ID 时可直接传入 `resource_id`**，接口已预留 |
| Task | Agent 任务的幂等键与 fencing | manage-agent#3 | 幂等键 = (task_id, attempt)；`fencing` 单调令牌，倒退的投递判为过期并拒绝执行 |
| Evidence | 诊断读数、能力矩阵、探针结果三面统一表达 | 本仓 #39 | `evidence-contract/v1`：evidence_id / resource_id / kind / observed_at / value / unit / window / quality / reason / artifact_ref |
| Capability | 能力矩阵（`host_capabilities`）与探针能力边界 | manage-agent#6 | 能力项 → 契约证据：可用 = valid，不可用 = unsupported + reason（**不支持 ≠ 正常**） |

## 本仓实现的三个增量（相对 #39 首版）

1. **能力面纳入契约**：`host_capabilities` 除保留原有字段外，追加 `evidence[]`（契约形态）。
   每项能力按 `kind=capability.<name>` 表达：可用 → `quality=valid`；不可用 → `quality=unsupported`
   且 `reason` 说明原因（沿用 caps 矩阵里已有的 detail 文案）。
2. **探针面纳入契约**：`probe_status`（helper 可用性 + 三类探针计数）与 `probe_poll`（命中计数）
   同样返回 `evidence[]`。
3. **AI 工作流对齐**：三个预置 prompt 与 MCP `initialize` 指令明确要求
   「能力先探测 → 结构化证据（kind/value/unit/window + quality/reason）→ 方案绑定 evidence_ids」，
   避免 AI 把「不支持」当成 0 或「看起来正常」。

## 幂等与 fencing（对齐 manage-agent#3）

- 任务帧：`{"op":"task","id":N,"attempt":A,"fencing":F,"task":{...}}`。
- Agent 侧去重键 = `(id, attempt)`：同 attempt 的补发（断线重连、Outbox 重投）只回放上次回执，
  **不重复执行**；新 attempt 视为新的尝试，允许重跑。
- `fencing` 单调递增；**倒退的投递被判为过期投递**（`stale_fencing`）并拒绝执行，
  避免旧写者覆盖新状态——这与控制面用租约 + Fencing Token 的思路一致。

## 指标导出面（/metrics）

桌面版运行时的 `/metrics`（Prometheus）与 `/metrics.json` 同样遵循「不支持 ≠ 正常」：

- `MetricsSample` 的传感器字段是 `Option`：`None` = 该主机没有这个能力（不是 0）。
- Prometheus：不支持的指标**不输出序列**，改由 `system_monitor_metric_available{metric=...}` 标 `0`；
  基数有界（固定指标集 + 固定 `metric` 名）。
- JSON：输出 `null` 并列入 `unsupported` 数组。
- 消费方由此能区分「没有这个能力」与「读数恰好为 0」——这正是证据契约
  `quality=unsupported` 在指标面的等价表达。

## 明确不在本仓做的事

- 资源注册表与规范 `resource_id` 的生成（manage-service#6）。
- 证书签发/轮换、主机注册、任务调度（manage-service / manage-agent）。
- 指标（Prometheus/OTel）、日志、探针结果各自独立的契约形态：本仓只保证它们**产出证据**时
  遵循 Evidence Contract，不代替各契约本身。

## 验收对账

| 验收项 | 状态 | 证据 |
| --- | --- | --- |
| 能力矩阵产出契约证据，不可用项带原因 | ✅ | `crates/monitor-linux/src/caps.rs`（`CapItem::to_evidence`）与单测 |
| 探针面产出契约证据 | ✅ | `probe_status` / `probe_poll` 返回 `evidence[]` |
| AI 工作流按契约取证与绑定证据 | ✅ | 三个 prompt 与 `initialize` 指令；`scripts/verify-evidence-contract.py` 端到端检查 |
| Agent 幂等键 = task/attempt，fencing 过期拒绝 | ✅ | `tests/mtls_transport.rs`：同 attempt 去重、新 attempt 重跑、fencing 倒退拒绝 |
