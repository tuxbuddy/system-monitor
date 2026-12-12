# 证据契约（Evidence Contract）设计记录

> 版本：2026-12-12 ｜ 对应 issue：#39 feat(evidence): 诊断输出结构化 Evidence，对齐 Evidence Contract
> 状态：已实现（monitor-core `evidence` 模块 + 诊断会话接入 + MCP 工具面）
>
> 后续增量（能力面/探针面纳入契约、AI 工作流对齐、Agent 幂等键）见
> `2026-12-12-contract-alignment-design.md`。

## 背景

组织级评审把「诊断证据、指标、日志、探针结果统一表达」列为必须建设的契约之一。
仓库已有诊断会话（`diag_start` / `diag_add_evidence` / `diag_submit_plan` / `diag_approve`），
但证据的表达是自由文本 + `source`/`confidence`，没有统一字段、没有质量标记、没有资源绑定：

- 同类证据（CPU throttling）在不同采集路径下字段命名、单位、时间窗口不一致，下游难以统一消费；
- 采集失败 / 能力不支持 / 采样过期与真实读数混在一起，AI 容易把「不支持」当成「正常」
  ——与仓库既有「不伪造能力」不变量直接冲突；
- 证据与资源身份没有绑定，多主机场景无法归因。

## 契约

一条证据是一个结构化对象，字段固定且可校验：

```json
{
  "evidence_id": "ev_001",
  "resource_id": "res_001",
  "source": "system-monitor",
  "kind": "cpu.throttling",
  "observed_at": "2026-12-12T00:00:00Z",
  "value": 35.2,
  "unit": "percent",
  "window": "5m",
  "quality": "valid",
  "reason": null,
  "artifact_ref": "artifact_001"
}
```

| 字段 | 规则 |
| --- | --- |
| `evidence_id` | `ev_` + 数字（会话内唯一，由会话分配） |
| `resource_id` | 必填；对齐 manage-service Resource Contract；主机 → `res_<sanitized>` |
| `source` | 必填（采集来源） |
| `kind` | 必填，点号命名空间（小写）：`cpu.throttling` / `psi.cpu.some` / `memory.pressure` |
| `observed_at` | 必填，RFC3339 UTC（秒精度） |
| `value` | 数值或字符串；`quality=valid` 时必填 |
| `unit` / `window` | 可选（`percent` / `bytes` / `5m` / `instant`） |
| `quality` | `valid` / `stale` / `unsupported` / `error` |
| `reason` | 非 `valid` 时必填（说明为什么不是正常值）；`valid` 时必须为空 |
| `artifact_ref` | 可选（截图 / 日志片段 / 采集 ID） |

### 三条硬规则

1. **质量必须显式**：`valid` 必须带 `value`；`stale`/`unsupported`/`error` 必须带 `reason`。
   不允许把「采不到」表达成 0 或「看起来正常」。
2. **资源必须绑定**：`resource_id` 必填，聚合按资源分组，多主机不串味。
3. **时间必须可判**：`observed_at` 统一 RFC3339 UTC。

## 分层与落点

| 层 | 内容 |
| --- | --- |
| `crates/monitor-core/src/evidence.rs` | 纯逻辑：`EvidenceRecord` / `Quality` / 校验 / 聚合 / RFC3339 换算 |
| `crates/monitor-app/src/diagnose.rs` | 会话内的证据记录（契约字段 + 事实/推断分离）、方案与证据的绑定 |
| `crates/monitor-app/src/mcp.rs` | `diag_add_evidence` 扩展参数、新工具 `diag_evidence_list` |
| `crates/monitor-core/src/mcppolicy.rs` | 新工具入策略目录（与 tools/list 三处同步） |

契约逻辑放在 `monitor-core`（纯函数、可单测、不依赖系统调用面），符合 AGENTS.md 的分层要求。

## 会话内形态

- `diag_add_evidence` 新增可选参数：`kind` / `value` / `unit` / `window` / `quality` /
  `reason` / `resource_id` / `host` / `artifact_ref`。
- 未给 `value` 且 `quality=valid` 时，用 `fact` 文本兜底（保持旧调用面可用）；
  非 `valid` 时不带读数（不伪造）。
- `resource_id` 省略时由 `host` 推导（`local` → `res_local`，`root@pi-01` → `res_root_pi_01`）。
- 旧调用面（只给 `fact`）自动补 `kind=misc.fact`、`quality=valid`。

## 历史会话兼容

#39 之前持久化的会话没有契约字段。读回时：

- `quality` 降级为 `stale`，`reason` 写明「会话记录早于证据契约(#39)：仅保留原始文本，未结构化」，
  `kind` 记为 `legacy.fact`；
- 不把「历史记录缺结构」伪装成正常读数（与硬规则 1 一致）。

## 结论可追溯

`diag_submit_plan` 接受 `evidence_ids`（省略则默认引用会话内全部证据），
校验每个编号确实存在于会话，不存在即拒绝。方案与归档报告都带 `evidence_ids`，
因此「AI 的诊断结论」能追溯到具体证据。

## 验收对账

| 验收项 | 状态 | 证据 |
| --- | --- | --- |
| 证据统一为契约结构并有 schema 校验 | ✅ | `monitor-core::evidence::EvidenceRecord::validate`；单测覆盖各条规则 |
| 不支持/过期/采集失败带明确 quality 与原因 | ✅ | 非 `valid` 缺 `reason` 直接拒绝（MCP 层返回结构化错误） |
| 证据可按资源聚合，多主机不串味 | ✅ | `aggregate_by_resource`；`diag_evidence_list` 的 `by_resource` |
| MCP 工具面三处同步测试仍通过 | ✅ | `catalog_covers_every_advertised_tool` / `docs_list_every_advertised_tool` |
