# 受管 Agent 的真实 mTLS 传输设计记录

> 版本：2026-12-12 ｜ 对应 issue：#38 feat(agent): monitor-agent 的真实 mTLS 传输（承接已关闭的 #29 PoC）
> 状态：已实现（`crates/monitor-agent/src/mtls.rs` + CLI + 集成测试 + 双容器演示）
>
> 幂等口径（task/attempt/fencing）与四套契约的对应关系见
> `2026-12-12-contract-alignment-design.md`。

## 背景与边界

#29 交付了受管 Agent 的核心（类型化任务、本地策略门、吊销注册表、离线队列），
但传输层是进程内实现，注释里把它标为「后续接入点」。

#38 的边界（issue 第 4 条）：

- **做**：传输、身份校验、吊销执行、离线补发。
- **不做**：主机注册、证书签发/轮换、任务调度——这些由控制面（manage-service / manage-agent）承担。
  control-plane 侧已有对等实现（`manage-service/internal/app/agent/cert.go` 签发 CN=agent_id 的客户端证书、
  `crl.go` 签发 CRL、`bootstrap.go` 起可选 mTLS 监听器并要求客户端证书 CN 与 agent_id 匹配）。
  本模块沿用同一套约定，不引入第二套安全模型。

## 角色与方向

Agent 是**服务端**（控制端主动连过来下发任务）：

```text
控制端(manage-service/人工运维工具)  ──mTLS──▶  受管 Agent(system-monitor 侧的 agent)
        客户端证书(CN=control)                        服务端证书(CN=agent_id)
```

- 双向 TLS：Agent 侧要求客户端证书（`WebPkiClientVerifier`），控制端也出示客户端证书；
- 身份 = 对端证书 SHA-256 指纹（小写十六进制），与 `Registry` 的吊销模型一致；
- 主机目标校验复用 `monitor_core::sshtarget::SshTarget`（不引入第二套解析规则）；
- 任务类型仍是封闭枚举（`Task`），协议不接受任意 shell。

## 帧协议

一行一个 JSON 对象（UTF-8，\n 结尾，单帧上限 1 MiB）：

```text
控制端 → Agent: {"op":"task","id":7,"task":{"kind":"collect_overview"}}
Agent → 控制端: {"op":"result","id":7,"ok":true,"payload":{...}}
控制端 → Agent: {"op":"ping"}
Agent → 控制端: {"op":"pong"}
Agent → 控制端: {"op":"error","error":"控制端证书已被 CRL 吊销"}
```

## 吊销即时生效

两条吊销通道，都在**每次连接**与**每个任务**前检查：

| 通道 | 载体 | 生效点 |
| --- | --- | --- |
| CRL（CA 签发） | `RevocationList`（x509-parser 解析 `X509 CRL` PEM） | 连接前 + 每任务前；CRL 文件变更后**无需重启**即生效 |
| 指纹吊销表 | `Registry`（按 SHA-256 指纹） | 连接前 + 每任务前 |

被吊销时 Agent 先回一条 `{"op":"error",...}` 再断开，控制端拿到的是明确原因而不是笼统的连接失败。

## 离线队列与补发（不重复执行）

- 控制端：`MtlsTransport::send` 在断线时把任务放进本地队列（**任务号不变**）并返回失败原因；
  `flush_pending` 在恢复连接后按原任务号补发。
- Agent：按**任务号**去重（`completed` 表），重复到达的任务直接回放上次回执，
  **不重复执行**（本地副作用不会重放）。
- 语义差异说明：网络版 `Transport::recv` 是**查看**待补发任务（不消费），消费权在控制端手里。

## 依赖

mTLS 需要 TLS 栈，标准库没有：

| 依赖 | 用途 | 许可证 |
| --- | --- | --- |
| `rustls`（ring provider） | TLS 1.2/1.3 | MIT / Apache-2.0 |
| `rustls-pemfile` | PEM 读取 | MIT / Apache-2.0 |
| `x509-parser` | CRL / 证书序列号解析 | MIT / Apache-2.0 |
| `sha2` | 证书指纹 | MIT / Apache-2.0 |
| `rcgen`（**仅 dev**） | 测试与示例的本地 PKI 生成 | MIT / Apache-2.0 |

AGENTS.md 说「不要为单个功能新增第三方依赖」——mTLS 是唯一例外：没有 TLS 栈就无法做双向认证，
且不引入系统 OpenSSL 依赖（纯 Rust，容器/CI 友好）。
生产二进制不含 `rcgen`（仅测试与 `examples/gen-pki.rs` 使用）。

## 验收对账

| 验收项 | 状态 | 证据 |
| --- | --- | --- |
| 远端控制端经 mTLS 下发类型化任务并收到回执 | ✅ | `tests/mtls_transport.rs::mtls_task_dispatch_returns_receipt`；双容器演示（agent serve + control connect）拿到真实 /proc 回执 |
| 证书吊销后连接立即失效 | ✅ | `revoked_control_certificate_is_rejected_immediately`（CRL）、`registry_revocation_rejects_agent`（指纹表） |
| 断线期间任务排队，恢复后补发且不重复执行 | ✅ | `offline_queue_replays_without_duplicate_execution`（执行计数保持 1） |
| 单机模式构建与运行不依赖控制端 | ✅ | `monitor-agent` 不在 `apps/monitor` 的依赖链上；`cargo test --workspace` 里单机用例照常通过 |

## 未覆盖（诚实边界）

- **证书轮换**：按 issue 边界由控制面负责；本模块只保证「新指纹可用、旧指纹被吊销后立即失效」。
- **首次连接信任（TOFU）**：Agent 默认信任首个连接的指纹（`--strict-peer` 可关闭），
  生产部署应由控制面预置指纹（`--peer <指纹>`）。
- **后量子算法**：rustls 0.23.48+ 标记 ring provider 为 deprecated（缺 PQ），
  本项目面向局域网受管 Agent 场景，算法强度由 mTLS + CA 策略保证，已在代码处显式豁免该弃用告警。
