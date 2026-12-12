//! 受管 Agent（#29 PoC → #38 真实 mTLS 传输）：**类型化任务**（采集/诊断/受限控制——无任意 shell）、
//! 身份与吊销注册表、心跳与离线队列、本地策略门。
//!
//! 传输层：进程内实现（仿真测试）+ 真实 mTLS 网络传输（`mtls` 模块：
//! 双向证书认证、指纹身份、CRL 吊销即时生效、断线排队与补发去重）。
//! 单机模式（system-monitor 主程序）完全不依赖本 crate。

pub mod agent;
pub mod mtls;
pub mod registry;
pub mod transport;
pub mod types;

pub use agent::AgentCore;
pub use registry::Registry;
pub use types::{Task, TaskResult};
