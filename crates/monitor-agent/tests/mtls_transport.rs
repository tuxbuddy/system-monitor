//! mTLS 传输集成测试（#38）：类型化任务下发与回执、证书吊销即时失效、
//! 断线期间任务排队与恢复后补发（且不重复执行）。
//!
//! 这些用例在容器内跑（Linux）：本地生成 PKI，不依赖任何外部服务。

#[path = "../pki_common.rs"]
mod pki;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use monitor_agent::agent::{AgentCore, LocalExecutor, LocalPolicy};
use monitor_agent::mtls::{MtlsAgentServer, MtlsClient, MtlsTransport, TlsFiles};
use monitor_agent::transport::Transport;
use monitor_agent::types::Task;
use serde_json::json;

/// 计数执行器：用于验证「不重复执行」。
struct CountingExec {
    calls: Arc<AtomicUsize>,
}

impl LocalExecutor for CountingExec {
    fn collect_overview(&self) -> Result<serde_json::Value, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"cpu": 12.5, "mem": 40.0, "procs": 180}))
    }
    fn read_process(&self, pid: i32) -> Result<serde_json::Value, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"pid": pid, "comm": "sleep"}))
    }
    fn nice_lower(&self, pid: i32, value: i32) -> Result<serde_json::Value, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"pid": pid, "nice": value}))
    }
}

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("sm-mtls-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).expect("创建临时目录");
    d
}

/// 起一个后台 Agent 服务端：返回监听地址与本次使用的 PKI 材料。
fn start_agent(dir: &Path, revoke_control: bool, calls: Arc<AtomicUsize>) -> (String, pki::Pki) {
    let p = pki::generate(dir, revoke_control).expect("生成 PKI");
    let agent_files = TlsFiles::load(&p.agent_cert, &p.agent_key, &p.ca_cert).expect("读取 Agent 材料");
    let mut server = MtlsAgentServer::bind(
        "127.0.0.1:0",
        &agent_files,
        Some(p.crl.clone()),
        true,
        AgentCore::new(&p.agent_fingerprint, LocalPolicy::default()),
    )
    .expect("绑定 Agent 服务端");
    let addr = server.local_addr().expect("读取监听地址");
    let exec = CountingExec { calls };
    thread::spawn(move || {
        // 连续接受连接：单次连接失败（吊销/握手错误）不终止服务
        loop {
            let _ = server.accept_session(&exec);
        }
    });
    (addr, p)
}

#[test]
fn mtls_task_dispatch_returns_receipt() {
    let dir = tmp_dir("dispatch");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, None).expect("构造控制端");
    client.connect().expect("mTLS 连接");
    assert_eq!(
        client.peer_fingerprint.as_deref(),
        Some(p.agent_fingerprint.as_str()),
        "对端身份 = Agent 证书指纹"
    );
    let r = client.send_task(1, &Task::CollectOverview).expect("下发任务");
    assert!(r.ok, "回执应成功：{:?}", r.payload);
    assert_eq!(r.payload["cpu"], 12.5);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "只应执行一次");
}

#[test]
fn fingerprint_pin_mismatch_is_rejected() {
    let dir = tmp_dir("pin");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, Some("00".repeat(32))).expect("构造控制端");
    let err = client.connect().expect_err("指纹不匹配必须被拒");
    assert!(err.contains("指纹不匹配"), "{err}");
}

#[test]
fn revoked_control_certificate_is_rejected_immediately() {
    let dir = tmp_dir("revoke");
    let calls = Arc::new(AtomicUsize::new(0));
    // CRL 吊销控制端证书
    let (addr, p) = start_agent(&dir, true, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, None).expect("构造控制端");
    client.connect().expect("握手仍应完成（CA 仍信任该证书）");
    let err = client.send_task(1, &Task::CollectOverview).expect_err("吊销后必须拒绝");
    assert!(err.contains("吊销"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "吊销后不应执行任何任务");
}

#[test]
fn registry_revocation_rejects_agent() {
    let dir = tmp_dir("registry");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, None).expect("构造控制端");
    client.connect().expect("首次连接");
    let fp = client.peer_fingerprint.clone().expect("Agent 指纹");
    client.revoke_agent(&fp);
    client.disconnect();
    let err = client.connect().expect_err("吊销后重连必须被拒");
    assert!(err.contains("吊销"), "{err}");
}

#[test]
fn offline_queue_replays_without_duplicate_execution() {
    let dir = tmp_dir("offline");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut transport =
        MtlsTransport::new("agent-host", &addr, "agent", &control_files, Some(p.agent_fingerprint.clone()))
            .expect("构造控制端传输");
    transport.connect().expect("首次连接");
    transport.disconnect(); // 网络中断

    let err = transport
        .send("agent-host", Task::CollectOverview)
        .expect_err("断线时下发应失败并排队");
    assert!(err.contains("排队"), "{err}");
    assert_eq!(transport.pending_count(), 1, "任务应进入本地离线队列");
    let queued = transport.recv("agent-host");
    assert_eq!(queued.len(), 1);
    let (id, task) = queued[0].clone();

    transport.connect().expect("恢复连接");
    let results = transport.flush_pending().expect("补发");
    assert_eq!(results.len(), 1);
    assert!(results[0].1.ok, "补发应成功：{:?}", results[0].1.payload);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "补发后只应执行一次");

    // 同一任务号再次到达：Agent 侧去重，不重复执行
    let again = transport.resend(id, &task).expect("重复投递应被去重但仍有回执");
    assert!(again.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "重复投递不应再次执行");
    assert_eq!(transport.duplicates(), 1, "应记录一次去重");
}

#[test]
fn attempt_controls_reexecution_and_same_attempt_dedupes() {
    let dir = tmp_dir("attempt");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, None).expect("构造控制端");
    client.connect().expect("连接");
    // 首次投递
    let r = client.send_task_with_fencing(1, 1, 5, &Task::CollectOverview).expect("下发");
    assert!(r.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // 同 attempt 补发（断线重连场景）：只回放回执，不重复执行
    let r2 = client.send_task_with_fencing(1, 1, 6, &Task::CollectOverview).expect("补发");
    assert!(r2.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "同 attempt 补发不应重复执行");
    assert_eq!(client.duplicates, 1);
    // 新 attempt：允许重新执行
    let r3 = client.send_task_with_fencing(1, 2, 7, &Task::CollectOverview).expect("新 attempt");
    assert!(r3.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 2, "新 attempt 应重新执行");
}

#[test]
fn stale_fencing_delivery_is_rejected() {
    let dir = tmp_dir("fencing");
    let calls = Arc::new(AtomicUsize::new(0));
    let (addr, p) = start_agent(&dir, false, calls.clone());
    let control_files = TlsFiles::load(&p.control_cert, &p.control_key, &p.ca_cert).expect("读取控制端材料");
    let mut client = MtlsClient::new(&addr, "agent", &control_files, None).expect("构造控制端");
    client.connect().expect("连接");
    let r = client.send_task_with_fencing(1, 1, 10, &Task::CollectOverview).expect("下发");
    assert!(r.ok);
    // fencing 倒退 = 过期投递：Agent 直接拒绝，不执行
    let err = client
        .send_task_with_fencing(2, 1, 3, &Task::CollectOverview)
        .expect_err("过期投递应被拒绝");
    assert!(err.contains("stale_fencing"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "过期投递不应执行");
}

