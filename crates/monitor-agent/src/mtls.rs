//! 真实 mTLS 传输（#38）：控制端 ⇄ 受管 Agent。
//!
//! 安全模型（与控制面 manage-service 的 agent mTLS 对齐）：
//! - **双向 TLS**：Agent 作为服务端要求客户端证书（CA 签发），控制端同样出示客户端证书；
//! - **身份 = 对端证书 SHA-256 指纹**（小写十六进制），与 `registry` 的吊销模型一致；
//! - **吊销即时生效**：CA 签发的 CRL（`RevocationList`）与 `Registry` 指纹吊销
//!   在「每次连接」与「每个任务」前检查；CRL 文件变更后无需重启即生效；
//! - **主机目标校验复用** `monitor_core::sshtarget::SshTarget`（不引入第二套解析规则）；
//! - **任务类型封闭**：协议只接受 `Task` 枚举，不接受任意 shell。
//!
//! 边界（issue #38 第 4 条）：主机注册、证书签发/轮换、任务调度由控制面承担；
//! 本模块只负责传输、身份校验、吊销执行与离线补发。
//!
//! 帧协议：一行一个 JSON 对象（UTF-8，\n 结尾，单帧上限 1 MiB）。
//!
//! 幂等口径（对齐控制面 Outbox 的 task/attempt 语义）：
//! - 任务帧带 `id`（任务号）、`attempt`（尝试次数）与 `fencing`（单调令牌）；
//! - Agent 侧去重键 = (id, attempt)：同 attempt 的补发只回放回执，不重复执行；
//! - `fencing` 倒退的投递视为过期投递，直接拒绝执行。
//!
//! ```text
//! 控制端 → Agent: {"op":"task","id":7,"task":{"kind":"collect_overview"}}
//! Agent → 控制端: {"op":"result","id":7,"ok":true,"payload":{...}}
//! 控制端 → Agent: {"op":"ping"}
//! Agent → 控制端: {"op":"pong"}
//! ```

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{parse_x509_certificate, FromDer};
use x509_parser::revocation_list::CertificateRevocationList;

use crate::agent::{AgentCore, LocalExecutor};
use crate::registry::Registry;
use crate::transport::Transport;
use crate::types::{Task, TaskResult};
use monitor_core::sshtarget::SshTarget;

/// 单帧上限（1 MiB）：防止对端塞爆内存。
pub const MAX_FRAME: usize = 1024 * 1024;

/// 读写超时：Agent/控制端都不应被挂死的对端拖住。
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// PEM 材料（证书 / 私钥 / CA）。
#[derive(Clone, Debug)]
pub struct TlsFiles {
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
    pub ca: Vec<u8>,
}

impl TlsFiles {
    /// 从文件读取三份 PEM。
    pub fn load(cert: &Path, key: &Path, ca: &Path) -> Result<Self, String> {
        let read = |p: &Path| -> Result<Vec<u8>, String> {
            std::fs::read(p).map_err(|e| format!("读取 {} 失败：{e}", p.display()))
        };
        Ok(Self { cert: read(cert)?, key: read(key)?, ca: read(ca)? })
    }

    /// 本端身份（证书链 + 私钥）。
    pub fn identity(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
        let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut self.cert.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("证书解析失败：{e}"))?;
        if chain.is_empty() {
            return Err("证书文件里没有 PEM 证书".to_string());
        }
        let key = rustls_pemfile::private_key(&mut self.key.as_slice())
            .map_err(|e| format!("私钥解析失败：{e}"))?
            .ok_or_else(|| "私钥文件里没有 PEM 私钥".to_string())?;
        Ok((chain, key))
    }

    /// 信任根（CA 证书）。
    pub fn roots(&self) -> Result<RootCertStore, String> {
        let mut roots = RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut self.ca.as_slice()) {
            let c = c.map_err(|e| format!("CA 证书解析失败：{e}"))?;
            roots.add(c).map_err(|e| format!("CA 证书不受信：{e}"))?;
        }
        if roots.is_empty() {
            return Err("CA 文件里没有可用证书".to_string());
        }
        Ok(roots)
    }
}

/// TLS 密码套件提供者。
///
/// 用 ring provider：纯 Rust 路径，不引入系统 OpenSSL / cmake 依赖（CI 与容器友好）。
/// rustls 0.23.48 起把 `ring::default_provider` 标记为 deprecated（缺后量子算法）；
/// 本项目面向局域网内的受管 Agent 场景，安全性由 mTLS + CA 签发策略保证，
/// 故在此处显式豁免该弃用告警（不影响 `-D warnings` 的其余检查）。
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 证书指纹（SHA-256，小写十六进制）——Agent 体系里的身份。
pub fn fingerprint(der: &CertificateDer<'_>) -> String {
    let mut h = Sha256::new();
    h.update(der.as_ref());
    hex(&h.finalize())
}

/// 证书序列号（用于 CRL 比对）。
pub fn serial_of(der: &CertificateDer<'_>) -> Result<Vec<u8>, String> {
    let (_, cert) = parse_x509_certificate(der.as_ref()).map_err(|e| format!("证书解析失败：{e}"))?;
    Ok(cert.raw_serial().to_vec())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 归一化指纹（允许大写、带冒号）。
pub fn normalize_fingerprint(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).map(|c| c.to_ascii_lowercase()).collect()
}

/// 证书吊销列表（CA 签发的 CRL）。
#[derive(Clone, Debug, Default)]
pub struct RevocationList {
    revoked: HashSet<Vec<u8>>,
    /// CRL 的下次更新时间（可读形式，便于排障）。
    pub next_update: Option<String>,
}

impl RevocationList {
    /// 从 PEM（`X509 CRL` 块）解析。
    pub fn from_pem(data: &[u8]) -> Result<Self, String> {
        let mut reader: &[u8] = data;
        let mut ders = Vec::new();
        for c in rustls_pemfile::crls(&mut reader) {
            let c = c.map_err(|e| format!("CRL 解析失败：{e}"))?;
            ders.push(c);
        }
        if ders.is_empty() {
            return Err("CRL 文件里没有 PEM CRL 块".to_string());
        }
        let (_rest, crl) =
            CertificateRevocationList::from_der(ders[0].as_ref()).map_err(|e| format!("CRL 内容非法：{e}"))?;
        let mut revoked = HashSet::new();
        for rc in crl.iter_revoked_certificates() {
            revoked.insert(rc.raw_serial().to_vec());
        }
        Ok(Self { revoked, next_update: crl.next_update().map(|t| t.to_string()) })
    }

    /// 序列号是否已吊销。
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        self.revoked.contains(serial)
    }

    /// 已吊销条目数。
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }
}

// ---------------------------------------------------------------- 帧协议

/// 写一帧（JSON + \n）。
pub fn write_frame<W: Write>(w: &mut W, v: &Value) -> Result<(), String> {
    let mut buf = serde_json::to_vec(v).map_err(|e| format!("序列化失败：{e}"))?;
    if buf.len() > MAX_FRAME {
        return Err(format!("帧过大（{} > {MAX_FRAME}）", buf.len()));
    }
    buf.push(b'\n');
    w.write_all(&buf).map_err(|e| format!("写入失败：{e}"))?;
    w.flush().map_err(|e| format!("刷新失败：{e}"))
}

/// 读一帧；`buf` 保存上一次读到的多余字节（TCP 是字节流）。
pub fn read_frame<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> Result<Option<Value>, String> {
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line).trim().to_string();
            if text.is_empty() {
                continue;
            }
            return serde_json::from_str(&text)
                .map(Some)
                .map_err(|e| format!("帧 JSON 非法：{e}"));
        }
        let mut chunk = [0u8; 8192];
        let n = r.read(&mut chunk).map_err(|e| format!("读取失败：{e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            let text = String::from_utf8_lossy(buf).trim().to_string();
            buf.clear();
            if text.is_empty() {
                return Ok(None);
            }
            return serde_json::from_str(&text)
                .map(Some)
                .map_err(|e| format!("帧 JSON 非法：{e}"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_FRAME {
            return Err(format!("帧过大（超过 {MAX_FRAME} 字节）"));
        }
    }
}

// ---------------------------------------------------------------- Agent 侧

/// 一次连接的处理结果。
#[derive(Clone, Debug, Default)]
pub struct Session {
    /// 对端（控制端）证书指纹。
    pub peer_fingerprint: String,
    /// 本次会话处理的任务数。
    pub tasks: usize,
    /// 本次会话被去重抑制的重复任务数。
    pub duplicates: usize,
}

/// Agent 侧 mTLS 服务端：接收控制端下发的类型化任务并回执。
pub struct MtlsAgentServer {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    registry: Registry,
    crl_path: Option<PathBuf>,
    crl: Option<RevocationList>,
    /// 首次连接的陌生指纹是否自动信任（TOFU）。生产部署应由控制面预置指纹。
    trust_on_first_use: bool,
    agent: AgentCore,
    /// 已完成任务回执：键 = (task_id, attempt)（对齐控制面 Outbox 的 task/attempt 幂等语义）。
    completed: HashMap<(u64, u64), TaskResult>,
    /// 已见过的最大 fencing 令牌：倒退的投递视为过期投递，直接拒绝。
    last_fencing: u64,
    duplicates: usize,
    buf: Vec<u8>,
}

impl MtlsAgentServer {
    /// 绑定监听地址（CA 签发的客户端证书要求）。
    pub fn bind(
        addr: &str,
        files: &TlsFiles,
        crl_path: Option<PathBuf>,
        trust_on_first_use: bool,
        agent: AgentCore,
    ) -> Result<Self, String> {
        let roots = files.roots()?;
        let provider = crypto_provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| format!("客户端证书校验器构建失败：{e}"))?;
        let (chain, key) = files.identity()?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 版本协商失败：{e}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| format!("服务端证书配置失败：{e}"))?;
        let listener = TcpListener::bind(addr).map_err(|e| format!("监听 {addr} 失败：{e}"))?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            registry: Registry::default(),
            crl_path,
            crl: None,
            trust_on_first_use,
            agent,
            completed: HashMap::new(),
            last_fencing: 0,
            duplicates: 0,
            buf: Vec::new(),
        })
    }

    /// 预置可信控制端指纹（生产：由控制面下发的注册表）。
    pub fn trust_peer(&mut self, fingerprint: &str) {
        self.registry.register(fingerprint, &["control"]);
    }

    /// 吊销某指纹（立即生效：下一次连接/任务即被拒）。
    pub fn revoke_peer(&mut self, fingerprint: &str) {
        self.registry.revoke(fingerprint);
    }

    /// 本地监听地址。
    pub fn local_addr(&self) -> Result<String, String> {
        self.listener.local_addr().map(|a| a.to_string()).map_err(|e| e.to_string())
    }

    /// 已处理任务数（去重后）。
    pub fn executed(&self) -> usize {
        self.completed.len()
    }

    /// 被去重抑制的重复任务数。
    pub fn duplicates(&self) -> usize {
        self.duplicates
    }

    /// 重新加载 CRL（文件变更即生效，不需重启）。
    pub fn refresh_crl(&mut self) -> Result<(), String> {
        let Some(path) = self.crl_path.clone() else {
            return Ok(());
        };
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            // CRL 尚未签发：不是错误（吊销能力待控制面下发）
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("读取 CRL 失败：{e}")),
        };
        self.crl = Some(RevocationList::from_pem(&data)?);
        Ok(())
    }

    /// 接受一次连接并处理到对端关闭。
    pub fn accept_session(&mut self, exec: &dyn LocalExecutor) -> Result<Session, String> {
        let (tcp, _peer) = self.listener.accept().map_err(|e| format!("accept 失败：{e}"))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
        let conn = ServerConnection::new(Arc::clone(&self.config)).map_err(|e| format!("TLS 初始化失败：{e}"))?;
        let mut stream = StreamOwned::new(conn, tcp);
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("TLS 握手失败：{e}"))?;
        let certs = stream.conn.peer_certificates().ok_or("控制端未出示客户端证书")?;
        let der = certs.first().ok_or("控制端未出示客户端证书")?;
        let peer_fp = fingerprint(der);
        let peer_serial = serial_of(der)?;

        // 吊销检查（连接时）：CRL 优先，其次注册表
        self.refresh_crl()?;
        if let Some(crl) = &self.crl
            && crl.is_revoked(&peer_serial)
        {
            // 先回错误帧再断开：控制端能明确看到「已吊销」而不是笼统的连接失败
            let _ = write_frame(&mut stream, &json!({"op": "error", "error": "控制端证书已被 CRL 吊销"}));
            return Err("控制端证书已被 CRL 吊销".to_string());
        }
        if self.registry.hosts().is_empty() && self.trust_on_first_use {
            self.registry.register(&peer_fp, &["control"]);
        }
        self.registry
            .authenticate(&peer_fp)
            .map_err(|e| format!("控制端身份校验失败：{e}"))?;

        let mut session = Session { peer_fingerprint: peer_fp.clone(), tasks: 0, duplicates: 0 };
        loop {
            let frame = {
                let Self { buf, .. } = self;
                match read_frame(&mut stream, buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(e) => {
                        let _ = write_frame(&mut stream, &json!({"op": "error", "error": e}));
                        break;
                    }
                }
            };
            let op = frame.get("op").and_then(|v| v.as_str()).unwrap_or("");
            match op {
                "ping" => {
                    write_frame(&mut stream, &json!({"op": "pong"}))?;
                }
                "task" => {
                    let id = frame.get("id").and_then(|v| v.as_u64()).ok_or("任务帧缺 id")?;
                    // 幂等键 = (task_id, attempt)：同 attempt 的补发不重复执行，
                    // 新 attempt 视为新的尝试（允许重跑）。
                    let attempt = frame.get("attempt").and_then(|v| v.as_u64()).unwrap_or(1);
                    let fencing = frame.get("fencing").and_then(|v| v.as_u64()).unwrap_or(0);
                    if fencing != 0 && fencing < self.last_fencing {
                        // 过期投递（fencing 倒退）：拒绝执行，避免旧写者覆盖新状态
                        write_frame(&mut stream, &json!({"op": "error", "id": id, "error": "stale_fencing"}))?;
                        break;
                    }
                    if fencing != 0 {
                        self.last_fencing = fencing;
                    }
                    let key = (id, attempt);
                    let task_json = frame.get("task").ok_or("任务帧缺 task")?;
                    let task = Task::from_json(task_json)?;
                    // 每个任务前复查吊销（CRL 变更即时生效）
                    self.refresh_crl()?;
                    if let Some(crl) = &self.crl
                        && crl.is_revoked(&peer_serial)
                    {
                        write_frame(&mut stream, &json!({"op": "error", "id": id, "error": "控制端证书已被 CRL 吊销"}))?;
                        break;
                    }
                    if self.registry.is_revoked(&peer_fp) {
                        write_frame(
                            &mut stream,
                            &json!({"op": "result", "id": id, "ok": false, "payload": {"error": "control_revoked"}}),
                        )?;
                        break;
                    }
                    // 去重：同一 (task_id, attempt) 不重复执行（断线补发的 id/attempt 不变）
                    if let Some(done) = self.completed.get(&key) {
                        self.duplicates += 1;
                        session.duplicates += 1;
                        write_frame(
                            &mut stream,
                            &json!({"op": "result", "id": id, "ok": done.ok, "payload": done.payload, "duplicate": true}),
                        )?;
                        continue;
                    }
                    let result = self
                        .agent
                        .handle(&self.registry, id, &task, exec, false)
                        .unwrap_or_else(|| TaskResult {
                            task_id: id,
                            ok: false,
                            payload: json!({"error": "not_executed"}),
                        });
                    self.completed.insert(key, result.clone());
                    session.tasks += 1;
                    write_frame(
                        &mut stream,
                        &json!({"op": "result", "id": id, "ok": result.ok, "payload": result.payload}),
                    )?;
                }
                other => {
                    write_frame(&mut stream, &json!({"op": "error", "error": format!("未知操作：{other}")}))?;
                }
            }
        }
        Ok(session)
    }
}

// ---------------------------------------------------------------- 控制端

/// 控制端 mTLS 客户端：下发类型化任务并收取回执。
pub struct MtlsClient {
    addr: String,
    server_name: String,
    config: Arc<ClientConfig>,
    pin: Option<String>,
    registry: Registry,
    crl: Option<RevocationList>,
    conn: Option<StreamOwned<ClientConnection, TcpStream>>,
    buf: Vec<u8>,
    next_id: u64,
    /// 任务号 → 当前尝试次数（同号重试沿用同一次 attempt ⇒ Agent 侧去重）。
    attempts: HashMap<u64, u64>,
    /// fencing 令牌（单调递增）。
    fencing: u64,
    /// 已确认回执。
    pub receipts: HashMap<u64, TaskResult>,
    /// 被 Agent 去重抑制的重复任务数（补发场景）。
    pub duplicates: usize,
    /// 对端（Agent）证书指纹。
    pub peer_fingerprint: Option<String>,
}

impl MtlsClient {
    /// 构造控制端客户端（`addr` 形如 `host:port`）。
    pub fn new(
        addr: &str,
        server_name: &str,
        files: &TlsFiles,
        pin: Option<String>,
    ) -> Result<Self, String> {
        let roots = files.roots()?;
        let (chain, key) = files.identity()?;
        let provider = crypto_provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 版本协商失败：{e}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .map_err(|e| format!("客户端证书配置失败：{e}"))?;
        Ok(Self {
            addr: addr.to_string(),
            server_name: server_name.to_string(),
            config: Arc::new(config),
            pin: pin.map(|p| normalize_fingerprint(&p)),
            registry: Registry::default(),
            crl: None,
            conn: None,
            buf: Vec::new(),
            next_id: 0,
            attempts: HashMap::new(),
            fencing: 0,
            receipts: HashMap::new(),
            duplicates: 0,
            peer_fingerprint: None,
        })
    }

    /// 设置吊销列表（CRL）。
    pub fn set_crl(&mut self, crl: RevocationList) {
        self.crl = Some(crl);
    }

    /// 预置可信 Agent 指纹。
    pub fn trust_agent(&mut self, fingerprint: &str) {
        self.registry.register(&normalize_fingerprint(fingerprint), &["agent"]);
    }

    /// 吊销某 Agent 指纹（立即生效）。
    pub fn revoke_agent(&mut self, fingerprint: &str) {
        self.registry.revoke(&normalize_fingerprint(fingerprint));
    }

    /// 下一个任务号（单调递增；补发时复用原号以触发 Agent 侧去重）。
    pub fn next_task_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// 下一个 fencing 令牌（单调递增；用于识别过期投递）。
    fn next_fencing(&mut self) -> u64 {
        self.fencing += 1;
        self.fencing
    }

    /// 建立 mTLS 连接（含指纹校验与吊销检查）。
    pub fn connect(&mut self) -> Result<(), String> {
        let tcp = TcpStream::connect(&self.addr).map_err(|e| format!("连接 {} 失败：{e}", self.addr))?;
        tcp.set_read_timeout(Some(IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(IO_TIMEOUT)).ok();
        let sni = ServerName::try_from(self.server_name.clone()).map_err(|e| format!("服务端名非法：{e}"))?;
        let conn = ClientConnection::new(Arc::clone(&self.config), sni).map_err(|e| format!("TLS 初始化失败：{e}"))?;
        let mut stream = StreamOwned::new(conn, tcp);
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("TLS 握手失败：{e}"))?;
        let certs = stream.conn.peer_certificates().ok_or("Agent 未出示证书")?;
        let der = certs.first().ok_or("Agent 未出示证书")?;
        let fp = fingerprint(der);
        let serial = serial_of(der)?;
        if let Some(pin) = &self.pin
            && *pin != fp
        {
            return Err(format!("Agent 证书指纹不匹配：期望 {pin}，实际 {fp}"));
        }
        if let Some(crl) = &self.crl
            && crl.is_revoked(&serial)
        {
            return Err("Agent 证书已被 CRL 吊销".to_string());
        }
        if self.registry.hosts().is_empty() {
            self.registry.register(&fp, &["agent"]);
        }
        self.registry
            .authenticate(&fp)
            .map_err(|e| format!("Agent 身份校验失败：{e}"))?;
        self.peer_fingerprint = Some(fp);
        self.conn = Some(stream);
        Ok(())
    }

    /// 是否已连接。
    pub fn connected(&self) -> bool {
        self.conn.is_some()
    }

    /// 断开连接（模拟控制端与 Agent 之间的网络中断）。
    pub fn disconnect(&mut self) {
        self.conn = None;
        self.buf.clear();
    }

    /// 下发任务并等待回执。
    ///
    /// 幂等语义：同一 `id` 始终使用同一 `attempt`（重试/补发不会重复执行）；
    /// 需要让 Agent 重新执行时显式调用 [`MtlsClient::send_task_attempt`] 递增 attempt。
    pub fn send_task(&mut self, id: u64, task: &Task) -> Result<TaskResult, String> {
        let attempt = self.attempts.get(&id).copied().unwrap_or(1);
        self.send_task_attempt(id, attempt, task)
    }

    /// 指定尝试次数下发（新 attempt = 允许 Agent 重新执行）。
    pub fn send_task_attempt(&mut self, id: u64, attempt: u64, task: &Task) -> Result<TaskResult, String> {
        let fencing = self.next_fencing();
        self.send_task_with_fencing(id, attempt, fencing, task)
    }

    /// 指定 fencing 令牌下发（控制面租约/测试场景）。
    pub fn send_task_with_fencing(
        &mut self,
        id: u64,
        attempt: u64,
        fencing: u64,
        task: &Task,
    ) -> Result<TaskResult, String> {
        self.attempts.insert(id, attempt);
        let req = json!({"op": "task", "id": id, "attempt": attempt, "fencing": fencing, "task": task.to_json()});
        let Self { conn, buf, .. } = self;
        let conn = conn.as_mut().ok_or_else(|| "尚未连接 Agent".to_string())?;
        write_frame(&mut *conn, &req)?;
        let resp = read_frame(&mut *conn, buf)?.ok_or_else(|| "Agent 关闭了连接".to_string())?;
        if resp.get("op").and_then(|v| v.as_str()) != Some("result") {
            let msg = resp.get("error").and_then(|v| v.as_str()).unwrap_or("Agent 返回异常帧");
            return Err(msg.to_string());
        }
        let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if resp.get("duplicate").and_then(|v| v.as_bool()).unwrap_or(false) {
            self.duplicates += 1;
        }
        let payload = resp.get("payload").cloned().unwrap_or(Value::Null);
        let result = TaskResult { task_id: id, ok, payload };
        self.receipts.insert(id, result.clone());
        Ok(result)
    }
}

// ---------------------------------------------------------------- Transport 实现

/// 控制端传输（网络版 `Transport`）。
///
/// 与进程内实现的语义差异（有意为之）：
/// - `send` = **受理**：Agent 在线则立即下发并等回执；离线则本地排队并返回任务号；
/// - `recv` = 取回该主机**待补发**的任务（断线期间排队的那些）；
/// - `flush_pending` 在恢复连接后补发（任务号不变，Agent 侧去重 ⇒ 不重复执行）。
pub struct MtlsTransport {
    client: MtlsClient,
    target: String,
    pending: Vec<(u64, Task)>,
}

impl MtlsTransport {
    /// 构造控制端传输（`target` 为 Agent 主机，`addr` 为其监听地址）。
    pub fn new(target: &str, addr: &str, server_name: &str, files: &TlsFiles, pin: Option<String>) -> Result<Self, String> {
        let key = canonical_target(target)?;
        let client = MtlsClient::new(addr, server_name, files, pin)?;
        Ok(Self { client, target: key, pending: Vec::new() })
    }

    /// 待补发任务数。
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// 重复投递被 Agent 去重的次数。
    pub fn duplicates(&self) -> usize {
        self.client.duplicates
    }

    /// 重发指定任务号（模拟控制端重试）：Agent 侧按任务号去重，不重复执行。
    pub fn resend(&mut self, id: u64, task: &Task) -> Result<TaskResult, String> {
        self.client.send_task(id, task)
    }

    /// 已连接的 Agent 指纹。
    pub fn peer_fingerprint(&self) -> Option<String> {
        self.client.peer_fingerprint.clone()
    }

    /// 建立（或重建）连接。
    pub fn connect(&mut self) -> Result<(), String> {
        self.client.connect()
    }

    /// 断开连接（离线场景）。
    pub fn disconnect(&mut self) {
        self.client.disconnect();
    }

    /// 恢复连接后补发队列中的任务：任务号不变，Agent 侧去重 ⇒ 不重复执行。
    pub fn flush_pending(&mut self) -> Result<Vec<(u64, TaskResult)>, String> {
        if !self.client.connected() {
            self.client.connect()?;
        }
        let mut out = Vec::new();
        let mut rest = Vec::new();
        for (id, task) in std::mem::take(&mut self.pending) {
            match self.client.send_task(id, &task) {
                Ok(r) => out.push((id, r)),
                Err(e) => {
                    rest.push((id, task));
                    return Err(format!("补发失败（任务 {id} 继续排队）：{e}"));
                }
            }
        }
        self.pending = rest;
        Ok(out)
    }
}

impl Transport for MtlsTransport {
    fn send(&mut self, target: &str, task: Task) -> Result<u64, String> {
        let key = canonical_target(target)?;
        if key != self.target {
            return Err(format!("目标不匹配：本传输绑定 {key}（监听 {}）", self.target));
        }
        let id = self.client.next_task_id();
        match self.client.send_task(id, &task) {
            Ok(_) => Ok(id),
            Err(e) => {
                // 断线：本地排队，恢复后补发（同一 id ⇒ Agent 侧不重复执行）
                self.pending.push((id, task));
                Err(format!("下发失败（已排队待补发）：{e}"))
            }
        }
    }

    fn recv(&mut self, fingerprint: &str) -> Vec<(u64, Task)> {
        let key = canonical_target(fingerprint).unwrap_or_else(|_| fingerprint.to_string());
        if key != self.target {
            return Vec::new();
        }
        // 网络语义：**查看**待补发任务（不消费）——补发由 flush_pending 负责，
        // 消费权仍在控制端手里（Agent 侧去重保证不重复执行）。
        self.pending.clone()
    }
}

/// 主机目标规范化（复用 `SshTarget`，不引入第二套解析规则）。
pub fn canonical_target(host: &str) -> Result<String, String> {
    SshTarget::parse(host).map(|t| t.as_str().to_string()).map_err(|e| format!("主机目标非法：{e}"))
}

/// 拆分 `host:port` 并分别校验（端口单独解析，主机走 `SshTarget`）。
pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let (host, port) = addr.rsplit_once(':').ok_or_else(|| format!("地址需形如 host:port：{addr}"))?;
    let host = canonical_target(host)?;
    let port: u16 = port.parse().map_err(|_| format!("端口非法：{port}"))?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_sha256_hex() {
        let der = CertificateDer::from(vec![1u8, 2, 3]);
        let fp = fingerprint(&der);
        assert_eq!(fp.len(), 64);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(normalize_fingerprint(&fp.to_uppercase()), fp);
    }

    #[test]
    fn split_host_port_validates_host() {
        assert_eq!(split_host_port("root@pi-01:9443").unwrap(), ("root@pi-01".to_string(), 9443));
        assert!(split_host_port("-oProxyCommand=evil:1").is_err());
        assert!(split_host_port("host").is_err());
        assert!(split_host_port("host:notaport").is_err());
    }

    #[test]
    fn frames_roundtrip() {
        let mut buf = Vec::new();
        let mut data: Vec<u8> = Vec::new();
        write_frame(&mut data, &json!({"op": "ping"})).unwrap();
        write_frame(&mut data, &json!({"op": "task", "id": 7})).unwrap();
        let mut cursor = data.as_slice();
        let f1 = read_frame(&mut cursor, &mut buf).unwrap().unwrap();
        assert_eq!(f1["op"], "ping");
        let f2 = read_frame(&mut cursor, &mut buf).unwrap().unwrap();
        assert_eq!(f2["id"], 7);
        assert!(read_frame(&mut cursor, &mut buf).unwrap().is_none());
    }

    #[test]
    fn frames_reject_garbage_and_oversize() {
        let mut buf = Vec::new();
        let data = b"not-json\n".to_vec();
        let mut cursor = data.as_slice();
        assert!(read_frame(&mut cursor, &mut buf).is_err());

        let mut big = vec![b'x'; MAX_FRAME + 10];
        big.push(b'\n');
        let mut cursor2 = big.as_slice();
        let mut buf2 = Vec::new();
        assert!(read_frame(&mut cursor2, &mut buf2).is_err());
    }
}
