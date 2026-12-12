//! 本地 PKI 生成（测试与示例共用；用 `#[path]` / `include!` 引入）。
//!
//! 生成：CA（自签，含 CRL 签名用途）+ Agent 证书（服务端/客户端双用途）
//! + 控制端证书，以及吊销控制端证书的 CRL。
//!
//! 仅用于本地验证与演示；生产环境的证书由控制面（manage-service）签发。

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertifiedIssuer, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
    SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// 生成的 PKI 材料。
pub struct Pki {
    pub dir: PathBuf,
    pub ca_cert: PathBuf,
    pub agent_cert: PathBuf,
    pub agent_key: PathBuf,
    pub control_cert: PathBuf,
    pub control_key: PathBuf,
    pub crl: PathBuf,
    /// Agent 证书 SHA-256 指纹（小写十六进制）。
    pub agent_fingerprint: String,
    /// 控制端证书 SHA-256 指纹。
    pub control_fingerprint: String,
}

/// 生成 PKI；`revoke_control=true` 时签发吊销控制端证书的 CRL。
pub fn generate(dir: &Path, revoke_control: bool) -> Result<Pki, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("创建目录失败：{e}"))?;
    let e = |err: rcgen::Error| err.to_string();

    // ---- CA ----
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(e)?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "system-monitor local CA");
    ca_params.distinguished_name.push(DnType::OrganizationName, "tuxbuddy");
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate().map_err(e)?;
    // rcgen 0.14：CertifiedIssuer 同时持有 CA 证书与签发身份（证书 + 密钥）
    let ca_cert = CertifiedIssuer::self_signed(ca_params, ca_key).map_err(e)?;

    // ---- Agent（服务端：接受控制端连接；同时可作为客户端）----
    let agent_key = KeyPair::generate().map_err(e)?;
    let mut agent_params = CertificateParams::new(vec!["agent".to_string()]).map_err(e)?;
    agent_params.distinguished_name.push(DnType::CommonName, "agent");
    agent_params.serial_number = Some(SerialNumber::from(1u64));
    agent_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    agent_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let agent_cert = agent_params.signed_by(&agent_key, &ca_cert).map_err(e)?;

    // ---- 控制端（客户端）----
    let control_key = KeyPair::generate().map_err(e)?;
    let mut control_params = CertificateParams::new(vec!["control".to_string()]).map_err(e)?;
    control_params.distinguished_name.push(DnType::CommonName, "control");
    control_params.serial_number = Some(SerialNumber::from(2u64));
    control_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    control_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    let control_cert = control_params.signed_by(&control_key, &ca_cert).map_err(e)?;

    // ---- 落盘 ----
    let ca_cert_path = dir.join("ca.crt");
    let agent_cert_path = dir.join("agent.crt");
    let agent_key_path = dir.join("agent.key");
    let control_cert_path = dir.join("control.crt");
    let control_key_path = dir.join("control.key");
    let crl_path = dir.join("control.crl");
    let w = |p: &Path, data: String| -> Result<(), String> {
        std::fs::write(p, data).map_err(|err| format!("写入 {} 失败：{err}", p.display()))
    };
    w(&ca_cert_path, ca_cert.pem())?;
    w(&agent_cert_path, agent_cert.pem())?;
    w(&agent_key_path, agent_key.serialize_pem())?;
    w(&control_cert_path, control_cert.pem())?;
    w(&control_key_path, control_key.serialize_pem())?;

    // ---- CRL（吊销控制端证书时生效）----
    let mut revoked_certs = Vec::new();
    if revoke_control {
        revoked_certs.push(RevokedCertParams {
            serial_number: SerialNumber::from(2u64),
            revocation_time: OffsetDateTime::now_utc(),
            reason_code: Some(RevocationReason::KeyCompromise),
            invalidity_date: None,
        });
    }
    let now = OffsetDateTime::now_utc();
    let crl = CertificateRevocationListParams {
        this_update: now,
        next_update: now + Duration::days(30),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca_cert)
    .map_err(e)?;
    w(&crl_path, crl.pem().map_err(e)?)?;

    Ok(Pki {
        dir: dir.to_path_buf(),
        ca_cert: ca_cert_path,
        agent_cert: agent_cert_path,
        agent_key: agent_key_path,
        control_cert: control_cert_path,
        control_key: control_key_path,
        crl: crl_path,
        agent_fingerprint: sha256_hex(agent_cert.der().as_ref()),
        control_fingerprint: sha256_hex(control_cert.der().as_ref()),
    })
}

/// SHA-256 十六进制指纹。
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
