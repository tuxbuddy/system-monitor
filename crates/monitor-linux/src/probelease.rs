//! 探针租约读取端（probe.lease）：`docs/probe-ownership.md` §2.2（issue #50）。
//!
//! 租约由**宿主侧**（manage-agent，tuxbuddy/manage-agent#20）原子写入；
//! 本模块只读取与判定，不创建、不续约、不删除租约文件。
//!
//! 判定原则：**看不见的一律 fail closed**——文件存在但不可解析 / 缺必填字段时
//! 按占用处理，不假装空闲；过期与持有者退出的租约不拦截，但状态如实标注，
//! 不把「失效租约」报成「从未存在」。

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

/// 默认租约路径（与 probe-helper 同目录，见 probe-ownership.md §2.2）。
pub const DEFAULT_LEASE_PATH: &str = "/run/system-monitor-probe/probe.lease";

/// 租约路径：`SM_PROBE_LEASE` 可覆盖（单测与容器 e2e 用）。
pub fn lease_path() -> PathBuf {
    std::env::var("SM_PROBE_LEASE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LEASE_PATH))
}

/// 解析后的租约。JSON 容忍解析：`owner`、`expires_at` 必填，
/// `pid` / `probes` / `acquired_at` / `budget_bytes` 可选，未知字段忽略。
#[derive(Debug, Clone, PartialEq)]
pub struct Lease {
    pub owner: String,
    pub pid: Option<u32>,
    pub probes: Vec<String>,
    pub acquired_at: Option<String>,
    pub expires_at: String,
}

/// 租约状态机。
#[derive(Debug, Clone, PartialEq)]
pub enum LeaseState {
    /// 文件不存在：空闲。
    Free,
    /// 有效占用（未过期，且持有者 pid 存活或未提供 pid）。
    Held(Lease),
    /// 已过期：视为可复用，但如实标注。
    Expired(Lease),
    /// 持有者进程已退出：视为可复用，但如实标注。
    Stale(Lease),
    /// 不可解析 / 缺必填字段 / 读取失败：fail closed，按占用拦截。
    Invalid(String),
}

/// 解析租约 JSON（纯函数，供单测）。
pub fn parse_lease(text: &str) -> Result<Lease, String> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| format!("租约文件不是合法 JSON：{e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "租约文件顶层不是 JSON 对象".to_string())?;
    let owner = obj
        .get("owner")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "租约缺少 owner".to_string())?
        .to_string();
    let expires_at = obj
        .get("expires_at")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "租约缺少 expires_at".to_string())?
        .to_string();
    // 到期时间必须是 RFC3339 UTC（与证据契约同一解析口径），否则无法判定过期。
    if monitor_core::evidence::parse_rfc3339_utc(&expires_at).is_none() {
        return Err(format!("expires_at 不是 RFC3339 UTC：{expires_at}"));
    }
    let pid = obj
        .get("pid")
        .and_then(|x| x.as_u64())
        .filter(|&p| p <= u32::MAX as u64)
        .map(|p| p as u32);
    let probes = obj
        .get("probes")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let acquired_at = obj
        .get("acquired_at")
        .and_then(|x| x.as_str())
        .map(String::from);
    Ok(Lease {
        owner,
        pid,
        probes,
        acquired_at,
        expires_at,
    })
}

/// 状态判定（纯函数，注入当前纪元秒与 pid 存活判定，供单测）。
pub fn classify(
    lease: Result<Lease, String>,
    now_epoch: u64,
    pid_alive: impl Fn(u32) -> bool,
) -> LeaseState {
    match lease {
        Err(reason) => LeaseState::Invalid(reason),
        Ok(l) => {
            let expires = monitor_core::evidence::parse_rfc3339_utc(&l.expires_at).unwrap_or(0);
            if expires <= now_epoch {
                return LeaseState::Expired(l);
            }
            match l.pid {
                Some(pid) if !pid_alive(pid) => LeaseState::Stale(l),
                _ => LeaseState::Held(l),
            }
        }
    }
}

/// 读取并判定当前租约。
pub fn read() -> LeaseState {
    read_from(&lease_path())
}

/// 从指定路径读取并判定（供单测与 e2e）。
pub fn read_from(path: &Path) -> LeaseState {
    match std::fs::read_to_string(path) {
        Ok(text) => classify(parse_lease(&text), now_epoch(), pid_alive),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LeaseState::Free,
        Err(e) => LeaseState::Invalid(format!("租约文件读取失败：{e}")),
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pid_alive(pid: u32) -> bool {
    // Linux 用 /proc 判存活；macOS 等无 /proc 的平台退回 kill(pid, 0)
    // 存在性探测（不发信号；EPERM 也算存活——权限不足同样证明进程在）。
    // 此前所有平台都走 /proc，macOS 上恒判 stale（main 上 3 个租约用例红）。
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
}

impl LeaseState {
    /// 状态名（free / held / expired / stale / invalid）。
    pub fn state_name(&self) -> &'static str {
        match self {
            LeaseState::Free => "free",
            LeaseState::Held(_) => "held",
            LeaseState::Expired(_) => "expired",
            LeaseState::Stale(_) => "stale",
            LeaseState::Invalid(_) => "invalid",
        }
    }

    /// 请求挂载 `symbol` 与租约冲突时返回拒绝原因（`quality=unsupported` + reason）。
    ///
    /// - `held`：租约未列出探针范围 → 按互斥整体拦截（fail closed）；
    ///   列出了范围 → 仅目标符号在占用列表内才拦截，未冲突符号不误拦；
    /// - `invalid`：一律拦截（fail closed）；
    /// - `free` / `expired` / `stale`：不拦截。
    pub fn conflict(&self, symbol: &str) -> Option<String> {
        match self {
            LeaseState::Held(l) => {
                if l.probes.is_empty() {
                    Some(format!(
                        "quality=unsupported: 探针 {symbol} 挂载被拒——reason: {} 持有租约且未列出探针范围，按互斥处理（pid {}，到期 {}，probe.lease）",
                        l.owner,
                        l.pid.map(|p| p.to_string()).unwrap_or_else(|| "未知".to_string()),
                        l.expires_at,
                    ))
                } else if l.probes.iter().any(|p| p == symbol) {
                    Some(format!(
                        "quality=unsupported: 探针 {symbol} 挂载被拒——reason: 目标符号已被 {} 的租约占用（pid {}，到期 {}，probe.lease）",
                        l.owner,
                        l.pid.map(|p| p.to_string()).unwrap_or_else(|| "未知".to_string()),
                        l.expires_at,
                    ))
                } else {
                    None
                }
            }
            LeaseState::Invalid(reason) => Some(format!(
                "quality=unsupported: 探针 {symbol} 挂载被拒——reason: 租约文件不可用（{reason}），按 fail closed 处理（{}）",
                lease_path().display()
            )),
            _ => None,
        }
    }

    /// 从 helper `lease` 命令返回的状态块重建租约状态（#55 远端链路）。
    ///
    /// 与 `to_json` 互为逆变换（`acquired_at` 不在报告面，重建为 `None`）；
    /// 远端与本机走同一套 `conflict` 判定，不写第二套口径。
    pub fn from_json(v: &Value) -> Result<LeaseState, String> {
        let state = v
            .get("state")
            .and_then(|x| x.as_str())
            .ok_or_else(|| "租约状态块缺少 state".to_string())?;
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        match state {
            "free" => Ok(LeaseState::Free),
            "invalid" => Ok(LeaseState::Invalid(reason)),
            "held" | "expired" | "stale" => {
                let owner = v
                    .get("owner")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "租约状态块缺少 owner".to_string())?
                    .to_string();
                let pid = v
                    .get("pid")
                    .and_then(|x| x.as_u64())
                    .filter(|&p| p <= u32::MAX as u64)
                    .map(|p| p as u32);
                let probes = v
                    .get("probes")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|i| i.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let expires_at = v
                    .get("expires_at")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let lease = Lease {
                    owner,
                    pid,
                    probes,
                    acquired_at: None,
                    expires_at,
                };
                Ok(match state {
                    "held" => LeaseState::Held(lease),
                    "expired" => LeaseState::Expired(lease),
                    _ => LeaseState::Stale(lease),
                })
            }
            other => Err(format!("未知租约状态：{other}")),
        }
    }

    /// 供 `ebpf_doctor` / `probe_attach` payload 的状态块。
    pub fn to_json(&self) -> Value {
        let path = lease_path().display().to_string();
        match self {
            LeaseState::Free => json!({ "state": "free", "path": path }),
            LeaseState::Held(l) => json!({
                "state": "held",
                "path": path,
                "owner": l.owner,
                "pid": l.pid,
                "probes": l.probes,
                "expires_at": l.expires_at,
                "reason": "租约有效：同符号探针挂载将被拒绝（quality=unsupported）",
            }),
            LeaseState::Expired(l) => json!({
                "state": "expired",
                "path": path,
                "owner": l.owner,
                "expires_at": l.expires_at,
                "reason": "租约已过期：视为可复用，不再拦截挂载",
            }),
            LeaseState::Stale(l) => json!({
                "state": "stale",
                "path": path,
                "owner": l.owner,
                "pid": l.pid,
                "reason": "持有者进程已退出：租约视为失效，不再拦截挂载",
            }),
            LeaseState::Invalid(reason) => json!({
                "state": "invalid",
                "path": path,
                "reason": format!("租约不可用，按 fail closed 拦截挂载：{reason}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FUTURE: &str = "2999-01-01T00:00:00Z";
    const PAST: &str = "2020-01-01T00:00:00Z";

    fn alive(_: u32) -> bool {
        true
    }
    fn dead(_: u32) -> bool {
        false
    }

    #[test]
    fn parses_minimal_lease_and_ignores_unknown_fields() {
        let l = parse_lease(r#"{"owner":"manage-agent/ebpf-sensor","expires_at":"2999-01-01T00:00:00Z","extra":1}"#)
            .expect("最小租约应可解析");
        assert_eq!(l.owner, "manage-agent/ebpf-sensor");
        assert_eq!(l.expires_at, FUTURE);
        assert_eq!(l.pid, None);
        assert!(l.probes.is_empty());
    }

    #[test]
    fn parses_optional_fields() {
        let l = parse_lease(
            r#"{"owner":"h","pid":42,"probes":["vfs_read","sched:sched_switch"],
                "acquired_at":"2026-12-13T00:00:00Z","expires_at":"2999-01-01T00:00:00Z"}"#,
        )
        .expect("应可解析");
        assert_eq!(l.pid, Some(42));
        assert_eq!(l.probes, vec!["vfs_read", "sched:sched_switch"]);
        assert_eq!(l.acquired_at.as_deref(), Some("2026-12-13T00:00:00Z"));
    }

    #[test]
    fn rejects_missing_or_malformed_required_fields() {
        assert!(parse_lease("not json").is_err());
        assert!(parse_lease("[1,2]").is_err());
        assert!(parse_lease(r#"{"expires_at":"2999-01-01T00:00:00Z"}"#).is_err(), "缺 owner");
        assert!(parse_lease(r#"{"owner":"h"}"#).is_err(), "缺 expires_at");
        assert!(
            parse_lease(r#"{"owner":"h","expires_at":"tomorrow"}"#).is_err(),
            "expires_at 非 RFC3339 UTC"
        );
    }

    #[test]
    fn classify_states() {
        // now = 1_600_000_000（2020-09），晚于 PAST（2020-01）、早于 FUTURE（2999）
        const NOW: u64 = 1_600_000_000;
        let ok = parse_lease(&format!(r#"{{"owner":"h","pid":7,"expires_at":"{FUTURE}"}}"#))
            .unwrap();
        assert_eq!(classify(Ok(ok.clone()), NOW, alive), LeaseState::Held(ok.clone()));
        assert_eq!(classify(Ok(ok.clone()), NOW, dead), LeaseState::Stale(ok));
        let expired =
            parse_lease(&format!(r#"{{"owner":"h","expires_at":"{PAST}"}}"#)).unwrap();
        assert!(matches!(
            classify(Ok(expired), NOW, alive),
            LeaseState::Expired(_)
        ));
        assert_eq!(
            classify(Err("坏".into()), NOW, alive),
            LeaseState::Invalid("坏".into())
        );
    }

    #[test]
    fn conflict_rules_fail_closed() {
        let held_listed = LeaseState::Held(
            parse_lease(&format!(
                r#"{{"owner":"ma","pid":7,"probes":["vfs_read"],"expires_at":"{FUTURE}"}}"#
            ))
            .unwrap(),
        );
        let held_scopeless =
            LeaseState::Held(parse_lease(&format!(r#"{{"owner":"ma","expires_at":"{FUTURE}"}}"#)).unwrap());
        let expired =
            LeaseState::Expired(parse_lease(&format!(r#"{{"owner":"ma","expires_at":"{PAST}"}}"#)).unwrap());
        let stale = LeaseState::Stale(
            parse_lease(&format!(r#"{{"owner":"ma","pid":7,"expires_at":"{FUTURE}"}}"#)).unwrap(),
        );
        let invalid = LeaseState::Invalid("坏".into());

        // 列出范围：冲突符号拦截、未冲突符号放行
        let r = held_listed.conflict("vfs_read").expect("冲突应拦截");
        assert!(r.starts_with("quality=unsupported"), "{r}");
        assert!(r.contains("ma") && r.contains("probe.lease"), "{r}");
        assert!(held_listed.conflict("do_sys_open").is_none(), "未冲突符号不误拦");
        // 未列出范围：整体拦截（fail closed）
        assert!(held_scopeless.conflict("do_sys_open").is_some(), "范围未知按互斥处理");
        // 过期 / 失效 / 空闲：不拦截
        assert!(expired.conflict("vfs_read").is_none());
        assert!(stale.conflict("vfs_read").is_none());
        assert!(LeaseState::Free.conflict("vfs_read").is_none());
        // 不可解析：一律拦截
        let r = invalid.conflict("vfs_read").expect("invalid 应拦截");
        assert!(r.starts_with("quality=unsupported") && r.contains("fail closed"), "{r}");
    }

    #[test]
    fn read_from_missing_file_is_free_and_json_shape() {
        let p = std::env::temp_dir().join(format!("sm-lease-none-{}", std::process::id()));
        assert_eq!(read_from(&p), LeaseState::Free);
        let j = LeaseState::Free.to_json();
        assert_eq!(j["state"], "free");
        assert!(j["path"].as_str().is_some());
    }

    #[test]
    fn read_from_real_file_classifies_held() {
        let p = std::env::temp_dir().join(format!("sm-lease-held-{}.json", std::process::id()));
        std::fs::write(
            &p,
            format!(
                r#"{{"owner":"manage-agent/ebpf-sensor","pid":{},"probes":["vfs_read"],"expires_at":"{FUTURE}"}}"#,
                std::process::id()
            ),
        )
        .unwrap();
        let st = read_from(&p);
        assert_eq!(st.state_name(), "held");
        assert!(st.conflict("vfs_read").is_some());
        assert!(st.conflict("other").is_none());
        let j = st.to_json();
        assert_eq!(j["owner"], "manage-agent/ebpf-sensor");
        assert_eq!(j["pid"], std::process::id());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn json_round_trip_preserves_state_and_conflict() {
        let cases = vec![
            LeaseState::Free,
            LeaseState::Invalid("坏".into()),
            LeaseState::Held(
                parse_lease(&format!(
                    r#"{{"owner":"ma","pid":7,"probes":["vfs_read"],"expires_at":"{FUTURE}"}}"#
                ))
                .unwrap(),
            ),
            LeaseState::Expired(
                parse_lease(&format!(r#"{{"owner":"ma","expires_at":"{PAST}"}}"#)).unwrap(),
            ),
            LeaseState::Stale(
                parse_lease(&format!(r#"{{"owner":"ma","pid":9,"expires_at":"{FUTURE}"}}"#)).unwrap(),
            ),
        ];
        for c in cases {
            let back = LeaseState::from_json(&c.to_json()).expect("逆变换应成功");
            assert_eq!(back.state_name(), c.state_name());
            for sym in ["vfs_read", "do_sys_open"] {
                assert_eq!(
                    back.conflict(sym).is_some(),
                    c.conflict(sym).is_some(),
                    "{} / {sym} 冲突判定必须一致",
                    c.state_name()
                );
            }
        }
        assert!(LeaseState::from_json(&json!({})).is_err(), "缺 state 必须拒");
        assert!(
            LeaseState::from_json(&json!({"state":"held"})).is_err(),
            "held 缺 owner 必须拒"
        );
        assert!(
            LeaseState::from_json(&json!({"state":"nope"})).is_err(),
            "未知状态必须拒"
        );
    }

    #[test]
    fn read_from_corrupt_file_is_invalid_fail_closed() {
        let p = std::env::temp_dir().join(format!("sm-lease-bad-{}.json", std::process::id()));
        std::fs::write(&p, "{oops").unwrap();
        let st = read_from(&p);
        assert_eq!(st.state_name(), "invalid");
        assert!(st.conflict("anything").is_some(), "损坏租约必须 fail closed");
        let _ = std::fs::remove_file(&p);
    }
}
