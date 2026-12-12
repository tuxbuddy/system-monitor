//! 证据契约（#39）：诊断证据的结构化表达。
//!
//! 契约字段（对齐组织级 Evidence Contract）：
//! `evidence_id` / `resource_id` / `source` / `kind` / `observed_at` /
//! `value` / `unit` / `window` / `quality` / `reason` / `artifact_ref`
//!
//! 三条硬规则（与仓库「不伪造能力」不变量一致）：
//!
//! 1. **质量必须显式**：`quality=valid` 必须带 `value`；`stale`/`unsupported`/`error`
//!    必须带 `reason`（说明为什么不是正常值）。采集失败、能力不支持、采样过期
//!    不允许伪装成 0 或「看起来正常」的读数。
//! 2. **资源必须绑定**：`resource_id` 必填。多主机场景下证据要能归因到具体资源，
//!    聚合时按资源分组，不串味。
//! 3. **时间必须可判**：`observed_at` 为 RFC3339 UTC（秒精度）。
//!
//! 本模块是纯逻辑（无 IO、无系统调用），便于单测与跨层复用。

use serde_json::{json, Value};

/// 证据质量：有效 / 采样过期 / 能力不支持 / 采集出错。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// 正常读数：必须有 `value`。
    Valid,
    /// 采样过期（拿到的是旧值）：必须说明过期原因。
    Stale,
    /// 能力不支持（内核/平台未提供）：必须说明不支持的原因。
    Unsupported,
    /// 采集失败：必须说明失败原因。
    Error,
}

impl Quality {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Stale => "stale",
            Self::Unsupported => "unsupported",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "valid" => Some(Self::Valid),
            "stale" => Some(Self::Stale),
            "unsupported" => Some(Self::Unsupported),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// 是否携带正常读数（只有 valid 才是「正常的值」）。
    pub fn is_valid(self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// 契约校验失败原因。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    EmptyEvidenceId,
    BadEvidenceId,
    EmptyResourceId,
    EmptySource,
    BadKind,
    BadObservedAt,
    MissingValue,
    MissingReason,
    BadValue,
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyEvidenceId => write!(f, "evidence_id 不能为空"),
            Self::BadEvidenceId => write!(f, "evidence_id 需形如 ev_001（ev_ + 数字）"),
            Self::EmptyResourceId => write!(f, "resource_id 不能为空：证据必须绑定到具体资源"),
            Self::EmptySource => write!(f, "source 不能为空"),
            Self::BadKind => write!(f, "kind 需形如 cpu.throttling（小写命名空间.指标）"),
            Self::BadObservedAt => write!(f, "observed_at 需为 RFC3339 UTC（如 2026-12-12T00:00:00Z）"),
            Self::MissingValue => write!(f, "quality=valid 必须带 value：没有读数就不能声称正常"),
            Self::MissingReason => write!(f, "quality 非 valid 时必须带 reason：说明为什么不是正常值"),
            Self::BadValue => write!(f, "value 只接受数值或字符串"),
        }
    }
}

/// 一条结构化证据。
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceRecord {
    /// 证据编号：`ev_001` 形态（会话内唯一）。
    pub evidence_id: String,
    /// 资源标识：对齐 manage-service 的 Resource Contract（多主机归因用）。
    pub resource_id: String,
    /// 采集来源（`system-monitor` / `/proc/stat` / 远端主机名等）。
    pub source: String,
    /// 指标种类：`cpu.throttling` / `psi.cpu.some` / `memory.pressure`。
    pub kind: String,
    /// 观测时刻：RFC3339 UTC。
    pub observed_at: String,
    /// 读数：数值或字符串；`quality=valid` 时必填。
    pub value: Option<Value>,
    /// 单位（`percent` / `bytes` / `count` / `none`）。
    pub unit: Option<String>,
    /// 统计窗口（`5m` / `1h` / `instant`）。
    pub window: Option<String>,
    /// 质量标记。
    pub quality: Quality,
    /// 非 valid 时的原因（valid 时必须为空）。
    pub reason: Option<String>,
    /// 产物引用（截图/日志片段/采集 ID）。
    pub artifact_ref: Option<String>,
}

impl EvidenceRecord {
    /// 构造一条新证据（`observed_at` 取当前 UTC，`quality=valid`）。
    pub fn new(evidence_id: &str, resource_id: &str, source: &str, kind: &str) -> Self {
        Self {
            evidence_id: evidence_id.to_string(),
            resource_id: resource_id.to_string(),
            source: source.to_string(),
            kind: kind.to_string(),
            observed_at: rfc3339_utc(unix_now()),
            value: None,
            unit: None,
            window: None,
            quality: Quality::Valid,
            reason: None,
            artifact_ref: None,
        }
    }

    /// 契约校验：见模块头部三条硬规则。
    pub fn validate(&self) -> Result<(), EvidenceError> {
        if self.evidence_id.trim().is_empty() {
            return Err(EvidenceError::EmptyEvidenceId);
        }
        if !is_valid_evidence_id(&self.evidence_id) {
            return Err(EvidenceError::BadEvidenceId);
        }
        if self.resource_id.trim().is_empty() {
            return Err(EvidenceError::EmptyResourceId);
        }
        if self.source.trim().is_empty() {
            return Err(EvidenceError::EmptySource);
        }
        if !is_valid_kind(&self.kind) {
            return Err(EvidenceError::BadKind);
        }
        if parse_rfc3339_utc(&self.observed_at).is_none() {
            return Err(EvidenceError::BadObservedAt);
        }
        match self.value.as_ref() {
            Some(Value::Number(_)) | Some(Value::String(_)) => {}
            Some(_) => return Err(EvidenceError::BadValue),
            None => {}
        }
        if self.quality.is_valid() {
            if self.value.is_none() {
                return Err(EvidenceError::MissingValue);
            }
            if self.reason.as_ref().is_some_and(|r| !r.trim().is_empty()) {
                return Err(EvidenceError::MissingReason);
            }
        } else if self.reason.as_ref().is_none_or(|r| r.trim().is_empty()) {
            return Err(EvidenceError::MissingReason);
        }
        Ok(())
    }

    /// 契约 JSON 视图（字段名与 Evidence Contract 一致）。
    pub fn to_json(&self) -> Value {
        json!({
            "evidence_id": self.evidence_id,
            "resource_id": self.resource_id,
            "source": self.source,
            "kind": self.kind,
            "observed_at": self.observed_at,
            "value": self.value,
            "unit": self.unit,
            "window": self.window,
            "quality": self.quality.as_str(),
            "reason": self.reason,
            "artifact_ref": self.artifact_ref,
        })
    }

    /// 从 JSON 读回（缺字段安全降级为 `None`；校验交由调用方显式执行）。
    pub fn from_json(v: &Value) -> Option<Self> {
        let evidence_id = v.get("evidence_id")?.as_str()?.to_string();
        let resource_id = v.get("resource_id")?.as_str()?.to_string();
        let source = v.get("source")?.as_str()?.to_string();
        let kind = v.get("kind")?.as_str()?.to_string();
        let observed_at = v.get("observed_at")?.as_str()?.to_string();
        let value = v.get("value").cloned().filter(|x| !x.is_null());
        let unit = v.get("unit").and_then(|x| x.as_str()).map(String::from);
        let window = v.get("window").and_then(|x| x.as_str()).map(String::from);
        let quality = Quality::parse(v.get("quality")?.as_str()?)?;
        let reason = v.get("reason").and_then(|x| x.as_str()).map(String::from);
        let artifact_ref = v.get("artifact_ref").and_then(|x| x.as_str()).map(String::from);
        Some(Self {
            evidence_id,
            resource_id,
            source,
            kind,
            observed_at,
            value,
            unit,
            window,
            quality,
            reason,
            artifact_ref,
        })
    }
}

/// 资源维度汇总：证据按资源聚合后的计数视图。
#[derive(Clone, Debug, PartialEq)]
pub struct ResourceSummary {
    pub resource_id: String,
    pub total: usize,
    pub valid: usize,
    pub stale: usize,
    pub unsupported: usize,
    pub error: usize,
    /// 该资源出现过的指标种类（去重、升序）。
    pub kinds: Vec<String>,
}

impl ResourceSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "resource_id": self.resource_id,
            "total": self.total,
            "valid": self.valid,
            "stale": self.stale,
            "unsupported": self.unsupported,
            "error": self.error,
            "kinds": self.kinds,
        })
    }
}

/// 按 `resource_id` 聚合证据：多主机场景不串味（每条证据只计入自己的资源）。
pub fn aggregate_by_resource(records: &[EvidenceRecord]) -> Vec<ResourceSummary> {
    let mut order: Vec<String> = Vec::new();
    let mut map: std::collections::BTreeMap<String, ResourceSummary> = std::collections::BTreeMap::new();
    for r in records {
        if !map.contains_key(&r.resource_id) {
            order.push(r.resource_id.clone());
            map.insert(
                r.resource_id.clone(),
                ResourceSummary {
                    resource_id: r.resource_id.clone(),
                    total: 0,
                    valid: 0,
                    stale: 0,
                    unsupported: 0,
                    error: 0,
                    kinds: Vec::new(),
                },
            );
        }
        let s = map.get_mut(&r.resource_id).expect("刚插入");
        s.total += 1;
        match r.quality {
            Quality::Valid => s.valid += 1,
            Quality::Stale => s.stale += 1,
            Quality::Unsupported => s.unsupported += 1,
            Quality::Error => s.error += 1,
        }
        if !s.kinds.contains(&r.kind) {
            s.kinds.push(r.kind.clone());
        }
    }
    let mut out: Vec<ResourceSummary> = order.into_iter().filter_map(|id| map.remove(&id)).collect();
    for s in out.iter_mut() {
        s.kinds.sort();
    }
    out
}

/// 证据编号：`ev_001` / `ev_012`（会话内序号）。
pub fn evidence_id(seq: u64) -> String {
    format!("ev_{seq:03}")
}

/// `evidence_id` 形态校验：`ev_` + 至少一位数字。
pub fn is_valid_evidence_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("ev_") else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
}

/// `kind` 形态校验：`小写.小写`（至少一段点号），允许下划线与数字。
pub fn is_valid_kind(kind: &str) -> bool {
    let mut parts = kind.split('.');
    let mut n = 0;
    for p in parts.by_ref() {
        n += 1;
        if p.is_empty() {
            return false;
        }
        let mut chars = p.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !first.is_ascii_lowercase() {
            return false;
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return false;
        }
    }
    n >= 2
}

/// 主机 → 资源标识：`user@host` / `host` → `res_<sanitized>`。
/// 多主机场景下同一台机器总是得到同一 `resource_id`。
pub fn resource_id_for_host(host: &str) -> String {
    let mut out = String::from("res_");
    for c in host.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else {
            // 其它字符统一折叠成下划线（点/横线/下划线/at 都不破坏资源标识可读性）
            out.push('_');
        }
    }
    out
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Unix 秒 → RFC3339 UTC（`2026-12-12T00:00:00Z`）。
pub fn rfc3339_utc(unix: u64) -> String {
    let days = (unix / 86400) as i64;
    let secs_of_day = unix % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

/// 当前时刻（RFC3339 UTC）。
pub fn now_rfc3339_utc() -> String {
    rfc3339_utc(unix_now())
}

/// RFC3339 UTC → Unix 秒（只接受 `YYYY-MM-DDTHH:MM:SSZ` 形态）。
pub fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let part = s.get(r)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse::<i64>().ok()
    };
    let y = num(0..4)?;
    let mo = num(5..7)?;
    let d = num(8..10)?;
    let h = num(11..13)?;
    let mi = num(14..16)?;
    let se = num(17..19)?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let days = days_from_civil(y, mo as u32, d as u32);
    let total = days * 86400 + h * 3600 + mi * 60 + se;
    if total < 0 {
        return None;
    }
    Some(total as u64)
}

/// Howard Hinnant 的 civil_from_days 算法（公历 ↔ 纪元日）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Howard Hinnant 的 days_from_civil 算法。
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_record() -> EvidenceRecord {
        let mut r = EvidenceRecord::new("ev_001", "res_local", "system-monitor", "cpu.throttling");
        r.value = Some(json!(35.2));
        r.unit = Some("percent".into());
        r.window = Some("5m".into());
        r.observed_at = "2026-12-12T00:00:00Z".into();
        r
    }

    #[test]
    fn valid_record_passes() {
        let r = valid_record();
        assert!(r.validate().is_ok(), "{:?}", r.validate());
        let j = r.to_json();
        assert_eq!(j["evidence_id"], "ev_001");
        assert_eq!(j["quality"], "valid");
        assert_eq!(j["value"], 35.2);
        assert_eq!(j["unit"], "percent");
        assert_eq!(j["window"], "5m");
        assert_eq!(j["observed_at"], "2026-12-12T00:00:00Z");
    }

    #[test]
    fn valid_without_value_is_rejected() {
        let mut r = valid_record();
        r.value = None;
        assert_eq!(r.validate(), Err(EvidenceError::MissingValue));
    }

    #[test]
    fn non_valid_quality_requires_reason() {
        for q in [Quality::Stale, Quality::Unsupported, Quality::Error] {
            let mut r = valid_record();
            r.quality = q;
            r.reason = None;
            assert_eq!(r.validate(), Err(EvidenceError::MissingReason), "{:?}", q);
            r.reason = Some("内核未启用 PSI".into());
            assert!(r.validate().is_ok(), "{:?}", q);
        }
    }

    #[test]
    fn resource_id_is_required() {
        let mut r = valid_record();
        r.resource_id = "  ".into();
        assert_eq!(r.validate(), Err(EvidenceError::EmptyResourceId));
    }

    #[test]
    fn kind_must_be_namespaced() {
        let mut r = valid_record();
        r.kind = "cpu".into();
        assert_eq!(r.validate(), Err(EvidenceError::BadKind));
        r.kind = "CPU.Throttling".into();
        assert_eq!(r.validate(), Err(EvidenceError::BadKind));
        r.kind = "psi.cpu.some".into();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn observed_at_must_be_rfc3339_utc() {
        let mut r = valid_record();
        r.observed_at = "2026-12-12 00:00:00".into();
        assert_eq!(r.validate(), Err(EvidenceError::BadObservedAt));
        r.observed_at = "2026-12-12T00:00:00+08:00".into();
        assert_eq!(r.validate(), Err(EvidenceError::BadObservedAt));
    }

    #[test]
    fn evidence_id_shape() {
        assert!(is_valid_evidence_id("ev_001"));
        assert!(is_valid_evidence_id("ev_1234"));
        assert!(!is_valid_evidence_id("ev_"));
        assert!(!is_valid_evidence_id("e1"));
        assert!(!is_valid_evidence_id("ev_00a"));
        assert_eq!(evidence_id(1), "ev_001");
        assert_eq!(evidence_id(42), "ev_042");
    }

    #[test]
    fn resource_id_for_host_is_stable_and_distinct() {
        assert_eq!(resource_id_for_host("root@pi-01"), "res_root_pi_01");
        assert_eq!(resource_id_for_host("root@pi-01"), resource_id_for_host("root@pi-01"));
        assert_ne!(resource_id_for_host("root@pi-01"), resource_id_for_host("root@pi-02"));
    }

    #[test]
    fn aggregation_keeps_resources_separate() {
        let mut a = valid_record();
        a.resource_id = "res_a".into();
        let mut b = valid_record();
        b.resource_id = "res_b".into();
        b.quality = Quality::Unsupported;
        b.reason = Some("内核未提供 cgroup 统计".into());
        b.value = None;
        let agg = aggregate_by_resource(&[a.clone(), b.clone()]);
        assert_eq!(agg.len(), 2);
        let ra = agg.iter().find(|s| s.resource_id == "res_a").unwrap();
        assert_eq!(ra.total, 1);
        assert_eq!(ra.valid, 1);
        let rb = agg.iter().find(|s| s.resource_id == "res_b").unwrap();
        assert_eq!(rb.total, 1);
        assert_eq!(rb.unsupported, 1);
        assert_eq!(rb.valid, 0);
    }

    #[test]
    fn json_roundtrip() {
        let r = valid_record();
        let back = EvidenceRecord::from_json(&r.to_json()).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn rfc3339_conversion() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(1_764_460_800), "2025-11-30T00:00:00Z");
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339_utc("2025-11-30T00:00:00Z"), Some(1_764_460_800));
        assert_eq!(parse_rfc3339_utc("2025-11-30T00:00:00"), None);
        assert_eq!(parse_rfc3339_utc("bad"), None);
        // 往返一致
        for u in [0u64, 1, 1_000_000_000, 1_764_988_800, 2_000_000_000] {
            assert_eq!(parse_rfc3339_utc(&rfc3339_utc(u)), Some(u), "u={u}");
        }
    }
}
