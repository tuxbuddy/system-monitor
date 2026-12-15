//! 共享 BPF 事件契约（#43）：与 manage-agent 的 ebpf-sensor 对齐的线格式、
//! kind 命名表与直方图桶定义。
//!
//! 单一真相源分三层：
//! - 本模块：Rust 侧的字段规则、kind 与单位（可执行、可单测）；
//! - 机器可读契约：docs/superpowers/specs/2026-12-12-bpf-event-schema.json；
//! - 黄金向量：docs/superpowers/specs/2026-12-12-bpf-event-vectors.json。
//!
//! Rust 与 Go 两侧跑同一份向量（跨语言解析一致性测试；Go 参考实现见
//! interop/bpf-schema-go/），避免两侧各写一套解析器后悄悄漂移。
//! 校验失败用**稳定错误码**表达（见 EventError::code），中文说明只用于展示，
//! 不参与一致性判定。
//!
//! 边界：本模块只定义与校验线格式，不加载 BPF 程序、不采集内核数据；
//! 事件由 BPF 侧产出（system-monitor 的 eBPF 实验，或 manage-agent 的
//! ebpf-sensor），再按证据契约落到 EvidenceRecord。

use serde_json::{json, Value};

use crate::evidence::{self, EvidenceRecord, Quality};

/// 线格式版本标识（两侧必须一致）。
pub const SCHEMA_ID: &str = "bpf-event/v1";

/// 一类内核观测事件：kind、单位与说明。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventKind {
    /// 事件 kind（小写点号命名空间，遵循 Evidence Contract 的 kind 规则）。
    pub kind: &'static str,
    /// 值的单位（两侧必须一致）。
    pub unit: &'static str,
    /// 人可读说明。
    pub description: &'static str,
}

/// 共享内核观测事件命名表（首批四类 + P1 扩展：VFS/页缓存、直接内存回收、
/// 内核丢包定位、中断/软中断/唤醒延迟，对应 manage-agent#21/#22/#23；
/// 硬件健康扩展 disk.smart / memory.edac 对应 manage-agent#57–#59，
/// 由 manage-agent 的 disk-health 插件经 data_type=42 摄取面产出；
/// cpu.throttling 对应 manage-service#47（cgroup cpu.stat 节流占比，
/// os-monitor 插件经 data_type=42 摄取面产出，evidence-contract §4 已登记）；
/// blockio.q2g / q2d / d2c / io_size 对应 manage-agent#71（blockio 三段定位
/// Q2G/Q2D/D2C 与 IO 大小分布，语义对齐华佗 blk_iotrace；io_size 是首个
/// unit=bytes 的 kind，schema 的 unit 枚举随之扩展）；
/// kernel.hung_task / kernel.softlockup 对应 manage-agent#73（内核异常事件
/// 探针：hung_task 检测器与软死锁 watchdog 事件，逐条 value=1 计数）；
/// profile.oncpu 对应 manage-agent#84（On-CPU 采样产物契约化：value=采样
/// 样本数，artifact_ref 指向 folded 火焰图制品）。
pub const EVENT_KINDS: &[EventKind] = &[
    EventKind { kind: "sched.runqlat", unit: "nanoseconds", description: "运行队列等待延迟" },
    EventKind { kind: "blockio.latency", unit: "microseconds", description: "块 I/O 延迟" },
    EventKind { kind: "blockio.error", unit: "count", description: "块 I/O 错误" },
    EventKind { kind: "net.tcp_retrans", unit: "count", description: "TCP 重传次数" },
    EventKind { kind: "memory.oom", unit: "count", description: "OOM 事件次数" },
    EventKind { kind: "vfs.read", unit: "microseconds", description: "VFS 读延迟" },
    EventKind { kind: "vfs.write", unit: "microseconds", description: "VFS 写延迟" },
    EventKind { kind: "vfs.open", unit: "microseconds", description: "文件打开延迟" },
    EventKind { kind: "vfs.fsync", unit: "microseconds", description: "fsync/fdatasync 延迟" },
    EventKind { kind: "memory.major_fault", unit: "count", description: "Major Page Fault 次数" },
    EventKind { kind: "memory.direct_reclaim", unit: "microseconds", description: "直接内存回收(Direct Reclaim)耗时" },
    EventKind { kind: "net.skb_drop", unit: "count", description: "内核协议栈丢包(kfree_skb)次数" },
    EventKind { kind: "irq.hardirq", unit: "microseconds", description: "硬中断耗时" },
    EventKind { kind: "irq.softirq", unit: "microseconds", description: "软中断耗时" },
    EventKind { kind: "sched.wakeup_latency", unit: "nanoseconds", description: "进程唤醒延迟" },
    EventKind { kind: "sched.migrations", unit: "count", description: "CPU 迁移次数" },
    EventKind { kind: "disk.smart", unit: "count", description: "磁盘 SMART 劣化计数" },
    EventKind { kind: "memory.edac", unit: "count", description: "EDAC 内存纠错计数" },
    EventKind { kind: "cpu.throttling", unit: "percent", description: "CPU 节流占比（nr_throttled/nr_periods）" },
    EventKind { kind: "blockio.q2g", unit: "microseconds", description: "块 I/O 延迟 Q2G（进队列→获得请求）" },
    EventKind { kind: "blockio.q2d", unit: "microseconds", description: "块 I/O 延迟 Q2D（进队列→下发驱动）" },
    EventKind { kind: "blockio.d2c", unit: "microseconds", description: "块 I/O 延迟 D2C（下发→完成）" },
    EventKind { kind: "blockio.io_size", unit: "bytes", description: "块 I/O 大小分布" },
    EventKind { kind: "kernel.hung_task", unit: "count", description: "内核 hungtask（任务阻塞超时）事件次数" },
    EventKind { kind: "kernel.softlockup", unit: "count", description: "内核 softlockup（软死锁）事件次数" },
    EventKind { kind: "profile.oncpu", unit: "count", description: "On-CPU 采样样本数（火焰图制品）" },
];

/// 契约校验失败（错误码跨语言稳定，展示文案可本地化）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    /// 顶层不是 JSON 对象。
    NotObject,
    /// 缺少 schema 字段。
    MissingSchema,
    /// schema 版本不匹配。
    SchemaMismatch,
    /// 缺少 kind 字段。
    MissingKind,
    /// kind 不在共享命名表内。
    UnknownKind,
    /// 缺少 observed_at 字段。
    MissingObservedAt,
    /// observed_at 不是 RFC3339 UTC。
    BadObservedAt,
    /// 缺少 value 字段。
    MissingValue,
    /// value 不是数值。
    ValueNotNumber,
    /// 缺少 unit 字段。
    MissingUnit,
    /// unit 与 kind 的单位不一致。
    UnitMismatch,
    /// labels 结构非法。
    BadLabels,
    /// artifact_ref 类型非法。
    BadArtifactRef,
    /// 直方图不是 JSON 对象。
    HistogramNotObject,
    /// 直方图缺少 buckets 数组。
    HistogramMissingBuckets,
    /// 直方图 buckets 为空。
    HistogramEmptyBuckets,
    /// 桶结构非法（缺 le 或 count）。
    HistogramBadBucket,
    /// 桶上界未严格升序。
    HistogramLeNotAscending,
    /// 累计计数出现回退。
    HistogramCountDecreasing,
}

impl EventError {
    /// 稳定错误码（跨语言一致性判定用，勿随意改动）。
    pub fn code(self) -> &'static str {
        match self {
            Self::NotObject => "not_object",
            Self::MissingSchema => "missing_schema",
            Self::SchemaMismatch => "schema_mismatch",
            Self::MissingKind => "missing_kind",
            Self::UnknownKind => "unknown_kind",
            Self::MissingObservedAt => "missing_observed_at",
            Self::BadObservedAt => "bad_observed_at",
            Self::MissingValue => "missing_value",
            Self::ValueNotNumber => "value_not_number",
            Self::MissingUnit => "missing_unit",
            Self::UnitMismatch => "unit_mismatch",
            Self::BadLabels => "bad_labels",
            Self::BadArtifactRef => "bad_artifact_ref",
            Self::HistogramNotObject => "histogram_not_object",
            Self::HistogramMissingBuckets => "histogram_missing_buckets",
            Self::HistogramEmptyBuckets => "histogram_empty_buckets",
            Self::HistogramBadBucket => "histogram_bad_bucket",
            Self::HistogramLeNotAscending => "histogram_le_not_ascending",
            Self::HistogramCountDecreasing => "histogram_count_decreasing",
        }
    }
}

impl std::fmt::Display for EventError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            Self::NotObject => "事件必须是 JSON 对象",
            Self::MissingSchema => "事件缺少 schema 字段",
            Self::SchemaMismatch => "schema 版本必须是 bpf-event/v1",
            Self::MissingKind => "事件缺少 kind 字段",
            Self::UnknownKind => "kind 不在共享命名表内",
            Self::MissingObservedAt => "事件缺少 observed_at 字段",
            Self::BadObservedAt => "observed_at 需为 RFC3339 UTC",
            Self::MissingValue => "事件缺少 value 字段",
            Self::ValueNotNumber => "value 必须是数值",
            Self::MissingUnit => "事件缺少 unit 字段",
            Self::UnitMismatch => "unit 与 kind 的单位不一致",
            Self::BadLabels => "labels 结构非法（键非空、值只能是字符串/数值/布尔）",
            Self::BadArtifactRef => "artifact_ref 只能是字符串或 null",
            Self::HistogramNotObject => "直方图必须是 JSON 对象",
            Self::HistogramMissingBuckets => "直方图缺少 buckets 数组",
            Self::HistogramEmptyBuckets => "直方图 buckets 不能为空",
            Self::HistogramBadBucket => "桶必须含数值 le 与非负整数 count",
            Self::HistogramLeNotAscending => "桶上界 le 必须严格升序",
            Self::HistogramCountDecreasing => "累计计数不能回退",
        };
        write!(f, "{msg}")
    }
}

/// 查 kind 对应的定义。
pub fn kind_of(kind: &str) -> Option<&'static EventKind> {
    EVENT_KINDS.iter().find(|k| k.kind == kind)
}

/// kind 命名表（JSON）：两侧共享的 kind 与单位映射。
pub fn kind_table_json() -> Value {
    json!({
        "schema": SCHEMA_ID,
        "kinds": EVENT_KINDS
            .iter()
            .map(|k| json!({"kind": k.kind, "unit": k.unit, "description": k.description}))
            .collect::<Vec<_>>(),
    })
}

/// 校验一条 BPF 事件（线格式 v1）。
///
/// 规则：schema 版本必须匹配；kind 必须在共享命名表内；observed_at 必须是
/// RFC3339 UTC；value 必须是数值；unit 必须与 kind 的单位一致；labels 只允许
/// 字符串/数值/布尔值；artifact_ref 只允许字符串或 null。
pub fn validate_event(v: &Value) -> Result<(), EventError> {
    let Some(obj) = v.as_object() else {
        return Err(EventError::NotObject);
    };
    match obj.get("schema").and_then(|s| s.as_str()) {
        Some(s) if s == SCHEMA_ID => {}
        Some(_) => return Err(EventError::SchemaMismatch),
        None => return Err(EventError::MissingSchema),
    }
    let Some(kind) = obj.get("kind").and_then(|s| s.as_str()) else {
        return Err(EventError::MissingKind);
    };
    let Some(ek) = kind_of(kind) else {
        return Err(EventError::UnknownKind);
    };
    let Some(observed_at) = obj.get("observed_at").and_then(|s| s.as_str()) else {
        return Err(EventError::MissingObservedAt);
    };
    if evidence::parse_rfc3339_utc(observed_at).is_none() {
        return Err(EventError::BadObservedAt);
    }
    let Some(value) = obj.get("value") else {
        return Err(EventError::MissingValue);
    };
    if !value.is_number() {
        return Err(EventError::ValueNotNumber);
    }
    match obj.get("unit").and_then(|s| s.as_str()) {
        Some(u) if u == ek.unit => {}
        Some(_) => return Err(EventError::UnitMismatch),
        None => return Err(EventError::MissingUnit),
    }
    if let Some(labels) = obj.get("labels") {
        let Some(lobj) = labels.as_object() else {
            return Err(EventError::BadLabels);
        };
        for (k, val) in lobj {
            if k.trim().is_empty() {
                return Err(EventError::BadLabels);
            }
            if !(val.is_string() || val.is_number() || val.is_boolean()) {
                return Err(EventError::BadLabels);
            }
        }
    }
    if let Some(a) = obj.get("artifact_ref")
        && !a.is_null() && !a.is_string()
    {
        return Err(EventError::BadArtifactRef);
    }
    Ok(())
}

/// 事件 → 证据契约记录（quality=valid）。
///
/// 校验不通过直接返回错误：不允许把不合规事件降级塞进证据链。
pub fn event_to_evidence(
    v: &Value,
    resource_id: &str,
    source: &str,
    seq: u64,
) -> Result<EvidenceRecord, String> {
    validate_event(v).map_err(|e| e.to_string())?;
    let obj = v.as_object().ok_or("事件必须是 JSON 对象")?;
    let kind = obj.get("kind").and_then(|s| s.as_str()).unwrap_or_default().to_string();
    let unit = obj.get("unit").and_then(|s| s.as_str()).unwrap_or_default().to_string();
    let observed_at = obj.get("observed_at").and_then(|s| s.as_str()).unwrap_or_default().to_string();
    let value = obj.get("value").cloned().unwrap_or(Value::Null);
    // 事件自带身份时优先用事件里的（跨仓传递不再依赖调用方补齐）。
    let rid = obj
        .get("resource_id")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(resource_id)
        .to_string();
    let src = obj
        .get("source")
        .and_then(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(source)
        .to_string();
    let mut rec = EvidenceRecord::new(&evidence::evidence_id(seq), &rid, &src, &kind);
    rec.observed_at = observed_at;
    rec.value = Some(value);
    rec.unit = Some(unit);
    rec.quality = Quality::Valid;
    rec.artifact_ref = obj.get("artifact_ref").and_then(|s| s.as_str()).map(str::to_string);
    rec.validate().map_err(|e| e.to_string())?;
    Ok(rec)
}

/// 校验直方图（桶定义共享）。
///
/// 规则：buckets 非空；每桶有数值 le 与非负整数 count；le 严格升序；
/// count 为累计值且不减。
pub fn validate_histogram(v: &Value) -> Result<(), EventError> {
    let Some(obj) = v.as_object() else {
        return Err(EventError::HistogramNotObject);
    };
    let Some(buckets) = obj.get("buckets").and_then(|b| b.as_array()) else {
        return Err(EventError::HistogramMissingBuckets);
    };
    if buckets.is_empty() {
        return Err(EventError::HistogramEmptyBuckets);
    }
    let mut last_le: Option<f64> = None;
    let mut last_count: u64 = 0;
    for (i, b) in buckets.iter().enumerate() {
        let Some(bo) = b.as_object() else {
            return Err(EventError::HistogramBadBucket);
        };
        let Some(le) = bo.get("le").and_then(|x| x.as_f64()) else {
            return Err(EventError::HistogramBadBucket);
        };
        let Some(count) = bo.get("count").and_then(|x| x.as_u64()) else {
            return Err(EventError::HistogramBadBucket);
        };
        if let Some(prev) = last_le
            && le <= prev
        {
            return Err(EventError::HistogramLeNotAscending);
        }
        if i > 0 && count < last_count {
            return Err(EventError::HistogramCountDecreasing);
        }
        last_le = Some(le);
        last_count = count;
    }
    Ok(())
}

/// 直方图摘要（分位数以桶上界近似，保守不夸大）。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HistogramSummary {
    /// 桶数量。
    pub buckets: usize,
    /// 累计计数（末桶）。
    pub total_count: u64,
    /// p50 估计（单位由 kind 决定）。
    pub p50: f64,
    /// p99 估计。
    pub p99: f64,
}

/// 直方图 → 分位数摘要。
pub fn histogram_summary(v: &Value) -> Result<HistogramSummary, EventError> {
    validate_histogram(v)?;
    let buckets = v
        .get("buckets")
        .and_then(|b| b.as_array())
        .ok_or(EventError::HistogramMissingBuckets)?;
    let total_count = buckets
        .last()
        .and_then(|b| b.get("count"))
        .and_then(|c| c.as_u64())
        .unwrap_or(0);
    let quantile = |q: f64| -> f64 {
        if total_count == 0 {
            return 0.0;
        }
        let target = (total_count as f64 * q).ceil() as u64;
        for b in buckets {
            let le = b.get("le").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let count = b.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
            if count >= target {
                return le;
            }
        }
        buckets
            .last()
            .and_then(|b| b.get("le"))
            .and_then(|x| x.as_f64())
            .unwrap_or(0.0)
    };
    Ok(HistogramSummary {
        buckets: buckets.len(),
        total_count,
        p50: quantile(0.5),
        p99: quantile(0.99),
    })
}

/// 直方图批次的代表分位（p99，桶上界近似，保守不夸大）。
pub const REPRESENTATIVE_QUANTILE: &str = "p99";

/// 直方图批次 → 线格式事件（manage-agent#19 第 3 条的书面结论）。
///
/// **承载方式**：延迟类直方图批次以「单值代表 + 产物引用」承载——
/// - `value` = 该批次的代表分位（p99 估计）；
/// - `artifact_ref` = 完整直方图（buckets）所在文件；
/// - 完整直方图自身必须满足 x-histogram 规则（le 严格升序、count 累计不回退）。
///
/// 之所以不把 buckets 内联进事件：Evidence Contract 规定 `quality=valid` 必须带
/// `value`，内联会逼出一套「有直方图就没 value」的特例；而消费方要标量时拿
/// `value`、要分布时按 `artifact_ref` 取产物，两头都不失真。
pub fn histogram_to_event(
    v: &Value,
    kind: &str,
    observed_at: &str,
    artifact_ref: &str,
) -> Result<Value, String> {
    let Some(ek) = kind_of(kind) else {
        return Err(format!("未知 kind：{kind}"));
    };
    let summary = histogram_summary(v).map_err(|e| e.to_string())?;
    let mut event = json!({
        "schema": SCHEMA_ID,
        "kind": ek.kind,
        "observed_at": observed_at,
        "value": summary.p99,
        "unit": ek.unit,
    });
    if !artifact_ref.is_empty() {
        event["artifact_ref"] = json!(artifact_ref);
    }
    validate_event(&event).map_err(|e| e.to_string())?;
    Ok(event)
}

/// 直方图批次 → 线格式事件（观测时刻取当前 UTC）。
pub fn histogram_to_event_now(v: &Value, kind: &str, artifact_ref: &str) -> Result<Value, String> {
    histogram_to_event(v, kind, &evidence::now_rfc3339_utc(), artifact_ref)
}

/// 直方图 → 证据契约记录（value 取 p99 估计，原始直方图由 artifact_ref 指回）。
pub fn histogram_to_evidence(
    v: &Value,
    kind: &str,
    resource_id: &str,
    source: &str,
    seq: u64,
    artifact_ref: Option<String>,
) -> Result<EvidenceRecord, String> {
    // 与线格式同一条构造路径：先造批次事件，再转证据（避免两套口径漂移）。
    let event = histogram_to_event(
        v,
        kind,
        &evidence::now_rfc3339_utc(),
        artifact_ref.as_deref().unwrap_or(""),
    )?;
    event_to_evidence(&event, resource_id, source, seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_event() -> Value {
        json!({
            "schema": SCHEMA_ID,
            "kind": "sched.runqlat",
            "observed_at": "2026-12-12T00:00:00Z",
            "value": 1234,
            "unit": "nanoseconds",
            "labels": {"pid": 42, "comm": "ffmpeg"},
        })
    }

    #[test]
    fn kind_table_is_unique_and_valid() {
        let mut seen: Vec<&str> = Vec::new();
        for k in EVENT_KINDS {
            assert!(!seen.contains(&k.kind), "kind 重复：{}", k.kind);
            assert!(evidence::is_valid_kind(k.kind), "kind 不符合契约命名：{}", k.kind);
            assert!(!k.unit.is_empty());
            seen.push(k.kind);
        }
    }

    #[test]
    fn valid_event_passes() {
        assert!(validate_event(&ok_event()).is_ok());
    }

    #[test]
    fn unknown_kind_rejected() {
        let mut e = ok_event();
        e["kind"] = json!("sched.unknown");
        assert_eq!(validate_event(&e), Err(EventError::UnknownKind));
    }

    #[test]
    fn unit_must_match_kind() {
        let mut e = ok_event();
        e["unit"] = json!("milliseconds");
        assert_eq!(validate_event(&e), Err(EventError::UnitMismatch));
    }

    #[test]
    fn bad_timestamp_rejected() {
        let mut e = ok_event();
        e["observed_at"] = json!("2026-12-12 00:00:00");
        assert_eq!(validate_event(&e), Err(EventError::BadObservedAt));
    }

    #[test]
    fn schema_version_must_match() {
        let mut e = ok_event();
        e["schema"] = json!("bpf-event/v2");
        assert_eq!(validate_event(&e), Err(EventError::SchemaMismatch));
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(EventError::UnknownKind.code(), "unknown_kind");
        assert_eq!(EventError::HistogramLeNotAscending.code(), "histogram_le_not_ascending");
    }

    #[test]
    fn event_maps_to_evidence_contract() {
        let rec = event_to_evidence(&ok_event(), "res_local", "system-monitor", 7).unwrap();
        assert_eq!(rec.kind, "sched.runqlat");
        assert_eq!(rec.unit.as_deref(), Some("nanoseconds"));
        assert_eq!(rec.quality, Quality::Valid);
        assert_eq!(rec.observed_at, "2026-12-12T00:00:00Z");
        assert_eq!(rec.value, Some(json!(1234)));
    }

    #[test]
    fn histogram_buckets_must_ascend() {
        let h = json!({"buckets": [{"le": 10, "count": 1}, {"le": 5, "count": 2}]});
        assert_eq!(validate_histogram(&h), Err(EventError::HistogramLeNotAscending));
    }

    #[test]
    fn histogram_counts_must_not_decrease() {
        let h = json!({"buckets": [{"le": 10, "count": 5}, {"le": 20, "count": 2}]});
        assert_eq!(validate_histogram(&h), Err(EventError::HistogramCountDecreasing));
    }

    #[test]
    fn event_identity_is_preferred_when_present() {
        let mut e = ok_event();
        e["resource_id"] = json!("res_node_01");
        e["source"] = json!("manage-agent/ebpf-sensor");
        let rec = event_to_evidence(&e, "res_local", "system-monitor", 9).unwrap();
        assert_eq!(rec.resource_id, "res_node_01");
        assert_eq!(rec.source, "manage-agent/ebpf-sensor");
        // 没有自带身份时用调用方传入的
        let rec2 = event_to_evidence(&ok_event(), "res_local", "system-monitor", 9).unwrap();
        assert_eq!(rec2.resource_id, "res_local");
        assert_eq!(rec2.source, "system-monitor");
    }

    #[test]
    fn histogram_batch_event_carries_p99_and_artifact() {
        let h = json!({"buckets": [
            {"le": 10, "count": 5},
            {"le": 20, "count": 10},
            {"le": 100, "count": 10}
        ]});
        let ev = histogram_to_event(&h, "blockio.latency", "2026-12-12T00:00:00Z", "artifact_hist_001").unwrap();
        assert_eq!(ev["schema"], SCHEMA_ID);
        assert_eq!(ev["kind"], "blockio.latency");
        assert_eq!(ev["unit"], "microseconds");
        // p99 估计：累计计数首次达到 ceil(10*0.99)=10 的桶上界 = 20
        assert_eq!(ev["value"], json!(20.0));
        assert_eq!(ev["artifact_ref"], "artifact_hist_001");
        assert!(validate_event(&ev).is_ok());
    }

    #[test]
    fn histogram_batch_rejects_inline_buckets_in_value() {
        // 不允许把 buckets 内联进 value（value 必须是数值）
        let mut ev = ok_event();
        ev["value"] = json!({"buckets": [{"le": 10, "count": 1}]});
        assert_eq!(validate_event(&ev), Err(EventError::ValueNotNumber));
    }

    #[test]
    fn histogram_evidence_goes_through_batch_event() {
        let h = json!({"buckets": [{"le": 10, "count": 5}, {"le": 20, "count": 10}]});
        let rec = histogram_to_evidence(
            &h,
            "sched.runqlat",
            "res_local",
            "system-monitor",
            3,
            Some("artifact_hist_002".to_string()),
        )
        .unwrap();
        assert_eq!(rec.kind, "sched.runqlat");
        assert_eq!(rec.unit.as_deref(), Some("nanoseconds"));
        assert_eq!(rec.value, Some(json!(20.0)));
        assert_eq!(rec.artifact_ref.as_deref(), Some("artifact_hist_002"));
        assert_eq!(rec.quality, Quality::Valid);
    }

    #[test]
    fn histogram_summary_quantiles() {
        let h = json!({"buckets": [
            {"le": 10, "count": 5},
            {"le": 20, "count": 10},
            {"le": 100, "count": 10}
        ]});
        let s = histogram_summary(&h).unwrap();
        assert_eq!(s.buckets, 3);
        assert_eq!(s.total_count, 10);
        // 分位数取「累计计数首次达到目标」的桶上界：第 5 个样本落在 le=10，
        // 第 10 个样本落在 le=20（le=100 的 count 与前一桶相同，说明没有样本超过 20）。
        assert_eq!(s.p50, 10.0);
        assert_eq!(s.p99, 20.0);
    }
}
