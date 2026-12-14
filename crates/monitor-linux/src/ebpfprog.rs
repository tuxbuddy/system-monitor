//! `ebpf` feature（issue #53）：按需 / 限时窗口的内核探针家族。
//!
//! 纯逻辑（分桶、p99、预算、租约与能力位门禁、kind 注册表）常编译、单测随 CI 跑；
//! Aya 加载与挂载在 `loader` 子模块（仅 `ebpf` feature 编译，需要 clang）。
//!
//! kind 清单与字段解析见 `registry`（单一真相：CLI / MCP / 资源页都从那里取）。
//!
//! 口径（与 docs/probe-ownership.md 一致）：
//! - 默认不常驻：一次调用 = 一个限时窗口（`SM_EBPF_MAX_SECS` 上限）；
//! - 挂载前过能力位（`ebpf::detect`）与 `probe.lease` 租约，不满足 →
//!   `unsupported` + 原因，不静默降级；
//! - 产出走 `bpf-event/v1`（value = p99 估计，完整直方图走 artifact_ref，
//!   遵循 x-histogram-batch 口径），事件用 `probeschema::validate_event` 自校验。

use serde_json::{Value, json};

use crate::{ebpf, probelease};

pub mod offcpu;
pub mod registry;

/// 直方图分桶数：桶 i 覆盖 [2^i, 2^(i+1)-1] ns，`le_i = 2^(i+1)-1`（i ≤ 62）。
pub const BUCKET_COUNT: usize = 63;
/// 单事件延迟上限：超过视为异常（残留时间戳 / 时钟问题），不进直方图。
pub const MAX_DELTA_NS: u64 = 60_000_000_000;

/// 探针运行结果或失败原因。
#[derive(Debug)]
pub enum RunqlatError {
    /// 能力位 / 租约 / 预算不满足：按契约报 unsupported + 原因（不伪造能力）。
    Unsupported(String),
    /// 加载 / 挂载 / 读取等内部失败（环境问题，非「不支持」）。
    Internal(String),
}

/// top-N 聚合：按计数降序取前 n（并列按 key 字典序，保证可复现）。
pub fn count_top_n(m: &std::collections::HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// 计数类聚合键：任务名（dev=0 时）；带设备号时 `comm:dev<N>`。
pub fn count_key(comm: &str, dev: u32) -> String {
    let name = if comm.trim().is_empty() { "unknown" } else { comm.trim() };
    if dev == 0 {
        name.to_string()
    } else {
        format!("{name}:dev{dev}")
    }
}

impl RunqlatError {
    pub fn reason(&self) -> String {
        match self {
            RunqlatError::Unsupported(r) | RunqlatError::Internal(r) => r.clone(),
        }
    }
    pub fn is_unsupported(&self) -> bool {
        matches!(self, RunqlatError::Unsupported(_))
    }
}

/// 一次窗口的聚合结果。
#[derive(Debug, Clone)]
pub struct RunqlatResult {
    /// p99 估计（取所在桶上界）。
    pub p99_ns: u64,
    /// 进入直方图的事件数（采样后）。
    pub count: u64,
    /// 读到的事件总数（采样前）。
    pub observed: u64,
    /// 采样率（每 N 条取 1）。
    pub sample_rate: u32,
    /// ringbuf 满导致内核侧丢弃的事件数。
    pub dropped: u64,
    /// 超过 MAX_DELTA_NS 被剔除的事件数。
    pub out_of_range: u64,
    /// 累计直方图（`(le, count)`，已裁掉尾部全零桶）。
    pub buckets: Vec<(u64, u64)>,
    pub duration_secs: u32,
    /// 命中 `SM_EBPF_MAX_ENTRIES` 条目预算提前收窗。
    pub budget_hit: bool,
    /// per-cgroup 维度（#72）：(cgroup_id, 计数, p99_ns)，用于把事件归因到容器。
    /// cgroup_id = cgroup 目录 inode（与内核 cgroup id 一致）。
    pub per_cgroup: Vec<(u64, u64, u64)>,
    /// 直方图产物路径（artifact_ref）。
    pub artifact_ref: String,
    /// 产出且已通过契约校验的 `bpf-event/v1` 事件。
    pub event: Value,
}

/// 延迟 → 桶下标：floor(log2(delta))，0 单独落桶 0，上限 BUCKET_COUNT-1。
pub fn bucket_index(delta_ns: u64) -> usize {
    if delta_ns == 0 {
        return 0;
    }
    (63 - delta_ns.leading_zeros() as usize).min(BUCKET_COUNT - 1)
}

/// 桶 i 的上界（含）：`2^(i+1) - 1`（i ≤ 62 ⇒ 不溢出 u64）。
pub fn bucket_le(idx: usize) -> u64 {
    debug_assert!(idx < BUCKET_COUNT);
    (1u64 << (idx + 1)) - 1
}

/// 由各桶原始计数求 p99 估计（桶上界）与总数。
pub fn p99_ns(raw: &[u64; BUCKET_COUNT]) -> (u64, u64) {
    let total: u64 = raw.iter().sum();
    if total == 0 {
        return (0, 0);
    }
    let target = (total * 99).div_ceil(100).max(1);
    let mut cum = 0u64;
    for (i, c) in raw.iter().enumerate() {
        cum += c;
        if cum >= target {
            return (bucket_le(i), total);
        }
    }
    (bucket_le(BUCKET_COUNT - 1), total)
}

/// 原始计数 → 累计直方图，裁掉尾部全零桶（le 严格升序、count 不回退）。
pub fn cumulative(raw: &[u64; BUCKET_COUNT]) -> Vec<(u64, u64)> {
    let last = raw.iter().rposition(|c| *c > 0);
    let Some(last) = last else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(last + 1);
    let mut cum = 0u64;
    for c in raw.iter().take(last + 1) {
        cum += c;
        out.push((bucket_le(out.len()), cum));
    }
    out
}

/// 预算门禁：`SM_EBPF_MAX_SECS` 上限（probe-ownership.md §3）。
pub fn check_budget(secs: u32) -> Result<ebpf::ResourceLimits, RunqlatError> {
    if secs == 0 {
        return Err(RunqlatError::Unsupported(
            "secs 必须 ≥ 1（限时窗口）".to_string(),
        ));
    }
    let limits = ebpf::ResourceLimits::from_env();
    if u64::from(secs) > limits.max_session_secs {
        return Err(RunqlatError::Unsupported(format!(
            "请求 {secs}s 超出预算 SM_EBPF_MAX_SECS={}（按需/限时窗口上限）",
            limits.max_session_secs
        )));
    }
    Ok(limits)
}

/// 租约门禁：runqlat 涉及 `sched:sched_wakeup` / `sched:sched_switch`，
/// 按多种常见写法查同一 `conflict`（fail closed：租约未列范围时任意符号都拦）。
pub fn lease_conflict() -> Option<String> {
    let st = probelease::read();
    for sym in ["sched:sched_switch", "sched_switch", "sched:wakeup", "sched_wakeup"] {
        if let Some(r) = st.conflict(sym) {
            return Some(r);
        }
    }
    None
}

/// 能力位门禁：bpf_syscall / tracepoint / ringbuf（ringbuf ⇒ 内核 ≥ 5.8，v1 用它承载事件）。
pub fn check_capability() -> Result<(), RunqlatError> {
    let cap = ebpf::detect();
    for name in ["bpf_syscall", "tracepoint", "ringbuf"] {
        match cap.features.iter().find(|f| f.name == name) {
            Some(f) if f.ok => {}
            Some(f) => {
                return Err(RunqlatError::Unsupported(format!(
                    "能力位 {name} 不可用：{}",
                    f.detail
                )));
            }
            None => {
                return Err(RunqlatError::Unsupported(format!(
                    "能力位 {name} 未探测到"
                )));
            }
        }
    }
    Ok(())
}

/// 跑一个限时窗口的探针（按 kind 查注册表）。
///
/// 门禁顺序：**预算 → 能力位 → 租约 → 字段解析 → 采集**。
/// 预算最先（纯本地、可确定性断言）；字段解析失败（该内核缺必需字段）同样按
/// unsupported 降级，**不产出可能错配的读数**。
pub fn run_probe(kind: &str, secs: u32) -> Result<ProbeOutcome, RunqlatError> {
    let spec = registry::spec_for(kind).ok_or_else(|| {
        RunqlatError::Unsupported(format!(
            "未知探针 kind：{kind}（已实现：{}）",
            registry::specs()
                .iter()
                .map(|s| s.kind)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let limits = check_budget(secs)?;
    // 内核计数接口（BPF 无法严格区分的语义）：**不挂探针** ⇒ 不需要 tracefs 能力位、
    // 也不参与探针租约互斥；只过预算门禁。
    if spec.source == registry::ProbeSource::Vmstat {
        let r = collect_vmstat(spec, secs)?;
        return Ok(ProbeOutcome::Count(r));
    }
    check_capability()?;
    if let Some(r) = lease_conflict() {
        return Err(RunqlatError::Unsupported(r));
    }
    let root = ebpf::tracefs_root().ok_or_else(|| {
        RunqlatError::Unsupported(
            "tracefs 未挂载：无法读取事件字段描述，探针不可用".to_string(),
        )
    })?;
    let fields = registry::resolve_fields(&root, spec).map_err(RunqlatError::Unsupported)?;
    match spec.carrier {
        registry::Carrier::Latency => {
            let r = collect_latency(spec, &fields, secs, &limits)?;
            Ok(ProbeOutcome::Latency(r))
        }
        registry::Carrier::Count => {
            let r = collect_count(spec, &fields, secs, &limits)?;
            Ok(ProbeOutcome::Count(r))
        }
        registry::Carrier::OffCpu => {
            let r = collect_offcpu(spec, &fields, secs, &limits)?;
            Ok(ProbeOutcome::OffCpu(Box::new(r)))
        }
    }
}

/// 解析 `/proc/vmstat` 的指定字段（单位：计数）。
pub fn parse_vmstat_field(text: &str, field: &str) -> Option<u64> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some(field) {
            return it.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

/// vmstat 来源的采集：窗口前后各读一次，取**增量**（内核权威计数）。
///
/// 用于 BPF 无法严格区分的语义（如 major fault：内核没有暴露区分 major/minor
/// 的 tracepoint，只有 `/proc/vmstat` 的权威计数）——产出标注来源，不伪装成 BPF 观测。
fn collect_vmstat(
    spec: &registry::ProbeSpec,
    secs: u32,
) -> Result<CountResult, RunqlatError> {
    let field = spec.vmstat_field.ok_or_else(|| {
        RunqlatError::Internal(format!("{} 未声明 vmstat 字段", spec.kind))
    })?;
    let before = std::fs::read_to_string("/proc/vmstat")
        .map_err(|e| RunqlatError::Internal(format!("读 /proc/vmstat 失败：{e}")))?;
    let t0 = parse_vmstat_field(&before, field).ok_or_else(|| {
        RunqlatError::Unsupported(format!("/proc/vmstat 无字段 {field}（该内核不提供）"))
    })?;
    std::thread::sleep(std::time::Duration::from_secs(secs as u64));
    let after = std::fs::read_to_string("/proc/vmstat")
        .map_err(|e| RunqlatError::Internal(format!("读 /proc/vmstat 失败：{e}")))?;
    let t1 = parse_vmstat_field(&after, field).ok_or_else(|| {
        RunqlatError::Unsupported(format!("/proc/vmstat 无字段 {field}（该内核不提供）"))
    })?;
    let delta = t1.saturating_sub(t0);

    let now = monitor_core::evidence::now_rfc3339_utc();
    let artifact_path = std::env::temp_dir().join(format!(
        "{}-{}.json",
        spec.kind.replace('.', "-"),
        now.replace([':', 'T'], "").trim_end_matches('Z')
    ));
    let artifact_ref = artifact_path.display().to_string();
    let doc = json!({
        "kind": spec.kind,
        "unit": spec.unit,
        "count": delta,
        "source": "kernel-vmstat",
        "field": field,
        "duration_secs": secs,
        "generated_at": now.clone(),
    });
    std::fs::write(
        &artifact_path,
        serde_json::to_string_pretty(&doc)
            .map_err(|e| RunqlatError::Internal(format!("产物序列化失败：{e:?}")))?,
    )
    .map_err(|e| RunqlatError::Internal(format!("产物写入失败：{e}")))?;

    let event = json!({
        "schema": "bpf-event/v1",
        "kind": spec.kind,
        "observed_at": now,
        "value": delta,
        "unit": spec.unit,
        "labels": {"duration_secs": secs, "source": "kernel-vmstat", "field": field},
        "artifact_ref": artifact_ref,
    });
    monitor_core::probeschema::validate_event(&event)
        .map_err(|e| RunqlatError::Internal(format!("产出事件未过 bpf-event/v1 校验：{e:?}")))?;

    Ok(CountResult {
        kind: spec.kind.to_string(),
        count: delta,
        observed: delta,
        sample_rate: 1,
        dropped: 0,
        duration_secs: secs,
        budget_hit: false,
        top: Vec::new(),
        per_cgroup: Vec::new(),
        artifact_ref,
        event,
    })
}

/// 既有入口保持不变（#61 交付面）：等价 `run_probe("sched.runqlat", secs)`。
pub fn run_runqlat(secs: u32) -> Result<RunqlatResult, RunqlatError> {
    match run_probe("sched.runqlat", secs)? {
        ProbeOutcome::Latency(r) => Ok(r),
        ProbeOutcome::Count(_) => Err(RunqlatError::Internal(
            "sched.runqlat 的承载类型不是延迟类".to_string(),
        )),
        ProbeOutcome::OffCpu(_) => Err(RunqlatError::Internal(
            "sched.runqlat 的承载类型不是延迟类".to_string(),
        )),
    }
}

/// 计数类探针结果：总数 + top-N 明细（artifact 承载明细）。
#[derive(Debug, Clone)]
pub struct CountResult {
    /// kind（与注册表一致）。
    pub kind: String,
    /// 窗口内计数总和（事件 value = 计数类即增量）。
    pub count: u64,
    /// 读到的事件总数（采样前）。
    pub observed: u64,
    pub sample_rate: u32,
    pub dropped: u64,
    pub duration_secs: u32,
    pub budget_hit: bool,
    /// top-N 聚合键（comm / comm:dev …）与计数，降序。
    pub top: Vec<(String, u64)>,
    /// per-cgroup 维度（#81）：(cgroup_id, 窗口内计数)。
    /// cgroup_id = cgroup 目录 inode；vmstat 降级路径无该维度 ⇒ 空。
    /// ⚠️ 对 **softirq 上下文**触发的 kind（net.tcp_retrans / net.skb_drop），
    /// 事件里的 current 是被中断的 idle 线程（实测 comm=swapper/0、cgroup=root），
    /// 该维度不可用于容器归因——网络归因请走 netns 的 snmp 差值（container::net_retrans_window）。
    pub per_cgroup: Vec<(u64, u64)>,
    pub artifact_ref: String,
    pub event: Value,
}

impl CountResult {
    pub fn to_json(&self) -> Value {
        json!({
            "state": "ok",
            "event": self.event,
            "counts": {
                "count": self.count,
                "observed": self.observed,
                "sample_rate": self.sample_rate,
                "dropped": self.dropped,
                "duration_secs": self.duration_secs,
                "budget_hit": self.budget_hit,
                "top": self.top.iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>(),
            },
            // per-cgroup 维度（#81）：cgroup_id 字符串化避免 JSON 大整数精度问题（与 Runqlat 一致）
            "per_cgroup": self
                .per_cgroup
                .iter()
                .map(|(cg, c)| json!({"cgroup_id": cg.to_string(), "count": c}))
                .collect::<Vec<_>>(),
            "artifact_ref": self.artifact_ref,
        })
    }
}

/// 探针产出（按承载分类）。
#[derive(Debug, Clone)]
pub enum ProbeOutcome {
    Latency(RunqlatResult),
    Count(CountResult),
    /// Off-CPU 阻塞类（issue #74）：直方图 + 等待类 + 阻塞栈，
    /// 走**探针本地记录**通道（`channel: probe-local`，无 bpf-event）。
    /// `Box` 是为了不把枚举撑到数百字节（clippy::large_enum_variant）。
    OffCpu(Box<offcpu::OffCpuResult>),
}

impl ProbeOutcome {
    pub fn to_json(&self) -> Value {
        match self {
            ProbeOutcome::Latency(r) => r.to_json(),
            ProbeOutcome::Count(r) => r.to_json(),
            ProbeOutcome::OffCpu(r) => r.to_json(),
        }
    }
}

#[cfg(feature = "ebpf")]
fn collect_latency(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<RunqlatResult, RunqlatError> {
    loader::collect_latency(spec, fields, secs, limits)
}

#[cfg(not(feature = "ebpf"))]
fn collect_latency(
    _spec: &registry::ProbeSpec,
    _fields: &[(String, registry::FieldMap)],
    _secs: u32,
    _limits: &ebpf::ResourceLimits,
) -> Result<RunqlatResult, RunqlatError> {
    Err(RunqlatError::Unsupported(
        "本构建未启用 ebpf feature（用 --features ebpf 重新构建后可用真实 BPF 加载路径）"
            .to_string(),
    ))
}

#[cfg(feature = "ebpf")]
fn collect_count(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<CountResult, RunqlatError> {
    loader::collect_count(spec, fields, secs, limits)
}

#[cfg(not(feature = "ebpf"))]
fn collect_count(
    _spec: &registry::ProbeSpec,
    _fields: &[(String, registry::FieldMap)],
    _secs: u32,
    _limits: &ebpf::ResourceLimits,
) -> Result<CountResult, RunqlatError> {
    Err(RunqlatError::Unsupported(
        "本构建未启用 ebpf feature（用 --features ebpf 重新构建后可用真实 BPF 加载路径）"
            .to_string(),
    ))
}

#[cfg(feature = "ebpf")]
fn collect_offcpu(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<offcpu::OffCpuResult, RunqlatError> {
    loader::collect_offcpu(spec, fields, secs, limits)
}

#[cfg(not(feature = "ebpf"))]
fn collect_offcpu(
    _spec: &registry::ProbeSpec,
    _fields: &[(String, registry::FieldMap)],
    _secs: u32,
    _limits: &ebpf::ResourceLimits,
) -> Result<offcpu::OffCpuResult, RunqlatError> {
    Err(RunqlatError::Unsupported(
        "本构建未启用 ebpf feature（用 --features ebpf 重新构建后可用真实 BPF 加载路径）"
            .to_string(),
    ))
}

impl RunqlatResult {
    /// CLI / e2e 消费的输出形态：state + bpf-event + 直方图摘要。
    pub fn to_json(&self) -> Value {
        json!({
            "state": "ok",
            "event": self.event,
            "histogram": {
                "buckets": self.buckets.iter().map(|(le, c)| json!({"le": le, "count": c})).collect::<Vec<_>>(),
                "count": self.count,
                "observed": self.observed,
                "sample_rate": self.sample_rate,
                "dropped": self.dropped,
                "out_of_range": self.out_of_range,
                "duration_secs": self.duration_secs,
                "budget_hit": self.budget_hit,
            },
            "artifact_ref": self.artifact_ref,
            "p99_ns": self.p99_ns,
            // per-cgroup 维度（#72）：供容器级归因（容器 Tab / 归因结论）
            "per_cgroup": self
                .per_cgroup
                .iter()
                .map(|(cg, c, p)| json!({"cgroup_id": cg.to_string(), "count": c, "p99_ns": p}))
                .collect::<Vec<_>>(),
        })
    }
}

#[cfg(feature = "ebpf")]
mod loader;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_index_and_le_are_consistent() {
        assert_eq!(bucket_index(0), 0);
        assert_eq!(bucket_index(1), 0);
        assert_eq!(bucket_index(2), 1);
        assert_eq!(bucket_index(3), 1);
        assert_eq!(bucket_index(1023), 9);
        assert_eq!(bucket_index(1024), 10);
        // 上界与覆盖一致：delta 落在 [2^i, 2^(i+1)-1] 且 ≤ le
        // （实际事件已被 MAX_DELTA_NS=60s 过滤，这里覆盖到桶语义上界 2^63-1）
        for delta in [0u64, 1, 2, 999, 1_000_000, (1u64 << 40) + 7, (1u64 << 63) - 1] {
            let i = bucket_index(delta);
            assert!(i < BUCKET_COUNT);
            if delta > 0 {
                assert!(delta <= bucket_le(i), "delta {delta} 超出桶上界");
                if i > 0 {
                    assert!(delta > bucket_le(i - 1), "delta {delta} 低于桶下界");
                }
            }
        }
        assert_eq!(bucket_le(62), (1u64 << 63) - 1);
    }

    #[test]
    fn p99_picks_correct_bucket() {
        let mut raw = [0u64; BUCKET_COUNT];
        // 99 条落在桶 3（le=15），1 条落在桶 20
        raw[3] = 99;
        raw[20] = 1;
        let (p99, total) = p99_ns(&raw);
        assert_eq!(total, 100);
        assert_eq!(p99, bucket_le(3), "p99 应落在累计 99% 的第一个桶");

        // 全零
        let (p99, total) = p99_ns(&[0u64; BUCKET_COUNT]);
        assert_eq!((p99, total), (0, 0));

        // 单条事件
        let mut one = [0u64; BUCKET_COUNT];
        one[0] = 1;
        assert_eq!(p99_ns(&one).0, bucket_le(0));
    }

    #[test]
    fn cumulative_is_non_decreasing_and_trimmed() {
        let mut raw = [0u64; BUCKET_COUNT];
        raw[0] = 2;
        raw[5] = 3;
        let c = cumulative(&raw);
        assert_eq!(c.len(), 6, "尾部全零桶应裁掉");
        assert_eq!(c[0], (bucket_le(0), 2));
        assert_eq!(c[5], (bucket_le(5), 5));
        assert!(c.windows(2).all(|w| w[0].1 <= w[1].1), "累计不回退");
        assert!(c.windows(2).all(|w| w[0].0 < w[1].0), "le 严格升序");
        assert!(cumulative(&[0u64; BUCKET_COUNT]).is_empty());
    }

    #[test]
    fn budget_gate_uses_env_cap() {
        // secs=0 拒绝
        assert!(check_budget(0).is_err());
        // 超上限拒绝（默认上限 300；若环境变量改小则按环境）
        let cap = ebpf::ResourceLimits::from_env()
            .max_session_secs
            .min(u64::from(u32::MAX)) as u32;
        let err = check_budget(cap + 1).expect_err("超预算应拒绝");
        assert!(err.is_unsupported(), "预算超限应是 unsupported");
        assert!(err.reason().contains("SM_EBPF_MAX_SECS"), "{}", err.reason());
        // 上限内通过
        assert!(check_budget(cap).is_ok());
    }

    #[test]
    fn capability_gate_reports_reason() {
        // 本测试环境（Linux 容器 / CI）至少能给出结构化结论；非 Linux 平台
        // 也必须是 unsupported + 原因，而不是 panic 或假装可用。
        match check_capability() {
            Ok(()) => {}
            Err(e) => {
                assert!(e.is_unsupported());
                assert!(!e.reason().trim().is_empty(), "unsupported 必须带原因");
            }
        }
    }

    #[test]
    fn vmstat_field_parsing() {
        let text = "nr_free_pages 12345\npgmajfault 84831\npgpgin 15729961\n";
        assert_eq!(parse_vmstat_field(text, "pgmajfault"), Some(84831));
        assert_eq!(parse_vmstat_field(text, "nr_free_pages"), Some(12345));
        assert_eq!(parse_vmstat_field(text, "no_such"), None);
        // 畸形行不误解析
        assert_eq!(parse_vmstat_field("pgmajfault notanumber\n", "pgmajfault"), None);
    }

    #[test]
    fn major_fault_uses_vmstat_source() {
        use crate::ebpfprog::registry::Carrier;
        let s = registry::spec_for("memory.major_fault").expect("应已注册");
        assert_eq!(s.source, registry::ProbeSource::Vmstat);
        assert_eq!(s.vmstat_field, Some("pgmajfault"));
        assert_eq!(s.carrier, Carrier::Count);
        assert_eq!(s.unit, "count");
        // vmstat 来源不挂 tracepoint ⇒ 无字段要求
        assert!(s.attaches.is_empty());
        assert!(s.requires.is_empty());
    }

    #[test]
    fn offcpu_gate_never_forges_a_reading() {
        // 门禁顺序与其它探针一致：本构建无 ebpf feature / 无 tracefs / 无能力位
        // 时必须给 unsupported + 原因；只有全绿的真实 BPF 路径才可能 Ok。
        // 关键口径：失败路径绝不返回「看起来像成功」的读数。
        match run_probe("sched.offcpu", 1) {
            Ok(ProbeOutcome::OffCpu(r)) => {
                assert_eq!(r.kind, "sched.offcpu");
                assert_eq!(r.to_json()["channel"], "probe-local");
            }
            Ok(other) => panic!("offcpu 不该产出其它承载：{other:?}"),
            Err(e) => {
                assert!(
                    e.is_unsupported() || matches!(e, RunqlatError::Internal(_)),
                    "失败必须结构化：{:?}",
                    e
                );
                assert!(!e.reason().trim().is_empty(), "失败必须带原因");
            }
        }
    }

    #[test]
    fn offcpu_result_declares_probe_local_channel() {
        // 通道口径（#74）：offcpu 不产出 bpf-event/v1（共享契约尚无 offcpu kind）
        let r = offcpu::OffCpuResult {
            kind: "sched.offcpu".to_string(),
            duration_secs: 1,
            window_s: 1.0,
            threshold_ms: 10,
            sample_rate: 1,
            observed: 0,
            count: 0,
            counted: 0,
            dropped: 0,
            budget_hit: false,
            buckets: Vec::new(),
            p99_ns: 0,
            counters: offcpu::OffCpuCounters::default(),
            orphans_cleaned: 0,
            top: Vec::new(),
            stacks: Vec::new(),
            stack_truncated: 0,
            stack_captured: 0,
            stack_loss: 0,
            stack_quality: "unsupported",
            stack_reason: "本构建未启用 ebpf feature".into(),
            per_cgroup: Vec::new(),
            artifact_ref: String::new(),
        };
        let j = r.to_json();
        assert_eq!(j["channel"], "probe-local");
        assert!(j.get("event").is_none(), "不得伪造 bpf-event/v1 事件");
        assert_eq!(j["state"], "ok");
        assert_eq!(j["stack_quality"], "unsupported");
    }

    #[test]
    fn count_top_n_sorts_desc_and_limits() {
        let mut m: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        *m.entry("a".into()).or_default() += 3;
        *m.entry("b".into()).or_default() += 9;
        *m.entry("c".into()).or_default() += 5;
        let top = count_top_n(&m, 2);
        assert_eq!(top, vec![("b".to_string(), 9), ("c".to_string(), 5)]);
        assert_eq!(count_top_n(&m, 10).len(), 3);
        assert!(count_top_n(&std::collections::HashMap::new(), 5).is_empty());
    }

    #[test]
    fn count_key_is_comm_and_dev() {
        assert_eq!(count_key("nginx", 0), "nginx");
        assert_eq!(count_key("nginx", 8), "nginx:dev8");
        assert_eq!(count_key("", 0), "unknown");
    }

    #[test]
    fn error_json_shape_for_cli() {
        let e = RunqlatError::Unsupported("能力位 tracepoint 不可用：x".into());
        assert!(e.is_unsupported());
        assert_eq!(e.reason(), "能力位 tracepoint 不可用：x");
        let i = RunqlatError::Internal("boom".into());
        assert!(!i.is_unsupported());
    }
}
