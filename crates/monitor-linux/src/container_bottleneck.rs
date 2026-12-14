//! 容器级瓶颈归因（issue #72）：把「容器 → 具体资源」的结论做成**证据**，
//! 走 Evidence Contract（quality 标注；unsupported 必须带 reason）。
//!
//! 判定口径（与 issue 判据「可区分 CPU 配额节流与宿主 CPU 饱和」对齐）：
//!
//! | 结论 | 依据 |
//! | --- | --- |
//! | `cpu_quota_throttled` | 容器 cpu.stat 的 `nr_throttled` 增长 > 0 ⇒ 受**自身** CPU 配额限制 |
//! | `host_cpu_saturated` | 宿主 CPU 使用率高（≥ 阈值）且容器未节流 ⇒ 压力来自**宿主**，不是配额 |
//! | `memory_pressure` | `memory.high` 被逼近（current ≥ high×阈值）或 memory.pressure some/full > 0 |
//! | `io_latency_high` | 容器级 IO 时延 p99 明显高于宿主同窗口 p99（倍数 ≥ 阈值） |
//! | `network` | 窗口内容器重传+丢包占宿主同窗口 ≥ 50% 且 ≥ 5 次（#81） |
//! | `none` | 以上都不成立（且数据可得） |
//!
//! 数据不可得时（读不到 cpu.stat / memory.pressure / 无探针窗口）→ **unsupported + reason**，
//! 不猜、不用 0 冒充。

use serde_json::{Value, json};

use crate::container::{ContainerInfo, PressureLine};
use monitor_core::evidence::{self, EvidenceRecord, Quality};

/// 宿主 CPU 饱和阈值（使用率 %）。
pub const HOST_CPU_SATURATED_PCT: f64 = 85.0;
/// 内存逼近软限的阈值（占 memory.high 的比例）。
pub const MEM_HIGH_RATIO: f64 = 0.9;
/// 容器 IO 时延高于宿主的倍数阈值。
pub const IO_LATENCY_RATIO: f64 = 3.0;
/// 网络归因：容器在宿主同窗口重传+丢包中的最低占比（#81）。
pub const NETWORK_SHARE_RATIO: f64 = 0.5;
/// 网络归因：窗口内容器重传+丢包的最低事件数（低于此不判网络，避免小样本抖动）。
pub const NETWORK_MIN_EVENTS: u64 = 5;

/// 归因结论类别。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bottleneck {
    /// 容器自身 CPU 配额节流。
    CpuQuotaThrottled,
    /// 宿主 CPU 饱和（非容器配额）。
    HostCpuSaturated,
    /// 内存压力（逼近软限 / PSI 压力）。
    MemoryPressure,
    /// 容器级 IO 时延偏高。
    IoLatencyHigh,
    /// 容器网络重传/丢包占宿主同窗口主导（#81）。
    Network,
    /// 未发现明显瓶颈。
    None,
}

impl Bottleneck {
    pub fn kind(self) -> &'static str {
        match self {
            Bottleneck::CpuQuotaThrottled => "container.bottleneck.cpu_quota_throttled",
            Bottleneck::HostCpuSaturated => "container.bottleneck.host_cpu_saturated",
            Bottleneck::MemoryPressure => "container.bottleneck.memory_pressure",
            Bottleneck::IoLatencyHigh => "container.bottleneck.io_latency_high",
            Bottleneck::Network => "container.bottleneck.network",
            Bottleneck::None => "container.bottleneck.none",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Bottleneck::CpuQuotaThrottled => "CPU 配额节流",
            Bottleneck::HostCpuSaturated => "宿主 CPU 饱和",
            Bottleneck::MemoryPressure => "内存压力",
            Bottleneck::IoLatencyHigh => "IO 时延偏高",
            Bottleneck::Network => "网络重传/丢包",
            Bottleneck::None => "无明显瓶颈",
        }
    }
}

/// 一次归因的输入。
pub struct AttributionInput<'a> {
    /// 容器采样（需含 cgroup_id / 节流字段 / 内存字段）。
    pub container: &'a ContainerInfo,
    /// 上一次采样（用于算节流增量）；None ⇒ 无增量口径。
    pub prev_throttled: Option<u64>,
    /// 宿主 CPU 使用率（%）。
    pub host_cpu_pct: Option<f64>,
    /// 宿主同窗口的 IO 延迟 p99（纳秒），用于与容器对比。
    pub host_io_p99_ns: Option<u64>,
    /// 容器级 IO 延迟（count, p99_ns），来自探针的 per-cgroup 维度。
    pub container_io: Option<(u64, u64)>,
    /// 容器网络（重传数, 丢包数），来自计数类探针的 per-cgroup 维度（#81）。
    /// None = 探针窗口不可得（无 ebpf feature / 能力位缺失），网络维度记 insufficient。
    pub container_net: Option<(u64, u64)>,
    /// 全系统同窗口网络（重传数, IP 丢弃数）总量（容器 netns 已去重合并），用于算容器占比。
    pub host_net: Option<(u64, u64)>,
}

/// 归因结果：结论 + 依据（可解释）。
#[derive(Clone, Debug)]
pub struct Attribution {
    pub bottleneck: Bottleneck,
    /// 依据说明（人可读，进证据 reason/说明）。
    pub basis: String,
    /// 结论是否**数据不足**（⇒ 证据 quality=unsupported + reason）。
    pub insufficient: Option<String>,
}

/// 判定单个容器的瓶颈归因。
pub fn attribute(input: &AttributionInput<'_>) -> Attribution {
    let c = input.container;

    // 某个维度数据不足时**不提前返回**：记录不足，继续判定其它维度
    // （否则"读不到节流计数"会掩盖内存压力/IO 时延等真实结论）。
    let mut insufficient: Option<String> = None;

    // --- 1. CPU 配额节流：容器自身 cpu.stat 的 nr_throttled 增长（最高优先）---
    let throttled_now = c.cpu_nr_throttled;
    match (input.prev_throttled, throttled_now) {
        (Some(prev), Some(now)) if now > prev => {
            let delta = now - prev;
            let ratio = c
                .cpu_nr_periods
                .filter(|p| *p > 0)
                .map(|p| delta as f64 / p as f64 * 100.0);
            return Attribution {
                bottleneck: Bottleneck::CpuQuotaThrottled,
                basis: match ratio {
                    Some(r) => format!("窗口内被限速 {delta} 次（占配额周期 {r:.1}%）"),
                    None => format!("窗口内被限速 {delta} 次"),
                },
                insufficient: None,
            };
        }
        (None, Some(_)) => {
            // 有节流计数但无上次采样 ⇒ 无法判断「窗口内是否被限速」
            insufficient = Some("需要两次采样才能判断节流增量（首次采样只给累计值）".to_string());
        }
        (_, None) => {
            insufficient = Some("该 cgroup 未提供 CPU 配额节流计数".to_string());
        }
        _ => {}
    }

    // --- 2. 宿主 CPU 饱和（容器未节流时）---
    if let Some(host) = input.host_cpu_pct
        && host >= HOST_CPU_SATURATED_PCT
    {
        return Attribution {
            bottleneck: Bottleneck::HostCpuSaturated,
            basis: format!("宿主 CPU 使用率 {host:.1}%（≥ {HOST_CPU_SATURATED_PCT:.0}%），容器自身未被限速"),
            insufficient: None,
        };
    }

    // --- 3. 内存压力 ---
    if let Some(high) = c
        .memory_high
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| *v > 0)
        && let Some(cur) = c.memory_current
    {
        let ratio = cur as f64 / high as f64;
        if ratio >= MEM_HIGH_RATIO {
            return Attribution {
                bottleneck: Bottleneck::MemoryPressure,
                basis: format!(
                    "内存 {cur} / 软限 {high}（{:.0}% ≥ {:.0}%）",
                    ratio * 100.0,
                    MEM_HIGH_RATIO * 100.0
                ),
                insufficient: None,
            };
        }
    }
    if let Some(p) = c.memory_pressure_full
        && (p.avg10 > 0.0 || p.total > 0)
    {
        return Attribution {
            bottleneck: Bottleneck::MemoryPressure,
            basis: format!(
                "内存回收吃满（PSI full avg10={:.2}，total={}）",
                p.avg10, p.total
            ),
            insufficient: None,
        };
    }
    if let Some(p) = c.memory_pressure_some
        && (p.avg10 > 0.0 || p.total > 0)
    {
        return Attribution {
            bottleneck: Bottleneck::MemoryPressure,
            basis: format!(
                "内存回收有压力（PSI some avg10={:.2}，total={}）",
                p.avg10, p.total
            ),
            insufficient: None,
        };
    }

    // --- 4. 容器级 IO 时延高于宿主 ---
    if let Some((cnt, p99)) = input.container_io
        && cnt > 0
        && let Some(host_p99) = input.host_io_p99_ns
        && host_p99 > 0
        && p99 as f64 >= host_p99 as f64 * IO_LATENCY_RATIO
    {
        return Attribution {
            bottleneck: Bottleneck::IoLatencyHigh,
            basis: format!(
                "容器 IO 延迟 p99={p99}ns，高于宿主同窗口 p99={host_p99}ns（≥ {IO_LATENCY_RATIO:.0}×）"
            ),
            insufficient: None,
        };
    }

    // --- 5. 网络：容器在宿主同窗口的重传/丢包占比（#81）---
    // 数据可得才判定；不可得只在「即将落回 none」时记 insufficient——
    // 若更高优先级已给出正结论，网络维度缺失不推翻它（与 #72 的不提前返回原则一致）。
    match (input.container_net, input.host_net) {
        (Some((cretrans, cdrop)), Some((hretrans, hdrop))) => {
            let c = cretrans.saturating_add(cdrop);
            let h = hretrans.saturating_add(hdrop);
            if c >= NETWORK_MIN_EVENTS
                && h > 0
                && (c as f64 / h as f64) >= NETWORK_SHARE_RATIO
            {
                return Attribution {
                    bottleneck: Bottleneck::Network,
                    basis: format!(
                        "窗口内重传 {cretrans} / IP 层丢弃 {cdrop}（合计 {c}），占全系统同窗口 {h} 的 {:.0}%（≥ {:.0}% 且 ≥ {NETWORK_MIN_EVENTS} 次）",
                        c as f64 / h as f64 * 100.0,
                        NETWORK_SHARE_RATIO * 100.0
                    ),
                    insufficient: None,
                };
            }
        }
        _ => {
            if insufficient.is_none() {
                insufficient = Some(
                    "网络维度不可得：计数类探针窗口未产出（无 ebpf feature / 能力位缺失 / 租约占用）"
                        .to_string(),
                );
            }
        }
    }

    Attribution {
        bottleneck: Bottleneck::None,
        basis: "未见配额节流 / 宿主饱和 / 内存压力 / IO 时延 / 网络异常".to_string(),
        insufficient,
    }
}

/// 归因结论 → 证据（Evidence Contract）。
pub fn attribution_evidence(
    att: &Attribution,
    resource_id: &str,
    source: &str,
    seq: &mut u64,
) -> EvidenceRecord {
    let mut rec = EvidenceRecord::new(
        &evidence::evidence_id(*seq),
        resource_id,
        source,
        att.bottleneck.kind(),
    );
    *seq += 1;
    match &att.insufficient {
        Some(reason) => {
            rec.quality = Quality::Unsupported;
            rec.reason = Some(reason.clone());
            rec.value = Some(json!(att.basis));
            rec.unit = Some("text".to_string());
            rec.window = Some("instant".to_string());
        }
        None => {
            rec.quality = Quality::Valid;
            rec.value = Some(json!(att.bottleneck.label()));
            rec.unit = Some("text".to_string());
            rec.window = Some("instant".to_string());
        }
    }
    rec
}

/// 便捷：PSI 行是否「有压力」。
pub fn pressure_active(p: &PressureLine) -> bool {
    p.avg10 > 0.0 || p.total > 0
}

/// 便捷：把探针的 per-cgroup 维度映射到容器（cgroup_id → 容器）。
pub fn container_io_lookup(
    containers: &[ContainerInfo],
    per_cgroup: &[(u64, u64, u64)],
) -> Vec<(usize, u64, u64)> {
    let mut out = Vec::new();
    for (i, c) in containers.iter().enumerate() {
        let Some(cg) = c.cgroup_id else { continue };
        if let Some((_, cnt, p99)) = per_cgroup.iter().find(|(g, _, _)| *g == cg) {
            out.push((i, *cnt, *p99));
        }
    }
    out
}

/// 归因结果 → JSON（MCP/CLI 友好）。
pub fn attribution_json(att: &Attribution) -> Value {
    json!({
        "kind": att.bottleneck.kind(),
        "label": att.bottleneck.label(),
        "basis": att.basis,
        "quality": if att.insufficient.is_some() { "unsupported" } else { "valid" },
        "reason": att.insufficient,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::ContainerIdentity;

    fn ctl() -> ContainerInfo {
        ContainerInfo {
            identity: ContainerIdentity::default(),
            cgroup_path: "docker/abc".into(),
            ..Default::default()
        }
    }

    #[test]
    fn throttling_beats_host_saturation() {
        let c = ContainerInfo {
            cpu_nr_throttled: Some(5),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(2),
            host_cpu_pct: Some(95.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        // 自身配额节流优先于宿主饱和（issue 判据①）
        assert_eq!(a.bottleneck, Bottleneck::CpuQuotaThrottled);
        assert!(a.basis.contains("限速"), "{}", a.basis);
        assert!(a.insufficient.is_none());
    }

    #[test]
    fn host_saturation_when_not_throttled() {
        let c = ContainerInfo {
            cpu_nr_throttled: Some(2),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(2),
            host_cpu_pct: Some(95.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        assert_eq!(a.bottleneck, Bottleneck::HostCpuSaturated);
    }

    #[test]
    fn memory_high_pressure() {
        let c = ContainerInfo {
            memory_current: Some(100 * 1024 * 1024),
            memory_high: Some("104857600".into()), // 100MiB
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        assert_eq!(a.bottleneck, Bottleneck::MemoryPressure);
    }

    #[test]
    fn io_latency_above_host() {
        let c = ctl();
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: Some(1_000),
            container_io: Some((10, 10_000)),
            container_net: None,
            host_net: None,
        });
        assert_eq!(a.bottleneck, Bottleneck::IoLatencyHigh);
    }

    #[test]
    fn missing_throttle_data_is_insufficient_not_guessed() {
        let c = ctl();
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: None,
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        assert!(a.insufficient.is_some(), "数据不足必须如实标注");
    }

    #[test]
    fn none_when_all_healthy() {
        let c = ContainerInfo {
            cpu_nr_throttled: Some(0),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(0),
            host_cpu_pct: Some(5.0),
            host_io_p99_ns: Some(1000),
            container_io: Some((5, 1100)),
            // 网络数据可得且占比低（2/20 = 10% < 50%）⇒ 真·健康，不带 insufficient
            container_net: Some((1, 1)),
            host_net: Some((10, 10)),
        });
        assert_eq!(a.bottleneck, Bottleneck::None);
        assert!(a.insufficient.is_none(), "各维度数据可得且健康不应标数据不足");
    }

    /// #81：容器在宿主同窗口的重传/丢包占主导 ⇒ 网络归因。
    #[test]
    fn network_dominance_triggers() {
        let c = ContainerInfo {
            cpu_nr_throttled: Some(0),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &c,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: Some((8, 4)), // 合计 12
            host_net: Some((10, 6)),    // 合计 16 ⇒ 75% ≥ 50% 且 ≥ 5 次
        });
        assert_eq!(a.bottleneck, Bottleneck::Network);
        assert!(a.insufficient.is_none());
        assert!(a.basis.contains("75"), "判据应写明占比：{}", a.basis);
        assert!(a.basis.contains("重传 8"), "判据应写明重传数：{}", a.basis);
    }

    /// #81：小样本或占比不足 ⇒ 不判网络（避免抖动误报）。
    #[test]
    fn network_below_threshold_is_none() {
        let base = ContainerInfo {
            cpu_nr_throttled: Some(0),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        // 占比够但次数不足（2 < 5）
        let a = attribute(&AttributionInput {
            container: &base,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: Some((2, 0)),
            host_net: Some((2, 0)),
        });
        assert_eq!(a.bottleneck, Bottleneck::None, "小样本不得判网络");
        // 次数够但占比不足（6/40 = 15% < 50%）
        let b = attribute(&AttributionInput {
            container: &base,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: Some((5, 1)),
            host_net: Some((30, 10)),
        });
        assert_eq!(b.bottleneck, Bottleneck::None, "占比不足不得判网络");
        assert!(b.insufficient.is_none(), "数据可得且不达标不是数据不足");
    }

    /// #81：网络维度缺席的两种归宿——
    /// 有正结论 ⇒ 不被推翻（不标 insufficient）；无结论 ⇒ none + 数据不足（不伪造健康）。
    #[test]
    fn missing_network_keeps_positive_and_marks_none_unreliable() {
        // 有正结论（节流）：网络缺席不影响
        let throttled = ContainerInfo {
            cpu_nr_throttled: Some(9),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let a = attribute(&AttributionInput {
            container: &throttled,
            prev_throttled: Some(2),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        assert_eq!(a.bottleneck, Bottleneck::CpuQuotaThrottled);
        assert!(a.insufficient.is_none(), "正结论不应被网络缺席污染");
        // 无正结论：落回 none 且如实标数据不足
        let healthy = ContainerInfo {
            cpu_nr_throttled: Some(0),
            cpu_nr_periods: Some(100),
            ..ctl()
        };
        let b = attribute(&AttributionInput {
            container: &healthy,
            prev_throttled: Some(0),
            host_cpu_pct: Some(10.0),
            host_io_p99_ns: None,
            container_io: None,
            container_net: None,
            host_net: None,
        });
        assert_eq!(b.bottleneck, Bottleneck::None);
        let reason = b.insufficient.expect("网络缺席必须记数据不足");
        assert!(reason.contains("网络"), "{reason}");
    }
}
