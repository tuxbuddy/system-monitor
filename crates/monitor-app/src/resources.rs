//! 资源管理器页面的**视图模型**（纯逻辑，不依赖 egui 渲染 → 可单测）。
//!
//! 页面渲染留在 app.rs；本模块只做数据整形与派生计算。

use monitor_core::psi::PsiSnapshot;
use monitor_linux::cgroup::GroupState;
use monitor_linux::container::ContainerInfo;
use monitor_linux::procstats::ProcUsage;

/// 归因表三个 Tab。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttrTab {
    Process,
    Group,
    Container,
}

/// 进程排序键。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortKey {
    Cpu,
    Mem,
    Rss,
    Pid,
}

/// 进程排序（返回下标；desc 控制方向）。
pub fn sort_processes(procs: &[ProcUsage], key: SortKey, desc: bool) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..procs.len()).collect();
    idx.sort_by(|&a, &b| {
        let (pa, pb) = (&procs[a], &procs[b]);
        let ord = match key {
            SortKey::Cpu => pa.cpu_percent.total_cmp(&pb.cpu_percent),
            SortKey::Mem => pa.mem_percent.total_cmp(&pb.mem_percent),
            SortKey::Rss => pa.rss_kb.cmp(&pb.rss_kb),
            SortKey::Pid => pa.pid.cmp(&pb.pid),
        };
        let ord = if desc { ord.reverse() } else { ord };
        ord.then_with(|| pa.pid.cmp(&pb.pid))
    });
    idx
}

/// 容器资源占比。
#[derive(Clone, Debug)]
pub struct ContainerShare {
    pub resource_id: String,
    pub runtime: String,
    pub pod_uid: Option<String>,
    /// None = 无上次采样 / 数据不足 ⇒ 页面显示 n/a（**不猜数**）。
    pub cpu_pct: Option<f32>,
    pub mem_pct: f32,
    /// 网络收速率（KB/s，两次累计字节差值）；None = 无上次采样 / 读不到 netns 计数。
    pub net_rx_kbps: Option<f32>,
    /// 网络发速率（KB/s，同上）。
    pub net_tx_kbps: Option<f32>,
}

/// 按容器汇总 CPU/内存/网络占比。
///
/// `prev_cpu_usec`：上一次采样时各容器 `resource_id → cpu_usage_usec`；
/// `interval_secs`：两次采样间隔。CPU 百分比 = Δcpu_usec/1e6 / 间隔 / CPU 数 × 100。
/// `prev_net`：上一次采样 `resource_id → (rx_bytes, tx_bytes)`（#81）；速率 = Δ字节 / 1024 / 间隔。
pub fn container_shares(
    containers: &[ContainerInfo],
    prev_cpu_usec: &std::collections::HashMap<String, u64>,
    prev_net: &std::collections::HashMap<String, (u64, u64)>,
    interval_secs: f64,
    cpus: usize,
    total_mem_kb: u64,
) -> Vec<ContainerShare> {
    let cpus = cpus.max(1) as f64;
    let mut out: Vec<ContainerShare> = containers
        .iter()
        .map(|c| {
            let rid = c.identity.resource_id();
            let cpu_pct = match (c.cpu_usage_usec, prev_cpu_usec.get(&rid), interval_secs) {
                (Some(cur), Some(prev), secs) if secs > 0.0 && cur >= *prev => Some(
                    (((cur - prev) as f64 / 1e6 / secs / cpus * 100.0).clamp(0.0, 100.0)) as f32,
                ),
                _ => None,
            };
            let (net_rx_kbps, net_tx_kbps) = match (
                c.net_rx_bytes,
                c.net_tx_bytes,
                prev_net.get(&rid),
                interval_secs,
            ) {
                (Some(rx), Some(tx), Some((prx, ptx)), secs)
                    if secs > 0.0 && rx >= *prx && tx >= *ptx =>
                {
                    (
                        Some(((rx - prx) as f64 / 1024.0 / secs) as f32),
                        Some(((tx - ptx) as f64 / 1024.0 / secs) as f32),
                    )
                }
                _ => (None, None),
            };
            ContainerShare {
                resource_id: rid,
                runtime: c.identity.runtime.as_str().to_string(),
                pod_uid: c.identity.pod_uid.clone(),
                cpu_pct,
                net_rx_kbps,
                net_tx_kbps,
                mem_pct: match (c.memory_current, total_mem_kb) {
                    (Some(bytes), total) if total > 0 => {
                        (bytes as f64 / (total as f64 * 1024.0) * 100.0) as f32
                    }
                    _ => 0.0,
                },
            }
        })
        .collect();
    out.sort_by(|a, b| b.mem_pct.total_cmp(&a.mem_pct));
    out
}

/// PSI 瓶颈：some.avg10 最高者。
pub fn psi_bottleneck(psi: &PsiSnapshot) -> Option<(String, f32)> {
    let mut best: Option<(String, f32)> = None;
    for (name, res) in [("cpu", psi.cpu), ("memory", psi.memory), ("io", psi.io)] {
        let Some(r) = res else { continue };
        let v = r.some.avg10;
        if v <= 0.0 {
            continue;
        }
        match &best {
            Some((_, bv)) if *bv >= v => {}
            _ => best = Some((name.to_string(), v)),
        }
    }
    best
}

/// 直方图 → 条形（le, **该桶增量**, 占最大桶增量比例）。
///
/// 输入是累计直方图（契约要求 count 不回退），画图必须用**相邻差值**，
/// 否则每根条都是累计值（末桶恒 100%），形状无意义。
pub fn histogram_bars(buckets: &[(u64, u64)], _width: usize) -> Vec<(u64, u64, f32)> {
    let mut prev = 0u64;
    let mut deltas: Vec<(u64, u64)> = Vec::with_capacity(buckets.len());
    for (le, c) in buckets {
        let d = c.saturating_sub(prev);
        prev = *c;
        deltas.push((*le, d));
    }
    let max = deltas.iter().map(|(_, d)| *d).max().unwrap_or(0);
    deltas
        .iter()
        .map(|(le, d)| {
            let pct: f32 = if max == 0 {
                0.0
            } else {
                ((*d as f64 / max as f64).clamp(0.0, 1.0)) as f32
            };
            (*le, *d, pct)
        })
        .collect()
}

/// 探针 kind 按域归组（调度/存储/内存/网络/中断）。
pub fn kind_domains() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut domains: Vec<(&'static str, Vec<&'static str>)> = vec![
        ("调度", vec![]),
        ("存储", vec![]),
        ("内存", vec![]),
        ("网络", vec![]),
        ("中断", vec![]),
    ];
    for s in monitor_linux::ebpfprog::registry::specs() {
        let domain = if s.kind.starts_with("sched.") {
            "调度"
        } else if s.kind.starts_with("blockio.") || s.kind.starts_with("vfs.") {
            "存储"
        } else if s.kind.starts_with("memory.") {
            "内存"
        } else if s.kind.starts_with("net.") {
            "网络"
        } else if s.kind.starts_with("irq.") {
            "中断"
        } else {
            "调度"
        };
        if let Some(d) = domains.iter_mut().find(|(name, _)| *name == domain) {
            d.1.push(s.kind);
        }
    }
    domains.retain(|(_, k)| !k.is_empty());
    domains
}

/// unsupported 的处置提示（不伪造能力，只说明怎么拿到能力）。
pub fn unsupported_hint(reason: &str) -> String {
    if reason.contains("权限") || reason.contains("EPERM") {
        "需要 root：sudo system-monitor ebpf-probe --kind <k>".to_string()
    } else if reason.contains("租约") {
        "探针已被其他组件占用（见 owner/pid）；待其释放或改用其它 kind".to_string()
    } else if reason.contains("tracefs") {
        "tracefs 未挂载或该内核缺少所需事件：确认 /sys/kernel/tracing 可读".to_string()
    } else if reason.contains("SM_EBPF_MAX_SECS") {
        "缩短窗口或调大预算 SM_EBPF_MAX_SECS".to_string()
    } else if reason.contains("字段") {
        "该内核不提供此探针所需的事件字段（不产出可能错配的读数）".to_string()
    } else {
        format!("不可用：{reason}")
    }
}

/// 调度分组行（归因表用）。
pub type GroupRow = (String, Option<u32>, usize, u32, Option<f64>);

/// 取调度分组的展示行：名称 / cpu_max% / 进程数 / 权重 / 节流比。
pub fn group_rows(groups: &[GroupState]) -> Vec<GroupRow> {
    groups
        .iter()
        .map(|g| {
            let ratio = g.throttle.map(|(periods, throttled, _)| {
                if periods == 0 {
                    0.0
                } else {
                    throttled as f64 / periods as f64
                }
            });
            (
                g.name.clone(),
                g.cpu_max_pct,
                g.procs,
                g.cpu_weight,
                ratio,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use monitor_core::psi::{PsiLine, PsiResource};

    fn proc(pid: i32, comm: &str, cpu: f32) -> ProcUsage {
        ProcUsage {
            pid,
            ppid: 0,
            uid: 0,
            comm: comm.to_string(),
            user: "u".to_string(),
            cpu_percent: cpu,
            nice: 0,
            state: 'S',
            rss_kb: 100,
            mem_percent: 1.0,
        }
    }

    #[test]
    fn sort_processes_by_cpu_desc() {
        let procs = vec![proc(1, "a", 1.0), proc(2, "b", 9.0)];
        let idx = sort_processes(&procs, SortKey::Cpu, true);
        assert_eq!(idx, vec![1, 0]);
        let idx = sort_processes(&procs, SortKey::Cpu, false);
        assert_eq!(idx, vec![0, 1]);
    }

    #[test]
    fn histogram_bars_use_bucket_deltas_not_cumulative() {
        let buckets = vec![(1u64, 2u64), (3, 5), (7, 5)];
        let bars = histogram_bars(&buckets, 3);
        assert_eq!(bars.len(), 3);
        // 累计 2/5/5 ⇒ 增量 2/3/0
        assert_eq!(
            bars.iter().map(|b| b.1).collect::<Vec<_>>(),
            vec![2, 3, 0]
        );
        assert!((bars[0].2 - 2.0 / 3.0).abs() < 1e-6, "{bars:?}");
        assert!((bars[1].2 - 1.0).abs() < 1e-6, "{bars:?}");
        assert_eq!(bars[2].2, 0.0);
        assert!(bars.iter().all(|b| (0.0..=1.0).contains(&b.2)));
    }

    #[test]
    fn psi_bottleneck_picks_highest_some() {
        let psi = PsiSnapshot {
            cpu: Some(PsiResource {
                some: PsiLine {
                    avg10: 1.0,
                    ..Default::default()
                },
                full: None,
            }),
            memory: Some(PsiResource {
                some: PsiLine {
                    avg10: 30.0,
                    ..Default::default()
                },
                full: None,
            }),
            io: Some(PsiResource {
                some: PsiLine {
                    avg10: 5.0,
                    ..Default::default()
                },
                full: None,
            }),
        };
        let b = psi_bottleneck(&psi).expect("应有瓶颈");
        assert_eq!(b.0, "memory");
        assert_eq!(b.1, 30.0);
    }

    #[test]
    fn kind_domains_cover_registered_kinds() {
        let doms = kind_domains();
        assert!(!doms.is_empty());
        let all: Vec<&str> = doms.iter().flat_map(|(_, k)| k.iter().copied()).collect();
        for s in monitor_linux::ebpfprog::registry::specs() {
            assert!(all.contains(&s.kind), "kind {} 未归域", s.kind);
        }
    }

    #[test]
    fn container_shares_cpu_needs_two_samples() {
        let mut c = ContainerInfo::default();
        c.identity.runtime = monitor_linux::container::Runtime::Docker;
        c.identity.container_id = Some("abc123def456".to_string());
        c.memory_current = Some(512 * 1024 * 1024);
        c.cpu_usage_usec = Some(2_000_000);
        let mut prev = std::collections::HashMap::new();
        prev.insert(c.identity.resource_id(), 1_000_000u64);
        // 有上次采样 ⇒ 有百分比
        let s = container_shares(
            std::slice::from_ref(&c),
            &prev,
            &std::collections::HashMap::new(),
            2.0,
            4,
            8 * 1024 * 1024,
        );
        assert_eq!(s.len(), 1);
        assert!(s[0].cpu_pct.is_some(), "两次采样应给出 CPU%");
        // 无上次采样 ⇒ None（不猜数）
        let s2 = container_shares(
            std::slice::from_ref(&c),
            &std::collections::HashMap::new(),
            &std::collections::HashMap::new(),
            2.0,
            4,
            8 * 1024 * 1024,
        );
        assert!(s2[0].cpu_pct.is_none(), "首次采样不得猜 CPU%");
        assert!(s2[0].mem_pct > 0.0);
    }

    /// #81：网络速率 = 两次累计字节差值；无上次采样 / 读不到计数 ⇒ None（不猜数）。
    #[test]
    fn container_shares_net_rate_needs_two_samples() {
        let mut c = ContainerInfo::default();
        c.identity.runtime = monitor_linux::container::Runtime::Docker;
        c.identity.container_id = Some("abc123def456".to_string());
        c.net_rx_bytes = Some(100 * 1024);
        c.net_tx_bytes = Some(50 * 1024);
        let mut prev = std::collections::HashMap::new();
        prev.insert(c.identity.resource_id(), (0u64, 0u64));
        // 2 秒内收 100KB / 发 50KB ⇒ 50 / 25 KB/s
        let s = container_shares(
            std::slice::from_ref(&c),
            &std::collections::HashMap::new(),
            &prev,
            2.0,
            4,
            8 * 1024 * 1024,
        );
        let rx = s[0].net_rx_kbps.expect("两次采样应给出收速率");
        let tx = s[0].net_tx_kbps.expect("两次采样应给出发速率");
        assert!((rx - 50.0).abs() < 0.01, "收速率应 50KB/s，实际 {rx}");
        assert!((tx - 25.0).abs() < 0.01, "发速率应 25KB/s，实际 {tx}");
        // 无上次采样 ⇒ None（不猜数）
        let s2 = container_shares(
            std::slice::from_ref(&c),
            &std::collections::HashMap::new(),
            &std::collections::HashMap::new(),
            2.0,
            4,
            8 * 1024 * 1024,
        );
        assert!(s2[0].net_rx_kbps.is_none(), "首次采样不得猜网络速率");
        assert!(s2[0].net_tx_kbps.is_none());
        // 读不到网络计数 ⇒ None（不伪造 0）
        let mut c3 = ContainerInfo::default();
        c3.identity.runtime = monitor_linux::container::Runtime::Docker;
        c3.identity.container_id = Some("abc123def456".to_string());
        let s3 = container_shares(
            std::slice::from_ref(&c3),
            &std::collections::HashMap::new(),
            &prev,
            2.0,
            4,
            8 * 1024 * 1024,
        );
        assert!(s3[0].net_rx_kbps.is_none(), "无 netns 计数不得显示 0 速率");
    }

    #[test]
    fn unsupported_hint_mentions_sudo_for_permission() {
        let h = unsupported_hint("挂载 tracepoint 失败：权限不足");
        assert!(h.contains("sudo") || h.contains("权限"), "{h}");
    }
}
