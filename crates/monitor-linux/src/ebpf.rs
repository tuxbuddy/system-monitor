//! eBPF 诊断实验（#27 → #43）：特性位能力探测、资源上限、显式 unsupported 报告。
//!
//! 能力口径（#43）：不再用「内核 ≥ 5.8」整体放行或整体拒绝，而是**逐特性位探测**——
//! bpf(2) / tracepoint / kprobe / BTF / ringbuf / perfbuf / fentry 各自给出
//! 可用性与**探测依据**；首批实验场景依赖的必需特性全绿才判 supported。
//! 任一特性探测不到 ⇒ 该特性 quality=unsupported 且带 reason，
//! 绝不伪装成正常（与仓库「不伪造能力」不变量一致）。
//!
//! 事件侧口径（#43）：三个首批场景的输出 kind 与 manage-agent 的 ebpf-sensor
//! 共享同一份命名表（monitor_core::probeschema），线格式与黄金向量见
//! docs/superpowers/specs/2026-12-12-bpf-event-schema.json。
//!
//! 其它边界（与 roadmap 一致）：
//! - **默认构建不引入 eBPF 依赖**：本模块只做能力探测与实验脚手架，
//!   真正的 prog/map 加载在 ebpf feature 下经 tracefs 路径验证，
//!   未满足前提时明确报 unsupported，绝不伪造数据或静默降级。
//! - 权限模型与 probe-helper 一致：特权操作在独立 root 服务，GUI 不提权。
//! - 同机部署时本仓与 manage-agent 的探针所有权规则见 docs/probe-ownership.md。

use monitor_core::evidence::{self, EvidenceRecord, Quality};
use monitor_core::probeschema;
use serde_json::{json, Value};

/// 首批实验场景定义：名字、证据 kind 与可复现实验说明。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Experiment {
    /// 场景名。
    pub name: &'static str,
    /// 共享事件契约里的 kind（两侧一致）。
    pub evidence_kind: &'static str,
    /// 人可读说明。
    pub description: &'static str,
}

/// 三个首批场景（调度延迟 / 块 I/O 延迟 / TCP 重传）。
pub const EXPERIMENTS: &[Experiment] = &[
    Experiment {
        name: "sched_delay",
        evidence_kind: "sched.runqlat",
        description: "调度延迟：tracepoint sched/sched_switch 计数 + 采样运行队列等待；eBPF 版本用 hist 观测 p99",
    },
    Experiment {
        name: "block_io_latency",
        evidence_kind: "blockio.latency",
        description: "块 I/O 延迟：block_rq_issue/block_rq_complete kprobe 配对；eBPF 版本用 map 聚合直方图",
    },
    Experiment {
        name: "tcp_retrans",
        evidence_kind: "net.tcp_retrans",
        description: "TCP 重传：tcp_retransmit_skb tracepoint 计数 + /proc/net/snmp 交叉验证",
    },
];

/// 单项特性探测结果。
#[derive(Clone, Debug, PartialEq)]
pub struct EbpfFeature {
    /// 特性名（如 ringbuf）。
    pub name: &'static str,
    /// 是否可用。
    pub ok: bool,
    /// 探测依据 / 不可用原因（人可读）。
    pub detail: String,
    /// 首批实验场景是否依赖该特性。
    pub required: bool,
}

/// eBPF 能力矩阵：按特性位给出结论，而不是按内核版本整体下判断。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EbpfCapability {
    /// 内核主次版本（读不到时为 None）。
    pub kernel: Option<(u64, u64)>,
    /// 逐特性探测结果。
    pub features: Vec<EbpfFeature>,
}

impl EbpfCapability {
    /// 首批实验场景是否可跑：必需特性全部可用。
    pub fn supported(&self) -> bool {
        let required: Vec<&EbpfFeature> = self.features.iter().filter(|f| f.required).collect();
        !required.is_empty() && required.iter().all(|f| f.ok)
    }

    /// 不可用特性（含原因）。
    pub fn unsupported_reasons(&self) -> Vec<String> {
        self.features
            .iter()
            .filter(|f| !f.ok)
            .map(|f| format!("{}：{}", f.name, f.detail))
            .collect()
    }

    /// 必需但不可用的特性名。
    pub fn missing_required(&self) -> Vec<&'static str> {
        self.features
            .iter()
            .filter(|f| f.required && !f.ok)
            .map(|f| f.name)
            .collect()
    }

    /// JSON 报告（MCP ebpf_doctor 工具）。
    pub fn to_json(&self) -> Value {
        json!({
            "supported": self.supported(),
            "kernel": self.kernel.map(|(maj, min)| format!("{maj}.{min}")),
            "features": self.features.iter().map(|f| json!({
                "name": f.name, "ok": f.ok, "detail": f.detail, "required": f.required,
            })).collect::<Vec<_>>(),
            "unavailable": self.features.iter().filter(|f| !f.ok).map(|f| f.name).collect::<Vec<_>>(),
            "missing_required": self.missing_required(),
        })
    }

    /// 能力位 → 证据契约记录（kind = capability.ebpf.<特性>）。
    ///
    /// 可用 → quality=valid（value = 探测依据）；不可用 → quality=unsupported
    /// 且 reason 说明为什么不可用（下游 AI 必须看到原因，不能当成「正常」）。
    pub fn to_evidence(&self, resource_id: &str, source: &str) -> Vec<EvidenceRecord> {
        self.features
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let mut rec = EvidenceRecord::new(
                    &evidence::evidence_id(i as u64 + 1),
                    resource_id,
                    source,
                    &format!("capability.ebpf.{}", f.name),
                );
                let detail = f.detail.trim();
                if f.ok {
                    rec.value = Some(json!(if detail.is_empty() { "ok" } else { detail }));
                    rec.unit = Some("text".to_string());
                    rec.quality = Quality::Valid;
                } else {
                    rec.quality = Quality::Unsupported;
                    rec.reason = Some(if detail.is_empty() {
                        format!("eBPF 特性 {} 不可用", f.name)
                    } else {
                        detail.to_string()
                    });
                }
                rec
            })
            .collect()
    }
}

/// 资源上限（实验会话级；防止 map/日志失控）。
#[derive(Clone, Copy, Debug)]
pub struct ResourceLimits {
    /// map 条目上限（每场景）。
    pub max_map_entries: u32,
    /// 单会话最长秒数。
    pub max_session_secs: u64,
    /// 事件采样率（每 N 次 1 条）。
    pub sample_rate: u32,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self { max_map_entries: 16_384, max_session_secs: 300, sample_rate: 1 }
    }
}

impl ResourceLimits {
    pub fn from_env() -> Self {
        let get = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        Self {
            max_map_entries: get("SM_EBPF_MAX_ENTRIES", 16_384).max(64) as u32,
            max_session_secs: get("SM_EBPF_MAX_SECS", 300).max(1),
            sample_rate: get("SM_EBPF_MAX_SAMPLE_RATE", 1).max(1) as u32,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "max_map_entries": self.max_map_entries,
            "max_session_secs": self.max_session_secs,
            "sample_rate": self.sample_rate,
        })
    }
}

/// 内核主次版本号（uname -r "6.8.0-xx"）。
pub fn kernel_version() -> Option<(u64, u64)> {
    let uts = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let mut it = uts.trim().split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().unwrap_or("0").split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
    Some((major, minor))
}

/// tracefs 根目录（优先 /sys/kernel/tracing，回退 debugfs 挂点）。
pub fn tracefs_root() -> Option<std::path::PathBuf> {
    for candidate in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        let p = std::path::Path::new(candidate);
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// 读取文件头部（避免 available_events 之类的大文件全量读入）。
fn read_head(path: &std::path::Path, n: usize) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(n as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).to_string())
}

/// 探测可用特性位。
///
/// 每个特性单独给结论与依据；必需特性（bpf(2)/tracepoint/kprobe）决定 supported。
pub fn detect() -> EbpfCapability {
    if !std::path::Path::new("/proc").exists() {
        return EbpfCapability {
            kernel: None,
            features: vec![EbpfFeature {
                name: "platform",
                ok: false,
                detail: "非 Linux 平台：eBPF 能力探测不适用".to_string(),
                required: true,
            }],
        };
    }

    let kernel = kernel_version();
    let mut features: Vec<EbpfFeature> = Vec::new();

    // bpf(2)：内核 3.15+ 引入，探测到系统调用可达即算具备。
    let bpf_ok = bpf_syscall_available();
    features.push(EbpfFeature {
        name: "bpf_syscall",
        ok: bpf_ok,
        detail: if bpf_ok {
            "bpf(2) 系统调用可达".to_string()
        } else {
            "bpf(2) 不可达：被 seccomp 禁用或内核未编译 BPF".to_string()
        },
        required: true,
    });

    // tracefs + tracepoint 字段：必须能读到可用事件表才算具备。
    let trace_root = tracefs_root();
    let trace_detail = match &trace_root {
        Some(root) => {
            let events = root.join("available_events");
            match read_head(&events, 64 * 1024) {
                Some(text) => {
                    let has_sched = text.lines().any(|l| l.starts_with("sched:sched_switch"));
                    if has_sched {
                        format!("tracefs 已挂载（{}）且可用事件含 sched:sched_switch", root.display())
                    } else {
                        format!("tracefs 已挂载（{}）但可用事件表里没有 sched:sched_switch", root.display())
                    }
                }
                None => format!("tracefs 目录存在（{}）但读不到 available_events", root.display()),
            }
        }
        None => "tracefs 未挂载（/sys/kernel/tracing 与 debugfs 挂点都不存在）".to_string(),
    };
    let tracepoint_ok = trace_detail.contains("含 sched:sched_switch");
    features.push(EbpfFeature {
        name: "tracepoint",
        ok: tracepoint_ok,
        detail: trace_detail,
        required: true,
    });

    // kprobe：tracefs 下 kprobe_events 存在即可挂载。
    let kprobe_detail = match &trace_root {
        Some(root) => {
            let p = root.join("kprobe_events");
            if p.exists() {
                format!("kprobe_events 存在（{}）", p.display())
            } else {
                format!("tracefs 下没有 kprobe_events（{}）", root.display())
            }
        }
        None => "tracefs 未挂载，无法使用 kprobe_events".to_string(),
    };
    features.push(EbpfFeature {
        name: "kprobe",
        ok: trace_root.as_ref().is_some_and(|r| r.join("kprobe_events").exists()),
        detail: kprobe_detail,
        required: true,
    });

    // BTF：CO-RE / fentry 的前提。
    let btf_path = std::path::Path::new("/sys/kernel/btf/vmlinux");
    let btf_ok = btf_path.exists();
    features.push(EbpfFeature {
        name: "btf_core",
        ok: btf_ok,
        detail: if btf_ok {
            "BTF 可用（/sys/kernel/btf/vmlinux）".to_string()
        } else {
            "无 /sys/kernel/btf/vmlinux：CO-RE 重定位不可用".to_string()
        },
        required: false,
    });

    // ringbuf：上游 5.8 引入；这里按“特性引入版本”判定，不再整体卡内核。
    let ringbuf_ok = kernel.is_some_and(|(maj, min)| (maj, min) >= (5, 8));
    features.push(EbpfFeature {
        name: "ringbuf",
        ok: ringbuf_ok,
        detail: match kernel {
            Some((maj, min)) if (maj, min) >= (5, 8) => format!("内核 {maj}.{min} ≥ 5.8：ring buffer 可用"),
            Some((maj, min)) => format!("内核 {maj}.{min} < 5.8：ring buffer 不可用（改用 perf buffer）"),
            None => "读不到内核版本：无法判定 ring buffer".to_string(),
        },
        required: false,
    });

    // perfbuf：上游 4.18 支持 BPF over perf_event；另需 perf 子系统存在。
    let perf_ok = kernel.is_some_and(|(maj, min)| (maj, min) >= (4, 18))
        && std::path::Path::new("/sys/kernel/perf_event_paranoid").exists();
    features.push(EbpfFeature {
        name: "perfbuf",
        ok: perf_ok,
        detail: match kernel {
            Some((maj, min)) if (maj, min) < (4, 18) => format!("内核 {maj}.{min} < 4.18：perf buffer 不可用"),
            Some(_) if std::path::Path::new("/sys/kernel/perf_event_paranoid").exists() => {
                "内核 ≥ 4.18 且 perf_event 子系统存在：perf buffer 可用".to_string()
            }
            Some(_) => "缺 /sys/kernel/perf_event_paranoid：perf 子系统不可用".to_string(),
            None => "读不到内核版本：无法判定 perf buffer".to_string(),
        },
        required: false,
    });

    // fentry：BTF + 内核 5.5+。
    let fentry_ok = btf_ok && kernel.is_some_and(|(maj, min)| (maj, min) >= (5, 5));
    features.push(EbpfFeature {
        name: "fentry",
        ok: fentry_ok,
        detail: match (btf_ok, kernel) {
            (false, _) => "缺 BTF：fentry 不可用".to_string(),
            (true, Some((maj, min))) if (maj, min) < (5, 5) => {
                format!("内核 {maj}.{min} < 5.5：fentry 不可用")
            }
            (true, Some(_)) => "BTF 可用且内核 ≥ 5.5：fentry 可用".to_string(),
            (true, None) => "读不到内核版本：无法判定 fentry".to_string(),
        },
        required: false,
    });

    EbpfCapability { kernel, features }
}

#[cfg(target_os = "linux")]
fn bpf_syscall_available() -> bool {
    // BPF_PROG_TEST_RUN 之类需要参数;用 BPF_CMD 枚举首个命令 + 空 attr
    // 探测:ENOSYS=未实现,EPERM/EINVAL=已实现但被策略限制（视为"可达"）
    // syscall 号必须走 libc::SYS_bpf：x86_64=321 但 aarch64=280，
    // 硬编码 321 会在 ARM64 上把 bpf 误判为不可达（issue #53 正向验证暴露）。
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    let attr = [0u8; 16];
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_ELEM,
            attr.as_ptr(),
            attr.len(),
        )
    };
    if r == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EPERM) | Some(libc::ENOENT)
    )
}

#[cfg(not(target_os = "linux"))]
fn bpf_syscall_available() -> bool {
    false
}

/// 三个场景的可复现实验指引（docs 的机器可读摘要;执行器见 docs/ebpf-experiments.md）。
pub fn experiments_json() -> Value {
    json!({
        "experiments": EXPERIMENTS.iter().map(|e| json!({
            "name": e.name,
            "evidence_kind": e.evidence_kind,
            "description": e.description,
            "harness": "tracefs(probe-helper 协议);eBPF 版本 feature=ebpf 后续接入",
        })).collect::<Vec<_>>(),
    })
}

/// 共享事件 kind 命名表（与 manage-agent 的 ebpf-sensor 同一份）。
pub fn event_kind_table_json() -> Value {
    probeschema::kind_table_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_linux_reports_unsupported_explicitly() {
        let cap = detect();
        if !std::path::Path::new("/proc").exists() {
            assert!(!cap.supported());
            assert_eq!(
                cap.unsupported_reasons(),
                vec!["platform：非 Linux 平台：eBPF 能力探测不适用".to_string()]
            );
            let j = cap.to_json();
            assert_eq!(j["supported"], false);
        }
    }

    #[test]
    fn kernel_version_parses_common_formats() {
        let parse = |s: &str| -> Option<(u64, u64)> {
            let mut it = s.trim().split('.');
            let major = it.next()?.parse().ok()?;
            let minor = it.next().unwrap_or("0").split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()?;
            Some((major, minor))
        };
        assert_eq!(parse("6.8.0-45-generic"), Some((6, 8)));
        assert_eq!(parse("5.15"), Some((5, 15)));
        assert_eq!(parse("4.19.99"), Some((4, 19)));
    }

    #[test]
    fn limits_from_defaults_are_bounded() {
        let l = ResourceLimits::default();
        assert!(l.max_map_entries >= 64);
        assert!(l.max_session_secs >= 1);
        assert!(l.sample_rate >= 1);
        let j = l.to_json();
        assert_eq!(j["max_session_secs"], 300);
    }

    #[test]
    fn three_experiments_are_registered() {
        let j = experiments_json();
        assert_eq!(j["experiments"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn experiment_kinds_exist_in_shared_contract() {
        for e in EXPERIMENTS {
            assert!(
                probeschema::kind_of(e.evidence_kind).is_some(),
                "实验 {} 的 kind 不在共享命名表内：{}",
                e.name,
                e.evidence_kind
            );
        }
    }

    #[test]
    fn features_are_probed_individually() {
        let cap = detect();
        if std::path::Path::new("/proc").exists() {
            let names: Vec<&str> = cap.features.iter().map(|f| f.name).collect();
            for want in ["bpf_syscall", "tracepoint", "kprobe", "btf_core", "ringbuf", "perfbuf", "fentry"] {
                assert!(names.contains(&want), "缺少特性位探测：{want}");
            }
            // 每个不可用特性都必须带原因（不伪造能力）。
            for f in &cap.features {
                if !f.ok {
                    assert!(!f.detail.trim().is_empty(), "特性 {} 缺原因", f.name);
                }
            }
        }
    }

    #[test]
    fn capability_evidence_marks_unsupported_with_reason() {
        let cap = EbpfCapability {
            kernel: Some((6, 8)),
            features: vec![
                EbpfFeature { name: "btf_core", ok: true, detail: "BTF 可用".into(), required: false },
                EbpfFeature { name: "ringbuf", ok: false, detail: "内核 4.19 < 5.8".into(), required: false },
            ],
        };
        let evs = cap.to_evidence("res_local", "system-monitor");
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].kind, "capability.ebpf.btf_core");
        assert_eq!(evs[0].quality, Quality::Valid);
        assert_eq!(evs[1].kind, "capability.ebpf.ringbuf");
        assert_eq!(evs[1].quality, Quality::Unsupported);
        assert_eq!(evs[1].reason.as_deref(), Some("内核 4.19 < 5.8"));
        assert!(evs[1].value.is_none());
    }
}
