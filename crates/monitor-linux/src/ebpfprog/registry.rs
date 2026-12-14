//! 探针注册表：kind → 单位 / 承载 / attach 点 / 必填字段。
//!
//! 一份表驱动「CLI / MCP / 资源页」三面，避免三处各写一套 kind 清单。
//!
//! 字段偏移**不硬编码**：tracepoint 字段布局随内核版本变化（实测 7.0.14：
//! `block_rq_issue` 无 rq 字段、`dev` 是 u32@8、`oom_mark_init` 已改名
//! `mark_victim`、`comm` 常为 `__data_loc`）⇒ 运行时从 tracefs `format`
//! 解析偏移并下发到 C 侧（见 `resolve_fields`）。

use std::path::Path;

/// 承载方式：延迟类（直方图 + p99）/ 计数类（总数 + top-N 明细）/
/// Off-CPU 阻塞类（直方图 + 等待类分级 + 阻塞栈）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carrier {
    Latency,
    Count,
    /// Off-CPU 阻塞类（issue #74）：产出 = off-cpu 直方图 + wait_ns/wait_count
    /// 等待类累计 + 进程 Top-K + 阻塞栈（folded），**走探针本地记录通道**
    /// （`channel: probe-local`），不产出 `bpf-event/v1` 事件——共享契约尚无
    /// offcpu kind，manage-agent 的 offcpu 同样只发 offcpu.stats/top/stacks
    /// 本地记录；要加 kind 必须走两侧契约轮，本探针不越权。
    OffCpu,
}

/// 数据来源：真实 BPF 程序 / 内核计数接口。
///
/// `Vmstat` 用于 **BPF 无法严格区分** 的语义（如 major fault：内核没有暴露
/// 区分 major/minor 的 tracepoint，只有 `/proc/vmstat` 的权威计数），
/// 此时产出走内核计数增量，并在事件里标注来源，不伪装成 BPF 观测。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProbeSource {
    Bpf,
    Vmstat,
}

/// 一个 attach 点（tracepoint 类别 + 事件名）。
///
/// `alt_event`：同类别下的候选事件名（如 oom:oom_mark_init 改名 oom:mark_victim），
/// 用户态按 tracefs 里实际存在的那个选中并 attach。
#[derive(Clone, Copy, Debug)]
pub struct Attach {
    pub category: &'static str,
    pub event: &'static str,
    pub alt_event: Option<&'static str>,
}

/// 字段名 → 偏移（用户态从 tracefs format 解析）。
pub type FieldMap = std::collections::HashMap<String, usize>;

/// 探针特有前置条件（字段级能力探测）。
#[derive(Clone, Copy, Debug)]
pub enum Precondition {
    /// tracefs 的 format 文件里必须出现该字段（如 block_rq_issue 的 rq）。
    TracefsField {
        category: &'static str,
        event: &'static str,
        field: &'static str,
    },
}

/// 已实现的探针标识（决定 ELF 取用）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProbeId {
    Runqlat,
    SchedWakeupLatency,
    MemoryDirectReclaim,
    VfsRead,
    VfsWrite,
    VfsOpen,
    VfsFsync,
    BlockioLatency,
    BlockioError,
    MemoryOom,
    MemoryMajorFault,
    NetTcpRetransmit,
    NetSkbDrop,
    SchedMigrations,
    IrqHardirq,
    IrqSoftirq,
    OffCpu,
}

/// 一个 kind 的完整描述。
#[derive(Clone, Copy, Debug)]
pub struct ProbeSpec {
    pub kind: &'static str,
    pub carrier: Carrier,
    pub unit: &'static str,
    pub id: ProbeId,
    pub attaches: &'static [Attach],
    pub precondition: Option<Precondition>,
    /// 必需字段名（缺任一 ⇒ 该内核不支持此探针 ⇒ unsupported 降级）。
    pub requires: &'static [&'static str],
    /// 数据来源（默认 BPF；Vmstat 见 `ProbeSource` 说明）。
    pub source: ProbeSource,
    /// Vmstat 来源对应的 `/proc/vmstat` 字段名（如 `pgmajfault`）。
    pub vmstat_field: Option<&'static str>,
}

/// P1 期间已实现的 kind（后续期按共享表演进追加）。
pub const SPECS: &[ProbeSpec] = &[ProbeSpec {
    kind: "sched.runqlat",
    carrier: Carrier::Latency,
    unit: "nanoseconds",
    id: ProbeId::Runqlat,
    attaches: &[
        Attach {
            category: "sched",
            event: "sched_wakeup",
            alt_event: None,
        },
        Attach {
            category: "sched",
            event: "sched_switch",
            alt_event: None,
        },
    ],
    precondition: None,
    // sched_* 偏移跨内核稳定（实测 7.0.14：pid@24 / next_pid@56），无需动态解析
    requires: &["pid", "next_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "blockio.latency",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::BlockioLatency,
    attaches: &[
        Attach {
            category: "block",
            event: "block_rq_issue",
            alt_event: None,
        },
        Attach {
            category: "block",
            event: "block_rq_complete",
            alt_event: None,
        },
    ],
    // rq 字段缺失 ⇒ 降级（并发同扇区/拆分合并下 (dev,sector) 会错配）
    precondition: Some(Precondition::TracefsField {
        category: "block",
        event: "block_rq_issue",
        field: "rq",
    }),
    requires: &["rq"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "sched.wakeup_latency",
    carrier: Carrier::Latency,
    unit: "nanoseconds",
    id: ProbeId::SchedWakeupLatency,
    // sched_waking（唤醒发生）→ sched_switch（上核）：与 runqlat 的 wakeup→switch 区分
    attaches: &[
        Attach {
            category: "sched",
            event: "sched_waking",
            alt_event: None,
        },
        Attach {
            category: "sched",
            event: "sched_switch",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["pid", "next_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "vfs.read",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::VfsRead,
    attaches: &[
        Attach {
            category: "syscalls",
            event: "sys_enter_read",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_exit_read",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "vfs.write",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::VfsWrite,
    attaches: &[
        Attach {
            category: "syscalls",
            event: "sys_enter_write",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_exit_write",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "vfs.open",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::VfsOpen,
    attaches: &[
        Attach {
            category: "syscalls",
            event: "sys_enter_openat",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_exit_openat",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "vfs.fsync",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::VfsFsync,
    // fsync 与 fdatasync 同族但**独立配对 map**（C 侧分开），避免交叉配对
    attaches: &[
        Attach {
            category: "syscalls",
            event: "sys_enter_fsync",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_exit_fsync",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_enter_fdatasync",
            alt_event: None,
        },
        Attach {
            category: "syscalls",
            event: "sys_exit_fdatasync",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "memory.direct_reclaim",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::MemoryDirectReclaim,
    attaches: &[
        Attach {
            category: "vmscan",
            event: "mm_vmscan_direct_reclaim_begin",
            alt_event: None,
        },
        Attach {
            category: "vmscan",
            event: "mm_vmscan_direct_reclaim_end",
            alt_event: None,
        },
    ],
    precondition: None,
    // vmscan 回收事件的触发者字段名是 common_pid（没有名为 pid 的字段）
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "memory.major_fault",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::MemoryMajorFault,
    attaches: &[],
    precondition: None,
    requires: &[],
    // 内核没有区分 major/minor 的 tracepoint（实测无 exceptions: 事件组）⇒
    // 走 /proc/vmstat 的权威计数增量，并标注来源，不伪装成 BPF 观测
    source: ProbeSource::Vmstat,
    vmstat_field: Some("pgmajfault"),
}, ProbeSpec {
    kind: "net.tcp_retrans",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::NetTcpRetransmit,
    attaches: &[Attach {
        category: "tcp",
        event: "tcp_retransmit_skb",
        alt_event: None,
    }],
    precondition: None,
    requires: &["common_pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "net.skb_drop",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::NetSkbDrop,
    attaches: &[Attach {
        category: "skb",
        event: "kfree_skb",
        alt_event: None,
    }],
    precondition: None,
    // ≥5.17 有 reason 枚举；老内核无 ⇒ 降级（不伪造原因名）
    requires: &["reason"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "sched.migrations",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::SchedMigrations,
    attaches: &[Attach {
        category: "sched",
        event: "sched_migrate_task",
        alt_event: None,
    }],
    precondition: None,
    requires: &["pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "irq.hardirq",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::IrqHardirq,
    // 配对键 = (CPU, irq)：含 CPU 防并发串扰，含 irq 防同 CPU 嵌套串扰
    attaches: &[
        Attach {
            category: "irq",
            event: "irq_handler_entry",
            alt_event: None,
        },
        Attach {
            category: "irq",
            event: "irq_handler_exit",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["irq"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "irq.softirq",
    carrier: Carrier::Latency,
    unit: "microseconds",
    id: ProbeId::IrqSoftirq,
    // 配对键 = (CPU, vec)
    attaches: &[
        Attach {
            category: "irq",
            event: "softirq_entry",
            alt_event: None,
        },
        Attach {
            category: "irq",
            event: "softirq_exit",
            alt_event: None,
        },
    ],
    precondition: None,
    requires: &["vec"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "blockio.error",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::BlockioError,
    attaches: &[Attach {
        category: "block",
        event: "block_bio_complete",
        alt_event: None,
    }],
    precondition: Some(Precondition::TracefsField {
        category: "block",
        event: "block_bio_complete",
        field: "error",
    }),
    requires: &["error"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    kind: "memory.oom",
    carrier: Carrier::Count,
    unit: "count",
    id: ProbeId::MemoryOom,
    // 老内核 oom_mark_init，新内核 mark_victim（实测 7.0.14 只有后者）
    attaches: &[Attach {
        category: "oom",
        event: "oom_mark_init",
        alt_event: Some("mark_victim"),
    }],
    precondition: None,
    requires: &["pid"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}, ProbeSpec {
    // Off-CPU 阻塞分析（issue #74，对齐 manage-agent#16 的 offcpu 语义）：
    // sched_switch 配对 + prev_state 等待类分级 + 切出时内核阻塞栈。
    // 承载 = OffCpu：产出走探针本地记录（bpf-event/v1 尚无 offcpu kind，
    // 见 Carrier::OffCpu 说明），不参与共享 kind 表。
    kind: "sched.offcpu",
    carrier: Carrier::OffCpu,
    unit: "nanoseconds",
    id: ProbeId::OffCpu,
    attaches: &[Attach {
        category: "sched",
        event: "sched_switch",
        alt_event: None,
    }],
    precondition: None,
    // 配对键与等待类都来自 sched_switch 自身字段；prev_state 按 64 位 long 读，
    // 缺任一字段（异形内核 / 回移端口）⇒ 降级 unsupported，不产出错配读数。
    requires: &["prev_pid", "prev_state", "next_pid", "next_comm"],
    source: ProbeSource::Bpf,
    vmstat_field: None,
}];

pub fn specs() -> &'static [ProbeSpec] {
    SPECS
}

pub fn spec_for(kind: &str) -> Option<&'static ProbeSpec> {
    SPECS.iter().find(|s| s.kind == kind)
}

/// 取探针 ELF 字节（构建期由 build.rs 编译进 OUT_DIR）。
///
/// 仅 `ebpf` feature 下存在：feature 关闭时 build.rs 不编译 C，目标文件不存在，
/// `include_bytes!` 会直接编译失败。
#[cfg(feature = "ebpf")]
pub fn elf_bytes(id: ProbeId) -> &'static [u8] {
    match id {
        ProbeId::Runqlat => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/runqlat.o"))
        }
        ProbeId::BlockioLatency => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/blockio_latency.o"))
        }
        ProbeId::SchedWakeupLatency => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/sched_wakeup_latency.o"))
        }
        ProbeId::MemoryDirectReclaim => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/memory_direct_reclaim.o"))
        }
        ProbeId::VfsRead => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/vfs_read.o"))
        }
        ProbeId::VfsWrite => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/vfs_write.o"))
        }
        ProbeId::VfsOpen => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/vfs_open.o"))
        }
        ProbeId::VfsFsync => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/vfs_fsync.o"))
        }
        ProbeId::BlockioError => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/blockio_error.o"))
        }
        ProbeId::MemoryOom => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/memory_oom.o"))
        }
        // vmstat 来源不需要 ELF（run_probe 按 source 分流，不会走到这里）
        ProbeId::MemoryMajorFault => &[],
        ProbeId::NetTcpRetransmit => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/net_tcp_retransmit.o"))
        }
        ProbeId::NetSkbDrop => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/net_skb_drop.o"))
        }
        ProbeId::SchedMigrations => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/sched_migrations.o"))
        }
        ProbeId::IrqHardirq => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/irq_hardirq.o"))
        }
        ProbeId::IrqSoftirq => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/irq_softirq.o"))
        }
        ProbeId::OffCpu => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/offcpu.o"))
        }
    }
}

/// Off-CPU 探针的**无栈降级变体** ELF（`SENSOR_NO_STACKS` 编译）。
///
/// 内核栈图 / `bpf_get_stackid` 不可用时加载它：直方图 / 等待类 / Top-K 照常，
/// `stackid` 恒为 -1 ⇒ 用户态标 `stack_quality=unsupported`（不伪造栈内容）。
#[cfg(feature = "ebpf")]
pub fn offcpu_nostack_elf_bytes() -> &'static [u8] {
    include_bytes!(concat!(env!("OUT_DIR"), "/probes/offcpu_nostack.o"))
}

/// 解析 tracefs 的 format 文件 → 字段名 → 偏移。
///
/// format 行形如（字段间以 TAB 分隔）：
/// field:unsigned int nr_sector; TAB offset:24; TAB size:4; TAB signed:0;
/// 解析失败即不收录该字段（不猜偏移）。
pub fn parse_format_offsets(text: &str) -> FieldMap {
    let mut out = FieldMap::new();
    for line in text.lines() {
        // 真实行：\tfield:<类型> <名字>;<TAB>offset:<n>;<TAB>size:<n>;...
        let Some((_, rest)) = line.split_once("field:") else {
            continue;
        };
        let Some((decl, after)) = rest.split_once(';') else {
            continue;
        };
        // 字段名 = 声明里最后一个空白分隔的 token（去掉 [N] 数组后缀）
        let name = decl.split_whitespace().last().unwrap_or("").trim();
        let name = name.split('[').next().unwrap_or(name);
        if name.is_empty() {
            continue;
        }
        let Some(off) = after.split("offset:").nth(1) else {
            continue;
        };
        let Some((off_str, _)) = off.split_once(';') else {
            continue;
        };
        if let Ok(v) = off_str.trim().parse::<usize>() {
            out.insert(name.to_string(), v);
        }
    }
    out
}

/// 在 tracefs 里选出实际存在的事件名（event 或 alt_event）。
pub fn resolve_event(root: &Path, a: &Attach) -> Option<String> {
    for cand in [Some(a.event), a.alt_event].into_iter().flatten() {
        if root
            .join("events")
            .join(a.category)
            .join(cand)
            .join("format")
            .exists()
        {
            return Some(cand.to_string());
        }
    }
    None
}

/// 解析探针所需字段的偏移（跨内核安全的唯一来源）。
///
/// 返回 `(事件名, 偏移表)` 列表；缺必需字段 ⇒ Err(reason) ⇒ 上层降级 unsupported。
pub fn resolve_fields(root: &Path, spec: &ProbeSpec) -> Result<Vec<(String, FieldMap)>, String> {
    let mut out = Vec::new();
    for a in spec.attaches {
        let event = resolve_event(root, a).ok_or_else(|| {
            format!(
                "tracefs 无事件 {}:{}（候选 {:?}）——该内核不提供此探针",
                a.category, a.event, a.alt_event
            )
        })?;
        let path = root
            .join("events")
            .join(a.category)
            .join(&event)
            .join("format");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("读不到 tracefs 字段描述 {}：{e}", path.display()))?;
        let fields = parse_format_offsets(&text);
        out.push((event, fields));
    }
    // 必需字段按**所有 attach 事件的字段并集**判定：
    // 配对键可能分散在两个事件（如 runqlat：wakeup 的 pid + switch 的 next_pid）。
    let mut merged = FieldMap::new();
    for (_, fields) in &out {
        for (k, v) in fields {
            merged.entry(k.clone()).or_insert(*v);
        }
    }
    for req in spec.requires {
        if !merged.contains_key(*req) {
            return Err(format!(
                "tracefs 事件缺少字段 {req}（该内核/回移端口不支持）——按契约降级，不产出可能错配的读数"
            ));
        }
    }
    Ok(out)
}

/// 前置条件检查：字段级能力探测（缺字段 ⇒ 降级，不产出错数据）。
///
/// 保留给只需「字段是否存在」的场景；偏移解析走 `resolve_fields`。
pub fn check_precondition_at(root: &Path, spec: &ProbeSpec) -> Result<(), String> {
    let Some(Precondition::TracefsField {
        category,
        event,
        field,
    }) = spec.precondition
    else {
        return Ok(());
    };
    let path = root.join("events").join(category).join(event).join("format");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("读不到 tracefs 字段描述 {}：{e}", path.display()))?;
    let fields = parse_format_offsets(&text);
    if fields.contains_key(field) {
        Ok(())
    } else {
        Err(format!(
            "tracefs 事件 {category}:{event} 无字段 {field}（内核/回移端口不支持）——按契约降级，不产出可能错配的读数"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_for_known_and_unknown() {
        assert!(spec_for("sched.runqlat").is_some());
        assert!(spec_for("blockio.latency").is_some());
        assert!(spec_for("no.such.kind").is_none());
        assert!(spec_for("").is_none());
    }

    #[test]
    fn runqlat_spec_shape() {
        let s = spec_for("sched.runqlat").unwrap();
        assert_eq!(s.carrier, Carrier::Latency);
        assert_eq!(s.unit, "nanoseconds");
        assert_eq!(s.attaches.len(), 2);
        assert!(s.precondition.is_none());
        assert_eq!(s.requires, &["pid", "next_pid"]);
    }

    #[test]
    fn parses_format_offsets() {
        let text = "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:dev_t dev;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:unsigned int nr_sector;\toffset:24;\tsize:4;\tsigned:0;\n\tfield:char rwbs[10];\toffset:34;\tsize:10;\tsigned:0;\n";
        let f = parse_format_offsets(text);
        assert_eq!(f.get("dev"), Some(&8));
        assert_eq!(f.get("nr_sector"), Some(&24));
        assert_eq!(f.get("rwbs"), Some(&34), "数组字段名应去掉 [N] 后缀");
        assert_eq!(f.get("common_type"), Some(&0));
        assert_eq!(f.get("rq"), None);
    }

    #[test]
    fn resolve_fields_requires_missing_field_to_fail() {
        let dir = std::env::temp_dir().join(format!("sm-reg2-{}", std::process::id()));
        let ev = dir.join("events/block/block_rq_issue");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(
            ev.join("format"),
            "field:unsigned int dev;\toffset:8;\tsize:4;\tsigned:0;\n",
        )
        .unwrap();
        let spec = ProbeSpec {
            kind: "blockio.latency",
            carrier: Carrier::Latency,
            unit: "microseconds",
            id: ProbeId::Runqlat,
            attaches: &[Attach {
                category: "block",
                event: "block_rq_issue",
                alt_event: None,
            }],
            precondition: None,
            requires: &["rq"],
            source: ProbeSource::Bpf,
            vmstat_field: None,
        };
        let e = resolve_fields(&dir, &spec).expect_err("缺 rq 必须降级");
        assert!(e.contains("rq"), "{e}");
        // 必需字段分散在两个事件时（并集）应通过
        let spec_split = ProbeSpec {
            attaches: &[
                Attach {
                    category: "block",
                    event: "block_rq_issue",
                    alt_event: None,
                },
                Attach {
                    category: "block",
                    event: "block_rq_complete",
                    alt_event: None,
                },
            ],
            requires: &["dev", "sector"],
            ..spec
        };
        let ev2 = dir.join("events/block/block_rq_complete");
        std::fs::create_dir_all(&ev2).unwrap();
        std::fs::write(
            ev2.join("format"),
            "field:unsigned int sector;\toffset:16;\tsize:8;\tsigned:0;\n",
        )
        .unwrap();
        assert!(
            resolve_fields(&dir, &spec_split).is_ok(),
            "字段分散在两个 attach 事件时应按并集判定"
        );
        // 事件不存在也要降级
        let spec2 = ProbeSpec {
            attaches: &[Attach {
                category: "oom",
                event: "no_such_event",
                alt_event: None,
            }],
            requires: &[],
            ..spec
        };
        assert!(resolve_fields(&dir, &spec2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_event_prefers_alt_when_primary_missing() {
        let dir = std::env::temp_dir().join(format!("sm-reg3-{}", std::process::id()));
        let ev = dir.join("events/oom/mark_victim");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(
            ev.join("format"),
            "field:int pid;\toffset:8;\tsize:4;\tsigned:1;\n",
        )
        .unwrap();
        let a = Attach {
            category: "oom",
            event: "oom_mark_init",
            alt_event: Some("mark_victim"),
        };
        assert_eq!(resolve_event(&dir, &a).as_deref(), Some("mark_victim"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blockio_latency_requires_rq_field() {
        let s = spec_for("blockio.latency").expect("应已注册");
        assert_eq!(s.carrier, Carrier::Latency);
        assert_eq!(s.unit, "microseconds");
        assert_eq!(s.attaches.len(), 2);
        assert!(matches!(
            s.precondition,
            Some(Precondition::TracefsField { field: "rq", .. })
        ));
        assert_eq!(s.requires, &["rq"]);
    }

    #[test]
    fn p2_kinds_registered() {
        let w = spec_for("sched.wakeup_latency").expect("应已注册");
        assert_eq!(w.carrier, Carrier::Latency);
        assert_eq!(w.unit, "nanoseconds");
        assert_eq!(w.attaches.len(), 2);
        assert_eq!(w.attaches[0].event, "sched_waking");
        let d = spec_for("memory.direct_reclaim").expect("应已注册");
        assert_eq!(d.carrier, Carrier::Latency);
        assert_eq!(d.unit, "microseconds");
        assert_eq!(d.attaches.len(), 2);
        assert_eq!(d.attaches[0].event, "mm_vmscan_direct_reclaim_begin");
    }

    #[test]
    fn p3_kinds_registered() {
        let t = spec_for("net.tcp_retrans").expect("net.tcp_retrans 应已注册");
        assert_eq!(t.carrier, Carrier::Count);
        assert_eq!(t.unit, "count");
        assert_eq!(t.attaches[0].event, "tcp_retransmit_skb");
        let s = spec_for("net.skb_drop").expect("net.skb_drop 应已注册");
        assert_eq!(s.carrier, Carrier::Count);
        assert_eq!(s.attaches[0].event, "kfree_skb");
        // 老内核无 reason 字段 ⇒ 必须降级（requires 强制）
        assert_eq!(s.requires, &["reason"]);
        let m = spec_for("sched.migrations").expect("sched.migrations 应已注册");
        assert_eq!(m.carrier, Carrier::Count);
        assert_eq!(m.attaches[0].event, "sched_migrate_task");
        // irq 两个 kind：延迟类，(CPU,irq) / (CPU,vec) 配对 ⇒ 各自两个 attach 点
        for k in ["irq.hardirq", "irq.softirq"] {
            let i = spec_for(k).expect("irq kind 应已注册");
            assert_eq!(i.carrier, Carrier::Latency);
            assert_eq!(i.unit, "microseconds");
            assert_eq!(i.attaches.len(), 2);
        }
        // 字段名不同：irq 用 irq，softirq 用 vec
        assert_eq!(spec_for("irq.hardirq").unwrap().requires, &["irq"]);
        assert_eq!(spec_for("irq.softirq").unwrap().requires, &["vec"]);
    }

    #[test]
    fn count_kinds_registered() {
        let e = spec_for("blockio.error").expect("blockio.error 应已注册");
        assert_eq!(e.carrier, Carrier::Count);
        assert_eq!(e.unit, "count");
        assert_eq!(e.requires, &["error"]);
        let o = spec_for("memory.oom").expect("memory.oom 应已注册");
        assert_eq!(o.carrier, Carrier::Count);
        assert_eq!(o.unit, "count");
        // oom 事件跨内核改名：候选必须带上 mark_victim
        assert_eq!(o.attaches[0].alt_event, Some("mark_victim"));
    }

    #[test]
    fn offcpu_kind_registered() {
        let s = spec_for("sched.offcpu").expect("sched.offcpu 应已注册（#74）");
        assert_eq!(s.carrier, Carrier::OffCpu);
        assert_eq!(s.unit, "nanoseconds");
        assert_eq!(s.id, ProbeId::OffCpu);
        assert_eq!(s.attaches.len(), 1, "offcpu 只挂 sched:sched_switch");
        assert_eq!(s.attaches[0].category, "sched");
        assert_eq!(s.attaches[0].event, "sched_switch");
        // 配对键与等待类都来自 sched_switch 自身字段
        assert_eq!(
            s.requires,
            &["prev_pid", "prev_state", "next_pid", "next_comm"]
        );
        assert!(s.precondition.is_none());
        assert_eq!(s.source, ProbeSource::Bpf);
        assert_eq!(s.vmstat_field, None);
        // 产出通道（#74 的选择）：bpf-event/v1 尚无 offcpu kind ⇒ 走探针本地记录，
        // 不伪造契约事件（与 manage-agent offcpu 的输出边界一致）。
        // 若要并入共享契约，必须走四文件轮（schema / vectors / EVENT_KINDS /
        // schema.go）并同步 manage-agent 与 manage-service，再改本断言。
        assert!(
            monitor_core::probeschema::kind_of(s.kind).is_none(),
            "sched.offcpu 当前必须走探针本地记录通道；加 kind 须走契约轮"
        );
    }

    #[test]
    fn offcpu_requires_fields_resolvable_from_tracefs_format() {
        let dir = std::env::temp_dir().join(format!("sm-reg-offcpu-{}", std::process::id()));
        let ev = dir.join("events/sched/sched_switch");
        std::fs::create_dir_all(&ev).unwrap();
        // 真实 format 行形态（64 位内核：prev_state 是 long@32）
        std::fs::write(
            ev.join("format"),
            "field:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;\n\
             field:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;\n\
             field:int prev_prio;\toffset:28;\tsize:4;\tsigned:1;\n\
             field:long prev_state;\toffset:32;\tsize:8;\tsigned:1;\n\
             field:char next_comm[16];\toffset:40;\tsize:16;\tsigned:0;\n\
             field:pid_t next_pid;\toffset:56;\tsize:4;\tsigned:1;\n\
             field:int next_prio;\toffset:60;\tsize:4;\tsigned:1;\n",
        )
        .unwrap();
        let spec = spec_for("sched.offcpu").expect("应已注册");
        let fields = resolve_fields(&dir, spec).expect("字段齐全应通过");
        assert_eq!(fields.len(), 1);
        let (event, offsets) = &fields[0];
        assert_eq!(event, "sched_switch");
        assert_eq!(offsets.get("prev_state"), Some(&32));
        assert_eq!(offsets.get("next_pid"), Some(&56));

        // 缺 prev_state（异形内核）⇒ 必须降级，不产出可能错配的读数
        std::fs::write(
            ev.join("format"),
            "field:char prev_comm[16];\toffset:8;\tsize:16;\tsigned:0;\n\
             field:pid_t prev_pid;\toffset:24;\tsize:4;\tsigned:1;\n\
             field:char next_comm[16];\toffset:40;\tsize:16;\tsigned:0;\n\
             field:pid_t next_pid;\toffset:56;\tsize:4;\tsigned:1;\n",
        )
        .unwrap();
        let e = resolve_fields(&dir, spec).expect_err("缺 prev_state 必须降级");
        assert!(e.contains("prev_state"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precondition_detects_missing_field() {
        let dir = std::env::temp_dir().join(format!("sm-reg-{}", std::process::id()));
        let ev = dir.join("events/block/block_rq_issue");
        std::fs::create_dir_all(&ev).unwrap();
        // 真实 format 行形态：field:<类型> <名>;<TAB>offset:<n>;…
        std::fs::write(
            ev.join("format"),
            "field:unsigned int dev;\toffset:8;\tsize:4;\tsigned:0;\n\
             field:unsigned int sector;\toffset:16;\tsize:8;\tsigned:0;\n",
        )
        .unwrap();
        let spec = ProbeSpec {
            kind: "blockio.latency",
            carrier: Carrier::Latency,
            unit: "microseconds",
            id: ProbeId::Runqlat,
            attaches: &[],
            precondition: Some(Precondition::TracefsField {
                category: "block",
                event: "block_rq_issue",
                field: "rq",
            }),
            requires: &[],
            source: ProbeSource::Bpf,
            vmstat_field: None,
        };
        let e = check_precondition_at(&dir, &spec).expect_err("缺 rq 字段必须降级");
        assert!(e.contains("rq"), "{e}");
        std::fs::write(
            ev.join("format"),
            "field:unsigned long rq;\toffset:64;\tsize:8;\tsigned:0;\n",
        )
        .unwrap();
        assert!(check_precondition_at(&dir, &spec).is_ok());
        std::fs::remove_file(ev.join("format")).unwrap();
        assert!(check_precondition_at(&dir, &spec).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_precondition_always_ok() {
        let spec = spec_for("sched.runqlat").unwrap();
        assert!(check_precondition_at(Path::new("/nonexistent"), spec).is_ok());
    }
}
