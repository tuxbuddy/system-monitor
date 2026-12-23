//! Aya 真实 BPF 加载路径（仅 `ebpf` feature，需要 clang 构建期编译 bpf/probes/*.c）。
//!
//! 一次调用 = 一个限时窗口：按注册表挂载 tracepoint，窗口内持续读 ringbuf 聚合，
//! 出作用域即随 `Ebpf` 释放而卸载（默认不常驻，probe-ownership.md §2.1）。
//!
//! 字段偏移由用户态从 tracefs `format` 解析后经 `offsets` map 下发
//! （tracepoint 布局随内核变化，禁止硬编码）。

use std::time::{Duration, Instant};

use serde_json::json;

use super::{
    BUCKET_COUNT, MAX_DELTA_NS, RunqlatError, RunqlatResult, bucket_index, cumulative, p99_ns,
};
use crate::ebpf;
use crate::ebpfprog::registry;

pub(super) fn collect_latency(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<RunqlatResult, RunqlatError> {
    let mut obj = aya::Ebpf::load(registry::elf_bytes(spec.id))
        .map_err(|e| RunqlatError::Internal(format!("加载 BPF ELF 失败：{e:?}")))?;

    // ringbuf 所有权移出，窗口轮询期间不占 obj 借用
    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 events ringbuf".to_string()))?;
    let mut ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("ringbuf 初始化失败：{e:?}")))?;

    // 字段偏移下发（跨内核安全的唯一来源）
    apply_offsets(&mut obj, fields)?;

    // 按注册表 attach 点逐个挂载（事件名取 tracefs 里实际存在的那个）
    for (i, a) in spec.attaches.iter().enumerate() {
        let event = fields
            .get(i)
            .map(|(e, _)| e.clone())
            .unwrap_or_else(|| a.event.to_string());
        let prog = prog_name_for(&event);
        let p = obj
            .program_mut(prog)
            .ok_or_else(|| RunqlatError::Internal(format!("BPF ELF 缺程序 {prog}")))?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| RunqlatError::Internal(format!("程序 {prog} 不是 tracepoint")))?;
        tp.load()
            .map_err(|e| RunqlatError::Internal(format!("{prog} 加载失败：{e:?}")))?;
        tp.attach(a.category, &event).map_err(|e| {
            RunqlatError::Internal(format!("{prog} 挂载 {}:{event} 失败：{e:?}", a.category))
        })?;
    }

    // 限时窗口内持续读 ringbuf 聚合
    let rate = limits.sample_rate.max(1) as u64;
    let budget = limits.max_map_entries as u64;
    let mut raw = [0u64; BUCKET_COUNT];
    let mut observed = 0u64;
    let mut count = 0u64;
    let mut out_of_range = 0u64;
    let mut budget_hit = false;
    // per-cgroup 维度（#72）：cgroup_id → 每桶计数；事件 ≥40B 才读 cg 字段（旧长度安全跳过）
    let mut per_cgroup_map: std::collections::HashMap<u64, [u64; BUCKET_COUNT]> =
        std::collections::HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(secs as u64);
    'window: loop {
        while let Some(item) = ring.next() {
            let bytes: &[u8] = &item;
            if bytes.len() < 8 {
                continue;
            }
            let delta = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
            observed += 1;
            if delta > MAX_DELTA_NS {
                out_of_range += 1;
                continue;
            }
            if !(observed - 1).is_multiple_of(rate) {
                continue; // 采样：每 rate 条取 1（p99 对均匀采样不变）
            }
            raw[bucket_index(delta)] += 1;
            if bytes.len() >= 40 {
                let cg = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8]));
                if cg != 0 {
                    per_cgroup_map
                        .entry(cg)
                        .or_insert_with(|| [0u64; BUCKET_COUNT])[bucket_index(delta)] += 1;
                }
            }
            count += 1;
            if count >= budget {
                budget_hit = true;
                break 'window;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // 内核侧丢弃计数（读完立即结束对 obj 的借用）
    let dropped = read_dropped(&mut obj)?;

    let (p99, total) = p99_ns(&raw);
    let buckets = cumulative(&raw);
    // per-cgroup 维度（#72）：cgroup_id → (计数, p99_ns)
    let per_cgroup: Vec<(u64, u64, u64)> = per_cgroup_map
        .into_iter()
        .map(|(cg, raw_cg)| {
            let (p, c) = p99_ns(&raw_cg);
            (cg, c, p)
        })
        .filter(|(_, c, _)| *c > 0)
        .collect();
    let observed_total = observed;
    let sample_rate = rate as u32;
    let duration_secs = secs;

    // 直方图产物（x-histogram-batch：完整直方图走 artifact_ref）
    let now = monitor_core::evidence::now_rfc3339_utc();
    let artifact_path = std::env::temp_dir().join(format!(
        "{}-{}.json",
        spec.kind.replace('.', "-"),
        now.replace([':', 'T'], "").trim_end_matches('Z')
    ));
    let artifact_ref = artifact_path.display().to_string();
    let hist_doc = json!({
        "kind": spec.kind,
        "unit": spec.unit,
        "buckets": buckets.iter().map(|(le, c)| json!({"le": le, "count": c})).collect::<Vec<_>>(),
        "count": total,
        "observed": observed_total,
        "sample_rate": sample_rate,
        "out_of_range": out_of_range,
        "dropped": dropped,
        "duration_secs": duration_secs,
        "budget_hit": budget_hit,
        "kernel": ebpf::kernel_version()
            .map(|(a, b)| format!("{a}.{b}"))
            .unwrap_or_else(|| "unknown".to_string()),
        "generated_at": now.clone(),
    });
    std::fs::write(
        &artifact_path,
        serde_json::to_string_pretty(&hist_doc)
            .map_err(|e| RunqlatError::Internal(format!("直方图序列化失败：{e:?}")))?,
    )
    .map_err(|e| RunqlatError::Internal(format!("直方图产物写入失败：{e}")))?;

    let event = json!({
        "schema": "bpf-event/v1",
        "kind": spec.kind,
        "observed_at": now,
        "value": p99,
        "unit": spec.unit,
        "labels": {"duration_secs": duration_secs, "sample_rate": sample_rate},
        "artifact_ref": artifact_ref,
    });
    monitor_core::probeschema::validate_event(&event).map_err(|e| {
        RunqlatError::Internal(format!("产出事件未过 bpf-event/v1 校验：{e:?}"))
    })?;

    Ok(RunqlatResult {
        p99_ns: p99,
        per_cgroup,
        count: total,
        observed: observed_total,
        sample_rate,
        dropped,
        out_of_range,
        buckets,
        duration_secs,
        budget_hit,
        artifact_ref,
        event,
    })
}

/// 计数类采集：挂载 → 轮询 → 按 comm[:dev] 聚合 → top-N 明细 + artifact。
#[cfg(feature = "ebpf")]
pub(super) fn collect_count(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<super::CountResult, RunqlatError> {
    use super::{count_key, count_top_n, CountResult};
    use std::collections::HashMap;

    let mut obj = aya::Ebpf::load(registry::elf_bytes(spec.id))
        .map_err(|e| RunqlatError::Internal(format!("加载 BPF ELF 失败：{e:?}")))?;
    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 events ringbuf".to_string()))?;
    let mut ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("ringbuf 初始化失败：{e:?}")))?;

    apply_offsets(&mut obj, fields)?;

    for (i, a) in spec.attaches.iter().enumerate() {
        let event = fields
            .get(i)
            .map(|(e, _)| e.clone())
            .unwrap_or_else(|| a.event.to_string());
        let prog = prog_name_for(&event);
        let p = obj
            .program_mut(prog)
            .ok_or_else(|| RunqlatError::Internal(format!("BPF ELF 缺程序 {prog}")))?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| RunqlatError::Internal(format!("程序 {prog} 不是 tracepoint")))?;
        tp.load()
            .map_err(|e| RunqlatError::Internal(format!("{prog} 加载失败：{e:?}")))?;
        tp.attach(a.category, &event).map_err(|e| {
            RunqlatError::Internal(format!("{prog} 挂载 {}:{event} 失败：{e:?}", a.category))
        })?;
    }

    let rate = limits.sample_rate.max(1) as u64;
    let budget = limits.max_map_entries as u64;
    let mut total = 0u64;
    let mut observed = 0u64;
    let mut keys: HashMap<String, u64> = HashMap::new();
    // per-cgroup 维度（#81）：cgroup_id → 窗口内计数；事件 ≥40B 才读 cg 字段
    let mut per_cgroup: HashMap<u64, u64> = HashMap::new();
    let mut budget_hit = false;
    let deadline = Instant::now() + Duration::from_secs(secs as u64);
    'window: loop {
        while let Some(item) = ring.next() {
            let bytes: &[u8] = &item;
            // sm_ev = value(8) + pid(4) + dev(4) + comm(16) + cgroup_id(8) = 40B（#72）；
            // 计数键只需前 32B（comm 结束处），短于 32B 必须跳过
            if bytes.len() < 32 {
                continue;
            }
            observed += 1;
            if !(observed - 1).is_multiple_of(rate) {
                continue;
            }
            // 计数类聚合键用 comm（[:dev]）；pid 不参与聚合（保留在事件里供上层用）
            let dev = u32::from_le_bytes(bytes[12..16].try_into().unwrap_or([0; 4]));
            let comm = String::from_utf8_lossy(&bytes[16..32])
                .trim_end_matches('\0')
                .to_string();
            *keys.entry(count_key(&comm, dev)).or_default() += 1;
            if bytes.len() >= 40 {
                let cg = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8]));
                if cg != 0 {
                    *per_cgroup.entry(cg).or_default() += 1;
                }
            }
            total += 1;
            if total >= budget {
                budget_hit = true;
                break 'window;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let dropped = read_dropped(&mut obj)?;

    let top = count_top_n(&keys, 10);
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
        "count": total,
        "observed": observed,
        "sample_rate": rate,
        "dropped": dropped,
        "duration_secs": secs,
        "budget_hit": budget_hit,
        "top": top.iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>(),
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
        "value": total,
        "unit": spec.unit,
        "labels": {"duration_secs": secs, "sample_rate": rate},
        "artifact_ref": artifact_ref,
    });
    monitor_core::probeschema::validate_event(&event)
        .map_err(|e| RunqlatError::Internal(format!("产出事件未过 bpf-event/v1 校验：{e:?}")))?;

    Ok(CountResult {
        kind: spec.kind.to_string(),
        count: total,
        observed,
        sample_rate: rate as u32,
        dropped,
        duration_secs: secs,
        budget_hit,
        top,
        per_cgroup: {
            let mut v: Vec<(u64, u64)> = per_cgroup.into_iter().collect();
            v.sort_unstable();
            v
        },
        artifact_ref,
        event,
    })
}

/// 事件名 → C 侧程序名（约定：on_<event>）。
fn prog_name_for(event: &str) -> &'static str {
    match event {
        "sched_wakeup" => "on_wakeup",
        "sched_waking" => "on_waking",
        "sched_switch" => "on_switch",
        "mm_vmscan_direct_reclaim_begin" => "on_reclaim_begin",
        "mm_vmscan_direct_reclaim_end" => "on_reclaim_end",
        "sys_enter_read" => "on_enter_read",
        "sys_exit_read" => "on_exit_read",
        "sys_enter_write" => "on_enter_write",
        "sys_exit_write" => "on_exit_write",
        // open/fsync 探针的 C 函数名按 kind 命名（on_enter_open / on_enter_fsync）
        "sys_enter_openat" => "on_enter_open",
        "sys_exit_openat" => "on_exit_open",
        "sys_enter_fsync" => "on_enter_fsync",
        "sys_exit_fsync" => "on_exit_fsync",
        "sys_enter_fdatasync" => "on_enter_fdatasync",
        "sys_exit_fdatasync" => "on_exit_fdatasync",
        "tcp_retransmit_skb" => "on_retransmit",
        "kfree_skb" => "on_kfree_skb",
        "sched_migrate_task" => "on_migrate_task",
        "irq_handler_entry" => "on_irq_entry",
        "irq_handler_exit" => "on_irq_exit",
        "softirq_entry" => "on_softirq_entry",
        "softirq_exit" => "on_softirq_exit",
        "block_rq_issue" => "on_rq_issue",
        "block_rq_complete" => "on_rq_complete",
        "block_bio_complete" => "on_bio_complete",
        "oom_mark_init" | "mark_victim" => "on_oom_mark_init",
        other => Box::leak(format!("on_{other}").into_boxed_str()),
    }
}

/// offsets map 的键 → 字段名（与 bpf/common.h 的 OFF_* 一致）。
const OFFSET_KEYS: [(u32, &str); 14] = [
    (0, "rq"),
    (1, "dev"),
    (2, "error"),
    (3, "pid"),
    (4, "sector"),
    (5, "nr_sector"),
    // tracepoint 通用「触发者 pid」（字段名各事件不同：vmscan 只有 common_pid）
    (6, "common_pid"),
    // skb_drop_reason 枚举（skb:kfree_skb，≥5.17）
    (7, "reason"),
    // irq 号（irq:irq_handler_* 事件）
    (8, "irq"),
    // softirq 向量号（irq:softirq_* 事件的字段名是 vec，不是 irq）
    (9, "vec"),
    // sched:sched_switch（offcpu 探针按偏移读，见 probes/offcpu.c）
    (10, "prev_pid"),
    (11, "prev_state"),
    (12, "next_pid"),
    (13, "next_comm"),
];

/// 把解析出的字段偏移写入 BPF map（0 = 该字段不存在）。
fn apply_offsets(
    obj: &mut aya::Ebpf,
    fields: &[(String, registry::FieldMap)],
) -> Result<(), RunqlatError> {
    let mut merged = registry::FieldMap::new();
    for (_, f) in fields {
        for (k, v) in f {
            merged.entry(k.clone()).or_insert(*v);
        }
    }
    let m = obj
        .map_mut("offsets")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 offsets map".to_string()))?;
    let mut arr: aya::maps::Array<_, u32> = m
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("offsets map: {e:?}")))?;
    for (key, name) in OFFSET_KEYS {
        let off = merged.get(name).copied().unwrap_or(0) as u32;
        arr.set(key, &off, 0)
            .map_err(|e| RunqlatError::Internal(format!("offsets[{key}] 写入失败：{e:?}")))?;
    }
    Ok(())
}

/// 读内核侧丢弃计数。
fn read_dropped(obj: &mut aya::Ebpf) -> Result<u64, RunqlatError> {
    let m = obj
        .map_mut("dropped")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 dropped 计数器".to_string()))?;
    let arr: aya::maps::Array<&mut aya::maps::MapData, u64> = m
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("dropped map: {e:?}")))?;
    Ok(arr.get(&0, 0).unwrap_or(0))
}

unsafe impl aya::Pod for super::offcpu::OffCpuCounters {}
unsafe impl aya::Pod for super::offcpu::StartEntry {}

/// 打开 offcpu 对象：加载 ELF → 取 ringbuf → 下发字段偏移与阈值 → 挂载。
///
/// 任一步失败返回原因串，由调用方决定是否降级到无栈变体（两个原因都如实上报）。
fn open_offcpu(
    elf: &[u8],
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    threshold: u64,
) -> Result<(aya::Ebpf, aya::maps::RingBuf<aya::maps::MapData>), String> {
    let mut obj = aya::Ebpf::load(elf).map_err(|e| format!("加载 BPF ELF 失败：{e:?}"))?;
    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| "BPF ELF 缺 events ringbuf".to_string())?;
    let ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| format!("ringbuf 初始化失败：{e:?}"))?;

    apply_offsets(&mut obj, fields).map_err(|e| e.reason())?;

    // 计入阈值（用户态可配；见 offcpu::threshold_ns）
    let m = obj
        .map_mut("config")
        .ok_or_else(|| "BPF ELF 缺 config map".to_string())?;
    let mut arr: aya::maps::Array<_, u64> = m
        .try_into()
        .map_err(|e| format!("config map：{e:?}"))?;
    arr.set(0, &threshold, 0)
        .map_err(|e| format!("config[0] 写入失败：{e:?}"))?;

    for (i, a) in spec.attaches.iter().enumerate() {
        let event = fields
            .get(i)
            .map(|(e, _)| e.clone())
            .unwrap_or_else(|| a.event.to_string());
        let prog = prog_name_for(&event);
        let p = obj
            .program_mut(prog)
            .ok_or_else(|| format!("BPF ELF 缺程序 {prog}"))?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| format!("程序 {prog} 不是 tracepoint"))?;
        tp.load()
            .map_err(|e| format!("{prog} 加载失败：{e:?}"))?;
        tp.attach(a.category, &event)
            .map_err(|e| format!("{prog} 挂载 {}:{event} 失败：{e:?}", a.category))?;
    }
    Ok((obj, ring))
}

/// Off-CPU 采集（issue #74）：加载（有栈 → 无栈降级）→ 挂载 → 限时窗口读
/// ringbuf 聚合 → 读 percpu 计数器 / 清孤儿切出 → 符号化阻塞栈 → 产物 + 结果。
///
/// 与其它探针的差异：**不产出 bpf-event/v1**（共享契约尚无 offcpu kind），
/// 产出是探针本地记录（`channel: probe-local`），字段口径与 manage-agent 的
/// offcpu.stats / offcpu.top / offcpu.stacks 对齐。
pub(super) fn collect_offcpu(
    spec: &registry::ProbeSpec,
    fields: &[(String, registry::FieldMap)],
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<super::offcpu::OffCpuResult, RunqlatError> {
    use super::offcpu::{
        OffCpuResult, WindowAgg, fold_kernel_stack, parse_sample, threshold_ns,
    };

    let threshold = threshold_ns();
    // 有栈变体失败（栈图创建 / bpf_get_stackid 被拒等）⇒ 退无栈变体，
    // 直方图 / 等待类 / Top-K 照常，栈这一维如实标 unsupported。
    let (mut obj, mut ring, stacks_on, stack_reason) =
        match open_offcpu(registry::elf_bytes(spec.id), spec, fields, threshold) {
            Ok(x) => (x.0, x.1, true, String::new()),
            Err(primary) => {
                let (o, r) = open_offcpu(registry::offcpu_nostack_elf_bytes(), spec, fields, threshold)
                    .map_err(|e| {
                        RunqlatError::Internal(format!(
                            "offcpu 加载失败：{primary}；无栈降级变体也失败：{e}"
                        ))
                    })?;
                (o, r, false, primary)
            }
        };

    let rate = limits.sample_rate.max(1) as u64;
    let budget = limits.max_map_entries as u64;
    let mut agg = WindowAgg::new();
    let mut observed = 0u64;
    let mut budget_hit = false;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(secs as u64);
    'window: loop {
        while let Some(item) = ring.next() {
            let Some(s) = parse_sample(&item) else {
                continue;
            };
            observed += 1;
            if !(observed - 1).is_multiple_of(rate) {
                continue; // 采样：每 rate 条取 1（与其它探针同口径）
            }
            agg.observe(&s);
            if agg.count >= budget {
                budget_hit = true;
                break 'window;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let window_s = started.elapsed().as_secs_f64();

    let dropped = read_dropped(&mut obj)?;
    let counters = read_offcpu_counters(&mut obj)?;
    let orphans = drain_start_map(&mut obj)?;

    // 阻塞栈符号化：内核符号表读不到 ⇒ 逐帧回退十六进制（不伪造符号）
    let mut stacks = agg.stack_aggs();
    let stack_total = agg.stack_agg_total();
    if !stacks.is_empty() {
        let syms = aya::util::kernel_symbols().unwrap_or_default();
        let trace_map: Option<aya::maps::StackTraceMap<&mut aya::maps::MapData>> =
            obj.map_mut("stacks").and_then(|m| m.try_into().ok());
        for s in &mut stacks {
            let ips = match &trace_map {
                Some(t) => t
                    .get(&(s.stackid as u32), 0)
                    .map(|st| st.frames().iter().map(|f| f.ip).collect::<Vec<_>>())
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            s.stack = fold_kernel_stack(&syms, &ips);
        }
    }

    let now = monitor_core::evidence::now_rfc3339_utc();
    let artifact_path = std::env::temp_dir().join(format!(
        "{}-{}.json",
        spec.kind.replace('.', "-"),
        now.replace([':', 'T'], "").trim_end_matches('Z')
    ));
    let artifact_ref = artifact_path.display().to_string();

    let result = OffCpuResult {
        kind: spec.kind.to_string(),
        duration_secs: secs,
        window_s,
        threshold_ms: threshold / 1_000_000,
        sample_rate: rate as u32,
        observed,
        count: agg.count,
        counted: counters.counted,
        dropped,
        budget_hit,
        buckets: agg.buckets(),
        p99_ns: agg.p99_ns(),
        counters,
        orphans_cleaned: orphans,
        top: agg.top_procs(),
        stack_truncated: stack_total.saturating_sub(stacks.len()),
        stacks,
        stack_captured: agg.stack_captured,
        stack_loss: agg.stack_missing + counters.stack_err,
        stack_quality: if stacks_on { "valid" } else { "unsupported" },
        stack_reason,
        per_cgroup: agg.per_cgroup(),
        artifact_ref: artifact_ref.clone(),
    };
    std::fs::write(
        &artifact_path,
        serde_json::to_string_pretty(&result.artifact())
            .map_err(|e| RunqlatError::Internal(format!("产物序列化失败：{e:?}")))?,
    )
    .map_err(|e| RunqlatError::Internal(format!("产物写入失败：{e}")))?;
    Ok(result)
}

/// 读 offcpu 的 percpu 计数器并跨 CPU 求和。
fn read_offcpu_counters(obj: &mut aya::Ebpf) -> Result<super::offcpu::OffCpuCounters, RunqlatError> {
    let m = obj
        .map_mut("counters")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 counters map".to_string()))?;
    let arr: aya::maps::PerCpuArray<_, super::offcpu::OffCpuCounters> = m
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("counters map: {e:?}")))?;
    let vals = arr
        .get(&0, 0)
        .map_err(|e| RunqlatError::Internal(format!("counters 读取失败：{e:?}")))?;
    let mut out = super::offcpu::OffCpuCounters::default();
    for v in vals.iter() {
        out.accumulate(v);
    }
    Ok(out)
}

/// 收窗清扫 `start` map：返回未配对的切出快照数（含仍在阻塞中的任务；
/// 随对象卸载一并回收，避免 pid 复用造成跨窗口错配），并尽力删除这些项。
fn drain_start_map(obj: &mut aya::Ebpf) -> Result<u64, RunqlatError> {
    let m = obj
        .map_mut("start")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 start map".to_string()))?;
    let mut map: aya::maps::HashMap<&mut aya::maps::MapData, u32, super::offcpu::StartEntry> = m
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("start map: {e:?}")))?;
    let keys: Vec<u32> = map.keys().filter_map(|k| k.ok()).collect();
    let n = keys.len() as u64;
    for k in &keys {
        let _ = map.remove(k);
    }
    Ok(n)
}
