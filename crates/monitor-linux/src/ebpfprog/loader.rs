//! Aya 真实 BPF 加载路径（仅 `ebpf` feature，需要 clang 构建期编译 bpf/runqlat.c）。
//!
//! 一次调用 = 一个限时窗口：挂载 `sched:sched_wakeup` + `sched:sched_switch`
//! 两个 tracepoint，窗口内持续读 ringbuf 聚合，出作用域即随 `Ebpf` 释放而卸载
//! （默认不常驻，probe-ownership.md §2.1）。

use std::time::{Duration, Instant};

use serde_json::json;

use super::{
    BUCKET_COUNT, MAX_DELTA_NS, RunqlatError, RunqlatResult, bucket_index, cumulative, p99_ns,
};
use crate::ebpf;

/// 构建期由 build.rs 编译出的 eBPF ELF（feature 关闭时不参与编译）。
const RUNQLAT_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/runqlat.o"));

pub(super) fn collect(
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<RunqlatResult, RunqlatError> {
    let mut obj = aya::Ebpf::load(RUNQLAT_ELF)
        .map_err(|e| RunqlatError::Internal(format!("加载 BPF ELF 失败：{e:?}")))?;

    // ringbuf 所有权移出，窗口轮询期间不占 obj 借用
    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 events ringbuf".to_string()))?;
    let mut ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("ringbuf 初始化失败：{e:?}")))?;

    // 按需挂载两个 tracepoint；load → attach（aya0.14 语义）
    for (prog, event) in [("on_wakeup", "sched_wakeup"), ("on_switch", "sched_switch")] {
        let p = obj
            .program_mut(prog)
            .ok_or_else(|| RunqlatError::Internal(format!("BPF ELF 缺程序 {prog}")))?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| RunqlatError::Internal(format!("程序 {prog} 不是 tracepoint")))?;
        tp.load()
            .map_err(|e| RunqlatError::Internal(format!("{prog} 加载失败：{e:?}")))?;
        tp.attach("sched", event)
            .map_err(|e| RunqlatError::Internal(format!("{prog} 挂载 sched:{event} 失败：{e:?}")))?;
    }

    // 限时窗口内持续读 ringbuf 聚合
    let rate = limits.sample_rate.max(1) as u64;
    let budget = limits.max_map_entries as u64;
    let mut raw = [0u64; BUCKET_COUNT];
    let mut observed = 0u64;
    let mut count = 0u64;
    let mut out_of_range = 0u64;
    let mut budget_hit = false;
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
    let dropped = {
        let m = obj
            .map_mut("dropped")
            .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 dropped 计数器".to_string()))?;
        let arr: aya::maps::Array<&mut aya::maps::MapData, u64> = m
            .try_into()
            .map_err(|e| RunqlatError::Internal(format!("dropped map: {e:?}")))?;
        arr.get(&0, 0).unwrap_or(0)
    };

    let (p99, total) = p99_ns(&raw);
    let buckets = cumulative(&raw);
    let observed_total = observed;
    let sample_rate = rate as u32;
    let duration_secs = secs;

    // 直方图产物（x-histogram-batch：完整直方图走 artifact_ref）
    let now = monitor_core::evidence::now_rfc3339_utc();
    let artifact_path = std::env::temp_dir().join(format!(
        "runqlat-{}.json",
        now.replace([':', 'T'], "").trim_end_matches('Z')
    ));
    let artifact_ref = artifact_path.display().to_string();
    let hist_doc = json!({
        "kind": "sched.runqlat.histogram",
        "unit": "nanoseconds",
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
        "kind": "sched.runqlat",
        "observed_at": now,
        "value": p99,
        "unit": "nanoseconds",
        "labels": {"duration_secs": duration_secs, "sample_rate": sample_rate},
        "artifact_ref": artifact_ref,
    });
    monitor_core::probeschema::validate_event(&event).map_err(|e| {
        RunqlatError::Internal(format!("产出事件未过 bpf-event/v1 校验：{e:?}"))
    })?;

    Ok(RunqlatResult {
        p99_ns: p99,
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
