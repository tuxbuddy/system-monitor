//! `sched.offcpu` 探针的纯逻辑层（issue #74）：等待类累计、off-cpu 直方图、
//! 进程 Top-K、阻塞栈折叠与结果 JSON。
//!
//! 不依赖 aya / clang ⇒ `ebpf` feature 关闭时也常编译，单测随 CI 跑。
//! 真实 BPF 加载在 `loader::collect_offcpu`（仅 `ebpf` feature）。
//!
//! 口径（与 manage-agent 的 `plugins/ebpf-sensor/internal/probes/offcpu` 对齐）：
//! - 等待类分级 = `monitor_core::waitclass`，契约
//!   `docs/superpowers/specs/2026-12-15-offcpu-wait-class.json`（两仓对照基准）；
//! - `wait_ns` / `wait_count` 统计**全部配对样本**（含低于阈值的快速切换，
//!   BPF 侧 percpu 计数，不受采样影响）；
//! - 直方图 / Top-K / 阻塞栈只收**超阈值**样本（默认 10ms），并受
//!   `SM_EBPF_SAMPLE_RATE` 采样；
//! - 产出走**探针本地记录**（`channel = probe-local`）：bpf-event/v1 尚无
//!   offcpu kind，manage-agent 的 offcpu 同样只发 offcpu.stats/top/stacks，
//!   本探针不伪造契约事件。

use std::collections::{BTreeMap, HashMap};

use monitor_core::waitclass::{WAIT_CLASS_COUNT, wait_class_name};
use serde_json::{Value, json};

use super::{BUCKET_COUNT, bucket_index, cumulative, p99_ns};

/// 进程 Top-K 条数（与 manage-agent 的 topK 一致）。
pub const TOP_K: usize = 10;
/// 阻塞栈 Top-K 条数（按累计阻塞时长降序；与 manage-agent 的 stackTopK 一致）。
pub const STACK_TOP_K: usize = 16;
/// 默认计入阈值（纳秒）：低于它的快速切换不进直方图 / Top-K / 栈聚合。
pub const DEFAULT_THRESHOLD_MS: u64 = 10;
/// 等待类计数的物理桶数（与 C 侧 `WAIT_SLOTS` 一致；前 7 桶有效，第 8 桶恒 0）。
pub const WAIT_SLOTS: usize = 8;
/// 空栈的占位串（不伪造栈内容）。
pub const NO_STACK: &str = "(no stack)";

/// 计入阈值（毫秒）解析：缺省 / 非法 / 非正一律回落默认（不猜、不为 0）。
pub fn parse_threshold_ms(env: Option<&str>) -> u64 {
    env.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_THRESHOLD_MS)
}

/// 计入阈值（纳秒）：`SM_EBPF_OFFCPU_THRESHOLD_MS`（毫秒，默认 10）。
pub fn threshold_ns() -> u64 {
    let env = std::env::var("SM_EBPF_OFFCPU_THRESHOLD_MS").ok();
    parse_threshold_ms(env.as_deref()).saturating_mul(1_000_000)
}

/// 一条超阈值 off-cpu 样本（ringbuf 事件的用户态镜像）。
#[derive(Debug, Clone)]
pub struct Sample {
    /// off-cpu 时长（纳秒，≥ 阈值）。
    pub value: u64,
    /// 被阻塞任务 pid（切回者）。
    pub pid: u32,
    /// 等待类 id（`monitor_core::waitclass` 口径）。
    pub wait_class: u32,
    /// 任务名。
    pub comm: String,
    /// 切出时该任务的 cgroup id（= cgroup 目录 inode，0 = 不可用）。
    pub cgroup_id: u64,
    /// 切出时的内核栈 id；`< 0` = 未启用 / 抓取失败。
    pub stackid: i64,
}

/// 进程级聚合（超阈值样本；与 manage-agent 的 offcpu_proc 同字段）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcAgg {
    pub pid: u32,
    pub comm: String,
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

/// 阻塞栈聚合键 = (pid, stackid, wait_class)，与 manage-agent 的
/// `offcpu_agg_key` 同口径（用户态聚合，替代其 BPF 侧 agg map）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StackAgg {
    pub pid: u32,
    pub comm: String,
    pub wait_class: u32,
    /// 内核栈图 id（查栈用；不进产出 JSON）。
    pub stackid: i64,
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    /// 内核栈（内层在前，分号分隔；符号化失败回退十六进制）。
    pub stack: String,
}

/// ringbuf 事件字节数（`struct offcpu_ev`，小端）。
pub const SAMPLE_BYTES: usize = 48;

/// BPF 侧切出快照（与 `bpf/probes/offcpu.c` 的 `struct offcpu_start` 对齐）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartEntry {
    /// 切出时刻（ktime ns）。
    pub ts: u64,
    /// 切出时的内核栈 id；`< 0` = 未启用 / 抓取失败。
    pub stackid: i64,
    /// 切出时该任务的 cgroup id。
    pub cgroup_id: u64,
    /// 等待类 id。
    pub wait_class: u32,
    pub _pad: u32,
}

/// ringbuf 事件字节 → 样本；长度不足返回 `None`（不越界、不猜）。
pub fn parse_sample(bytes: &[u8]) -> Option<Sample> {
    if bytes.len() < SAMPLE_BYTES {
        return None;
    }
    Some(Sample {
        value: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
        pid: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
        wait_class: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
        comm: String::from_utf8_lossy(&bytes[16..32])
            .trim_end_matches('\0')
            .to_string(),
        cgroup_id: u64::from_le_bytes(bytes[32..40].try_into().ok()?),
        stackid: i64::from_le_bytes(bytes[40..48].try_into().ok()?),
    })
}

/// BPF 侧 percpu 计数器（与 `bpf/probes/offcpu.c` 的 `struct offcpu_counters`
/// 逐字段、逐顺序对齐；`repr(C)` 是跨 FFI 的契约，改动必须两侧同步）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OffCpuCounters {
    /// 真切出（`prev_state != 0`）次数。
    pub switch_out: u64,
    /// 切入次数。
    pub switch_in: u64,
    /// 切入但无配对切出。
    pub in_no_start: u64,
    /// `start` map 满导致丢失的切出。
    pub start_full: u64,
    /// 超阈值计入的次数（权威计数，与 ringbuf 实读数区分）。
    pub counted: u64,
    /// 被抢占（不计 off-cpu）次数。
    pub preempt: u64,
    /// 切出时内核栈抓取成功次数。
    pub stack_ok: u64,
    /// `bpf_get_stackid` 返回负值次数。
    pub stack_err: u64,
    /// 时长 > 60s 的异常配对被剔除次数（残留切出 / 时钟问题）。
    pub stale_drop: u64,
    /// 按等待类的 off-cpu 纳秒（全部配对样本；第 8 桶结构性恒 0）。
    pub wait_ns: [u64; WAIT_SLOTS],
    /// 按等待类的配对样本数（第 8 桶结构性恒 0）。
    pub wait_cnt: [u64; WAIT_SLOTS],
}

impl OffCpuCounters {
    /// 跨 CPU 求和（percpu 数组读出后逐 CPU 累加）。
    pub fn accumulate(&mut self, other: &Self) {
        self.switch_out += other.switch_out;
        self.switch_in += other.switch_in;
        self.in_no_start += other.in_no_start;
        self.start_full += other.start_full;
        self.counted += other.counted;
        self.preempt += other.preempt;
        self.stack_ok += other.stack_ok;
        self.stack_err += other.stack_err;
        self.stale_drop += other.stale_drop;
        for i in 0..WAIT_SLOTS {
            self.wait_ns[i] += other.wait_ns[i];
            self.wait_cnt[i] += other.wait_cnt[i];
        }
    }

    /// 等待类 id → 累计纳秒（只取前 `WAIT_CLASS_COUNT` 桶，越界桶不外露）。
    pub fn wait_ns_map(&self) -> Vec<(String, u64)> {
        (0..WAIT_CLASS_COUNT)
            .map(|i| (wait_class_name(i as u32).to_string(), self.wait_ns[i]))
            .filter(|(_, v)| *v > 0)
            .collect()
    }

    /// 等待类 id → 配对样本数。
    pub fn wait_count_map(&self) -> Vec<(String, u64)> {
        (0..WAIT_CLASS_COUNT)
            .map(|i| (wait_class_name(i as u32).to_string(), self.wait_cnt[i]))
            .filter(|(_, v)| *v > 0)
            .collect()
    }
}

/// 一个采集窗口的超阈值样本聚合（用户态，单线程）。
#[derive(Debug)]
pub struct WindowAgg {
    /// 未累计的原始桶计数（桶 i 覆盖 [2^i, 2^(i+1)-1] ns）。
    pub raw: [u64; BUCKET_COUNT],
    /// 读到的超阈值事件数（采样前）。
    pub observed: u64,
    /// 进直方图的事件数（采样后）。
    pub count: u64,
    procs: HashMap<u32, ProcAgg>,
    stacks: HashMap<(u32, i64, u32), StackAgg>,
    per_cgroup: HashMap<u64, [u64; BUCKET_COUNT]>,
    /// 栈 id ≥ 0 的样本数（超阈值且采样命中）。
    pub stack_captured: u64,
    /// 栈 id < 0 的样本数（未启用 / 抓取失败，绝不伪造栈内容）。
    pub stack_missing: u64,
}

impl Default for WindowAgg {
    fn default() -> Self {
        Self {
            raw: [0; BUCKET_COUNT],
            observed: 0,
            count: 0,
            procs: HashMap::new(),
            stacks: HashMap::new(),
            per_cgroup: HashMap::new(),
            stack_captured: 0,
            stack_missing: 0,
        }
    }
}

impl WindowAgg {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记一条**已通过采样门禁**的样本（`observed` 由调用方统计采样前总数）。
    pub fn observe(&mut self, s: &Sample) {
        self.count += 1;
        self.raw[bucket_index(s.value)] += 1;

        let p = self.procs.entry(s.pid).or_insert_with(|| ProcAgg {
            pid: s.pid,
            comm: s.comm.clone(),
            ..ProcAgg::default()
        });
        p.count += 1;
        p.total_ns += s.value;
        p.max_ns = p.max_ns.max(s.value);

        if s.stackid >= 0 {
            self.stack_captured += 1;
            let key = (s.pid, s.stackid, s.wait_class);
            let a = self.stacks.entry(key).or_insert_with(|| StackAgg {
                pid: s.pid,
                comm: s.comm.clone(),
                wait_class: s.wait_class,
                stackid: s.stackid,
                ..StackAgg::default()
            });
            a.count += 1;
            a.total_ns += s.value;
            a.max_ns = a.max_ns.max(s.value);
        } else {
            self.stack_missing += 1;
        }

        if s.cgroup_id != 0 {
            let h = self
                .per_cgroup
                .entry(s.cgroup_id)
                .or_insert_with(|| [0; BUCKET_COUNT]);
            h[bucket_index(s.value)] += 1;
        }
    }

    /// 累计直方图（裁掉尾部全零桶）。
    pub fn buckets(&self) -> Vec<(u64, u64)> {
        cumulative(&self.raw)
    }

    /// p99 估计（桶上界）。
    pub fn p99_ns(&self) -> u64 {
        p99_ns(&self.raw).0
    }

    /// per-cgroup 维度：(cgroup_id, 计数, p99_ns)，按 cgroup_id 升序（可复现）。
    pub fn per_cgroup(&self) -> Vec<(u64, u64, u64)> {
        let mut out: Vec<(u64, u64, u64)> = self
            .per_cgroup
            .iter()
            .map(|(cg, raw)| {
                let (p, c) = p99_ns(raw);
                (*cg, c, p)
            })
            .filter(|(_, c, _)| *c > 0)
            .collect();
        out.sort_unstable();
        out
    }

    /// 进程 Top-K（按累计阻塞时长降序，并列按 pid 升序，保证可复现）。
    pub fn top_procs(&self) -> Vec<ProcAgg> {
        top_procs(self.procs.values().cloned().collect(), TOP_K)
    }

    /// 阻塞栈条目（已按 total_ns 降序截断到 `STACK_TOP_K`；符号化由调用方做）。
    pub fn stack_aggs(&self) -> Vec<StackAgg> {
        top_stacks(self.stacks.values().cloned().collect(), STACK_TOP_K)
    }

    /// 未截断的阻塞栈聚合条数（用于如实上报 `stack_truncated`）。
    pub fn stack_agg_total(&self) -> usize {
        self.stacks.len()
    }
}

/// 进程 Top-K：按 `total_ns` 降序，列按 pid 升序；`k <= 0` 原样返回。
pub fn top_procs(mut v: Vec<ProcAgg>, k: usize) -> Vec<ProcAgg> {
    v.sort_by(|a, b| b.total_ns.cmp(&a.total_ns).then_with(|| a.pid.cmp(&b.pid)));
    if k > 0 && v.len() > k {
        v.truncate(k);
    }
    v
}

/// 阻塞栈 Top-K：按 `total_ns` 降序，并列按 (pid, wait_class) 升序。
pub fn top_stacks(mut v: Vec<StackAgg>, k: usize) -> Vec<StackAgg> {
    v.sort_by(|a, b| {
        b.total_ns
            .cmp(&a.total_ns)
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.wait_class.cmp(&b.wait_class))
    });
    if k > 0 && v.len() > k {
        v.truncate(k);
    }
    v
}

/// 把内核栈地址序列（内层在前，0 结尾）符号化为分号串。
///
/// - 符号表按地址升序，取「≤ ip 的最大符号」并带 `+0x偏移`；
/// - 解析不到（ip 低于全部符号 / 符号表为空）⇒ 回退十六进制，**不伪造符号**；
/// - 相邻同帧合并（tracepoint 入口帧重复的常见情况）；
/// - 空栈 / 全0 ⇒ `"(no stack)"`。
pub fn fold_kernel_stack(syms: &BTreeMap<u64, String>, ips: &[u64]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for ip in ips {
        if *ip == 0 {
            break;
        }
        let frame = match syms.range(..=*ip).next_back() {
            Some((addr, name)) if *addr > 0 => {
                if *addr == *ip {
                    name.clone()
                } else {
                    format!("{name}+0x{:x}", ip - addr)
                }
            }
            _ => format!("0x{ip:x}"),
        };
        if parts.last() == Some(&frame) {
            continue;
        }
        parts.push(frame);
    }
    if parts.is_empty() {
        NO_STACK.to_string()
    } else {
        parts.join(";")
    }
}

/// 一次窗口的完整结果（探针本地记录，不携带 bpf-event）。
#[derive(Debug, Clone)]
pub struct OffCpuResult {
    /// 探针 kind（注册表口径，如 `sched.offcpu`）。
    pub kind: String,
    /// 请求的窗口秒数。
    pub duration_secs: u32,
    /// 实际窗口时长（秒）。
    pub window_s: f64,
    /// 计入阈值（毫秒）。
    pub threshold_ms: u64,
    /// ringbuf 采样率（每 N 条取 1）。
    pub sample_rate: u32,
    /// 读到的超阈值事件数（采样前）。
    pub observed: u64,
    /// 进直方图的事件数（采样后）。
    pub count: u64,
    /// BPF 侧权威超阈值计数（不受采样影响）。
    pub counted: u64,
    /// ringbuf 满导致内核侧丢弃的事件数。
    pub dropped: u64,
    /// 命中 `SM_EBPF_MAX_ENTRIES` 预算提前收窗。
    pub budget_hit: bool,
    /// 累计直方图 `(le, count)`（已裁尾部全零桶）。
    pub buckets: Vec<(u64, u64)>,
    /// p99 估计（桶上界）。
    pub p99_ns: u64,
    /// 全部配对样本的等待类累计（BPF 侧，不受采样影响）。
    pub counters: OffCpuCounters,
    /// 收窗时未配对的切出快照数（含仍在阻塞中的任务；随对象卸载清理）。
    pub orphans_cleaned: u64,
    /// 进程 Top-K（超阈值 + 采样）。
    pub top: Vec<ProcAgg>,
    /// 阻塞栈 Top-K（已符号化）。
    pub stacks: Vec<StackAgg>,
    /// 被截断的阻塞栈条数（超出 `STACK_TOP_K`，如实上报）。
    pub stack_truncated: usize,
    /// 栈 id ≥ 0 的样本数。
    pub stack_captured: u64,
    /// 栈 id < 0 的样本数 + `bpf_get_stackid` 失败数（诚实丢失口径）。
    pub stack_loss: u64,
    /// `valid` = 本窗口有栈数据；`unsupported` = 栈这一维不可用（见 `stack_reason`）。
    pub stack_quality: &'static str,
    /// 栈降级原因（`stack_quality=unsupported` 时非空）。
    pub stack_reason: String,
    /// per-cgroup 维度（cgroup_id → 计数, p99_ns）。
    pub per_cgroup: Vec<(u64, u64, u64)>,
    /// 直方图产物路径。
    pub artifact_ref: String,
}

impl OffCpuResult {
    /// 等待类 → 累计纳秒（只含非零项，名称与契约一致）。
    pub fn wait_ns(&self) -> Vec<(String, u64)> {
        self.counters.wait_ns_map()
    }

    /// 等待类 → 配对样本数（只含非零项）。
    pub fn wait_count(&self) -> Vec<(String, u64)> {
        self.counters.wait_count_map()
    }

    /// 产物文档（直方图 + 等待类 + Top-K + 阻塞栈 + 计数器，写入 artifact_ref）。
    pub fn artifact(&self) -> Value {
        json!({
            "kind": self.kind,
            "unit": "nanoseconds",
            "channel": "probe-local",
            "duration_secs": self.duration_secs,
            "window_s": self.window_s,
            "threshold_ms": self.threshold_ms,
            "sample_rate": self.sample_rate,
            "observed": self.observed,
            "count": self.count,
            "counted": self.counted,
            "dropped": self.dropped,
            "budget_hit": self.budget_hit,
            "histogram": self.buckets.iter().map(|(le, c)| json!({"le": le, "count": c})).collect::<Vec<_>>(),
            "p99_ns": self.p99_ns,
            "wait_ns": map_json(&self.wait_ns()),
            "wait_count": map_json(&self.wait_count()),
            "counters": counters_json(&self.counters, self.orphans_cleaned),
            "top": self.top.iter().map(|p| json!({
                "pid": p.pid, "comm": p.comm, "count": p.count,
                "total_ns": p.total_ns, "max_ns": p.max_ns,
            })).collect::<Vec<_>>(),
            "stack_quality": self.stack_quality,
            "stack_reason": self.stack_reason,
            "stack_captured": self.stack_captured,
            "stack_loss": self.stack_loss,
            "stack_truncated": self.stack_truncated,
            "stacks": self.stacks.iter().map(|s| json!({
                "pid": s.pid, "comm": s.comm,
                "wait_class": wait_class_name(s.wait_class),
                "wait_class_id": s.wait_class,
                "count": s.count, "total_ns": s.total_ns, "max_ns": s.max_ns,
                "stack": s.stack,
            })).collect::<Vec<_>>(),
            "folded": folded_text(&self.stacks),
            "per_cgroup": self.per_cgroup.iter().map(|(cg, c, p)| json!({
                "cgroup_id": cg.to_string(), "count": c, "p99_ns": p,
            })).collect::<Vec<_>>(),
            "generated_at": monitor_core::evidence::now_rfc3339_utc(),
        })
    }

    /// CLI / MCP / 资源页消费的输出形态。
    pub fn to_json(&self) -> Value {
        json!({
            "state": "ok",
            "probe": self.kind,
            // 明确标注产出通道：不是 bpf-event/v1（共享契约尚无 offcpu kind，
            // 与 manage-agent 的 offcpu 本地记录同口径，不伪造契约事件）。
            "channel": "probe-local",
            "histogram": {
                "buckets": self.buckets.iter().map(|(le, c)| json!({"le": le, "count": c})).collect::<Vec<_>>(),
                "count": self.count,
                "observed": self.observed,
                "counted": self.counted,
                "sample_rate": self.sample_rate,
                "dropped": self.dropped,
                "duration_secs": self.duration_secs,
                "budget_hit": self.budget_hit,
            },
            "p99_ns": self.p99_ns,
            "threshold_ms": self.threshold_ms,
            "window_s": self.window_s,
            "wait_ns": map_json(&self.wait_ns()),
            "wait_count": map_json(&self.wait_count()),
            "counters": counters_json(&self.counters, self.orphans_cleaned),
            "top": self.top.iter().map(|p| json!({
                "pid": p.pid, "comm": p.comm, "count": p.count,
                "total_ns": p.total_ns, "max_ns": p.max_ns,
            })).collect::<Vec<_>>(),
            "stack_quality": self.stack_quality,
            "stack_reason": self.stack_reason,
            "stack_captured": self.stack_captured,
            "stack_loss": self.stack_loss,
            "stack_truncated": self.stack_truncated,
            "stacks": self.stacks.iter().map(|s| json!({
                "pid": s.pid, "comm": s.comm,
                "wait_class": wait_class_name(s.wait_class),
                "wait_class_id": s.wait_class,
                "count": s.count, "total_ns": s.total_ns, "max_ns": s.max_ns,
                "stack": s.stack,
            })).collect::<Vec<_>>(),
            "folded": folded_text(&self.stacks),
            "per_cgroup": self.per_cgroup.iter().map(|(cg, c, p)| json!({
                "cgroup_id": cg.to_string(), "count": c, "p99_ns": p,
            })).collect::<Vec<_>>(),
            "artifact_ref": self.artifact_ref,
        })
    }
}

/// 等待类 map → JSON 对象（键 = 契约名称）。
fn map_json(v: &[(String, u64)]) -> Value {
    Value::Object(
        v.iter()
            .map(|(k, n)| (k.clone(), json!(n)))
            .collect::<serde_json::Map<String, Value>>(),
    )
}

/// 计数器 → JSON 对象（与 manage-agent 的 offcpu.stats 字段名对齐）。
fn counters_json(c: &OffCpuCounters, orphans: u64) -> Value {
    json!({
        "switch_out": c.switch_out,
        "switch_in": c.switch_in,
        "in_no_start": c.in_no_start,
        "start_full": c.start_full,
        "counted": c.counted,
        "preempt": c.preempt,
        "stack_ok": c.stack_ok,
        "stack_err": c.stack_err,
        "stale_drop": c.stale_drop,
        "orphans_cleaned": orphans,
    })
}

/// 阻塞栈 folded 文本（`comm;帧串 次数`，根在前的折叠图口径）。
pub fn folded_text(stacks: &[StackAgg]) -> String {
    let mut s = String::new();
    for e in stacks {
        s.push_str(&format!("{};{} {}\n", e.comm, e.stack, e.count));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(value: u64, pid: u32, wait_class: u32, stackid: i64) -> Sample {
        Sample {
            value,
            pid,
            wait_class,
            comm: format!("task{pid}"),
            cgroup_id: 0,
            stackid,
        }
    }

    #[test]
    fn threshold_defaults_to_10ms_and_parses_override() {
        assert_eq!(DEFAULT_THRESHOLD_MS, 10);
        assert_eq!(parse_threshold_ms(None), 10);
        assert_eq!(parse_threshold_ms(Some("25")), 25);
        assert_eq!(parse_threshold_ms(Some(" 0 ")), 10, "0 不是合法阈值，回落默认");
        assert_eq!(parse_threshold_ms(Some("abc")), 10, "非法值回落默认，不猜");
        // threshold_ns 只做毫秒→纳秒换算（env 覆盖由 parse_threshold_ms 单测覆盖）
        assert_eq!(parse_threshold_ms(None).saturating_mul(1_000_000), 10_000_000);
    }

    #[test]
    fn counters_layout_matches_c_side() {
        // repr(C) 契约：与 offcpu.c 的 struct offcpu_counters 逐字段对齐。
        let c = OffCpuCounters::default();
        assert_eq!(std::mem::size_of_val(&c), (9 + WAIT_SLOTS * 2) * 8);
        assert_eq!(c.wait_ns.len(), 8, "WAIT_SLOTS 必须与 C 侧一致");
        let mut a = OffCpuCounters {
            switch_out: 1,
            wait_ns: [0; WAIT_SLOTS],
            wait_cnt: [0; WAIT_SLOTS],
            ..OffCpuCounters::default()
        };
        let b = OffCpuCounters {
            switch_out: 2,
            wait_ns: {
                let mut w = [0u64; WAIT_SLOTS];
                w[1] = 100;
                w
            },
            wait_cnt: {
                let mut w = [0u64; WAIT_SLOTS];
                w[1] = 3;
                w
            },
            ..OffCpuCounters::default()
        };
        a.accumulate(&b);
        assert_eq!(a.switch_out, 3);
        assert_eq!(a.wait_ns[1], 100);
        assert_eq!(a.wait_count_map(), vec![("interruptible".to_string(), 3)]);
        assert_eq!(a.wait_ns_map(), vec![("interruptible".to_string(), 100)]);
    }

    #[test]
    fn out_of_range_wait_class_is_not_exposed() {
        let mut c = OffCpuCounters::default();
        c.wait_ns[WAIT_SLOTS - 1] = 5; // 第 8 桶（结构性恒 0）不得外露
        c.wait_cnt[WAIT_SLOTS - 1] = 2;
        assert!(
            c.wait_ns_map().is_empty() && c.wait_count_map().is_empty(),
            "越界桶不得外露：{:?}",
            c.wait_ns_map()
        );
        // 越界 id 的名称回退口径由 monitor_core::waitclass 契约测试覆盖
        assert_eq!(wait_class_name(WAIT_CLASS_COUNT as u32 + 3), "unclassified");
    }

    #[test]
    fn window_agg_histogram_and_p99() {
        let mut w = WindowAgg::new();
        // 1ms = 2^20 ns ⇒ 桶 20
        w.observe(&sample(1_000_000, 1, 2, -1));
        w.observe(&sample(1_000_000, 1, 2, -1));
        w.observe(&sample(1 << 30, 2, 1, -1));
        assert_eq!(w.count, 3, "observed 由调用方统计采样前总数");
        let b = w.buckets();
        assert_eq!(b.last().unwrap().1, 3, "累计直方图不回退且收全量");
        assert!(b.windows(2).all(|x| x[0].0 < x[1].0), "le 严格升序");
        assert!(w.p99_ns() >= 1_000_000);
        assert_eq!(w.stack_captured, 0);
        assert_eq!(w.stack_missing, 3, "stackid<0 必须如实计入丢失");
    }

    #[test]
    fn window_agg_groups_stacks_by_pid_stackid_wait_class() {
        let mut w = WindowAgg::new();
        w.observe(&sample(10_000_000, 7, 2, 3));
        w.observe(&sample(20_000_000, 7, 2, 3));
        w.observe(&sample(5_000_000, 7, 1, 3)); // 同栈不同等待类 ⇒ 独立条目
        w.observe(&sample(5_000_000, 8, 2, 3)); // 不同 pid ⇒ 独立条目
        assert_eq!(w.stack_agg_total(), 3);
        let stacks = w.stack_aggs();
        assert_eq!(stacks.len(), 3);
        assert_eq!(stacks[0].pid, 7, "Top-K 按 total_ns 降序");
        assert_eq!(stacks[0].total_ns, 30_000_000);
        assert_eq!(stacks[0].count, 2);
        assert_eq!(w.stack_captured, 4);
        assert_eq!(w.stack_missing, 0);
        let top = w.top_procs();
        assert_eq!(top[0].pid, 7);
        assert_eq!(top[0].total_ns, 35_000_000);
    }

    #[test]
    fn top_k_sorting_and_truncation_are_reproducible() {
        let mk = |pid, total| ProcAgg {
            pid,
            comm: format!("p{pid}"),
            count: 1,
            total_ns: total,
            max_ns: total,
        };
        let v = vec![mk(3, 100), mk(1, 900), mk(2, 900)];
        let top = top_procs(v, 2);
        assert_eq!(top.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![1, 2], "并列按 pid 升序");
        let one = top_procs(vec![mk(9, 1)], 5);
        assert_eq!(one.len(), 1, "不足 k 全量返回");
        let all = top_procs(vec![mk(1, 1), mk(2, 2)], 0);
        assert_eq!(all.len(), 2, "k<=0 原样返回");
    }

    #[test]
    fn fold_kernel_stack_symbolizes_and_falls_back_to_hex() {
        let mut syms = BTreeMap::new();
        syms.insert(0x1000u64, "do_idle".to_string());
        syms.insert(0x2000u64, "schedule".to_string());
        syms.insert(0x3000u64, "io_schedule".to_string());

        // 带偏移符号化 + 相邻同帧合并 + 0 结尾截断
        assert_eq!(
            fold_kernel_stack(&syms, &[0x2008, 0x2008, 0x3004, 0, 0x1000]),
            "schedule+0x8;io_schedule+0x4"
        );
        // 恰好落在符号地址上不带偏移
        assert_eq!(fold_kernel_stack(&syms, &[0x3000]), "io_schedule");
        // 低于全部符号 / 空符号表 ⇒ 十六进制回退，不伪造符号
        assert_eq!(fold_kernel_stack(&syms, &[0x10]), "0x10");
        let empty = BTreeMap::new();
        assert_eq!(fold_kernel_stack(&empty, &[0x2000]), "0x2000");
        // 空栈 / 全 0 ⇒ 占位串
        assert_eq!(fold_kernel_stack(&syms, &[]), NO_STACK);
        assert_eq!(fold_kernel_stack(&syms, &[0, 0x2000]), NO_STACK);
    }

    #[test]
    fn result_json_shape_is_probe_local_not_bpf_event() {
        let mut w = WindowAgg::new();
        w.observe(&sample(10_000_000, 7, 2, 3));
        let mut counters = OffCpuCounters {
            switch_out: 4,
            ..OffCpuCounters::default()
        };
        counters.wait_ns[2] = 10_000_000;
        counters.wait_cnt[2] = 1;
        let r = OffCpuResult {
            kind: "sched.offcpu".to_string(),
            duration_secs: 5,
            window_s: 5.0,
            threshold_ms: DEFAULT_THRESHOLD_MS,
            sample_rate: 1,
            observed: w.observed,
            count: w.count,
            counted: 4,
            dropped: 0,
            budget_hit: false,
            buckets: w.buckets(),
            p99_ns: w.p99_ns(),
            counters,
            orphans_cleaned: 1,
            top: w.top_procs(),
            stacks: vec![StackAgg {
                pid: 7,
                comm: "task7".into(),
                wait_class: 2,
                stackid: 3,
                count: 1,
                total_ns: 10_000_000,
                max_ns: 10_000_000,
                stack: "schedule;io_schedule".into(),
            }],
            stack_truncated: 0,
            stack_captured: w.stack_captured,
            stack_loss: w.stack_missing + counters.stack_err,
            stack_quality: "valid",
            stack_reason: String::new(),
            per_cgroup: vec![],
            artifact_ref: "/tmp/x.json".into(),
        };
        let j = r.to_json();
        assert_eq!(j["state"], "ok");
        assert_eq!(j["probe"], "sched.offcpu");
        assert_eq!(j["channel"], "probe-local", "必须声明本地记录通道");
        assert!(j.get("event").is_none(), "不得伪造 bpf-event/v1 事件");
        assert!(j["histogram"]["buckets"].as_array().is_some());
        assert_eq!(j["wait_count"]["uninterruptible"], 1);
        assert_eq!(j["counters"]["switch_out"], 4);
        assert_eq!(j["counters"]["orphans_cleaned"], 1);
        let stacks = j["stacks"].as_array().unwrap();
        assert_eq!(stacks[0]["wait_class"], "uninterruptible");
        assert_eq!(stacks[0]["wait_class_id"], 2);
        assert_eq!(j["folded"], "task7;schedule;io_schedule 1\n");
        assert_eq!(j["artifact_ref"], "/tmp/x.json");

        // 降级形态：栈不可用必须如实标注
        let mut r2 = r.clone();
        r2.stack_quality = "unsupported";
        r2.stack_reason = "bpf_get_stackid 拒载".into();
        let j2 = r2.to_json();
        assert_eq!(j2["stack_quality"], "unsupported");
        assert_eq!(j2["stack_reason"], "bpf_get_stackid 拒载");

        // 产物文档含同样的诚实字段
        let art = r.artifact();
        assert_eq!(art["channel"], "probe-local");
        assert_eq!(art["stack_quality"], "valid");
        assert!(art["wait_ns"]["uninterruptible"].as_u64().is_some());
    }

    #[test]
    fn folded_text_uses_comm_stack_count() {
        let stacks = vec![StackAgg {
            pid: 8,
            comm: "nginx".into(),
            wait_class: 1,
            stackid: 1,
            count: 9,
            total_ns: 1,
            max_ns: 1,
            stack: "schedule;pipe_read".into(),
        }];
        assert_eq!(folded_text(&stacks), "nginx;schedule;pipe_read 9\n");
    }

    #[test]
    fn parse_sample_reads_little_endian_layout() {
        let mut buf = vec![0u8; SAMPLE_BYTES];
        buf[0..8].copy_from_slice(&10_000_000u64.to_le_bytes());
        buf[8..12].copy_from_slice(&4242u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        buf[16..21].copy_from_slice(b"nginx");
        buf[32..40].copy_from_slice(&7u64.to_le_bytes());
        buf[40..48].copy_from_slice(&3i64.to_le_bytes());

        let s = parse_sample(&buf).expect("48B 事件必须可解析");
        assert_eq!(s.value, 10_000_000);
        assert_eq!(s.pid, 4242);
        assert_eq!(s.wait_class, 2);
        assert_eq!(s.comm, "nginx");
        assert_eq!(s.cgroup_id, 7);
        assert_eq!(s.stackid, 3);

        // 短包必须拒绝（不越界）
        assert!(parse_sample(&buf[..47]).is_none());
        assert!(parse_sample(&[]).is_none());

        // 聚合键含 stackid：同 pid 不同栈是不同条目
        let mut w = WindowAgg::new();
        w.observe(&s);
        w.observe(&Sample { stackid: -4, ..s });
        assert_eq!(w.stack_agg_total(), 1, "stackid<0 不进栈聚合");
        assert_eq!(w.stack_captured, 1);
        assert_eq!(w.stack_missing, 1);
    }
}
