/*
 * memory.direct_reclaim 探针：直接内存回收耗时（微秒）。
 *
 * 挂 vmscan:mm_vmscan_direct_reclaim_begin + _end，按 pid 配对
 * （manage-agent#22 的口径：begin/end 按 pid 配对，防 map 条目泄漏）。
 * 偏移随内核变化 ⇒ 用户态解析 tracefs format 后经 offsets map 下发。
 */
#include "common.h"

/* offsets map 键：6=common_pid（vmscan 回收事件没有名为 pid 的字段） */
#define OFF_COMMON_PID 6

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} start_ts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} dropped SEC(".maps");

/* begin / end 上下文首部相同：common(8) + target_mm@8 + order@16 */
struct reclaim_ctx {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
    unsigned long long target_mm;
    unsigned long long order;
};

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int on_reclaim_begin(struct reclaim_ctx *ctx) {
    unsigned int pid = 0;
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int *off = offset_of(OFF_COMMON_PID);

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off))
        return 0;
    if (!pid)
        return 0;
    bpf_map_update_elem(&start_ts, &pid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int on_reclaim_end(struct reclaim_ctx *ctx) {
    unsigned int pid = 0;
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    unsigned int *off = offset_of(OFF_COMMON_PID);
    struct sm_ev *e;

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off))
        return 0;
    if (!pid)
        return 0;
    tsp = bpf_map_lookup_elem(&start_ts, &pid);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts, &pid);
    if (delta > 60000000000ULL)
        return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = delta / 1000; /* 纳秒 → 微秒 */
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid = pid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
