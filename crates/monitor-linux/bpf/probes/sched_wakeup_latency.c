/*
 * sched.wakeup_latency 探针：从「被唤醒」到「真正上核」的延迟（纳秒）。
 *
 * 与 sched.runqlat 的区别：runqlat 从 sched_wakeup 起算（等待被唤醒），
 * 本探针从 **sched_waking** 起算（唤醒发生 → 上核），对应 manage-agent#23 的
 * 「唤醒延迟」口径。
 *
 * 配对键 = pid（hash: pid → ktime）；偏移随内核变化，由用户态解析后经
 * offsets map 下发（sched_waking 的 target_pid / sched_switch 的 next_pid）。
 */
#include "common.h"

/* offsets map 键：3=pid（sched_waking 的 target_pid） */
#define OFF_PID 3

/* sched_waking 上下文：common(8) + comm[16]@8 + pid@24 + prio@28 + target_cpu@32 */
struct waking_ctx {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
    char comm[16];
    int target_pid;
    int prio;
    int target_cpu;
};

/* sched_switch 上下文：common(8) + prev_comm[16]@8 + prev_pid@24 + prev_prio@28
 * + prev_state(long@32) + next_comm[16]@40 + next_pid@56 + next_prio@60 */
struct switch_ctx {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
    char prev_comm[16];
    int prev_pid;
    int prev_prio;
    long prev_state;
    char next_comm[16];
    int next_pid;
    int next_prio;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} wake_ts SEC(".maps");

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

SEC("tracepoint/sched/sched_waking")
int on_waking(struct waking_ctx *ctx) {
    unsigned int pid = (unsigned int)ctx->target_pid;
    unsigned long long now;

    if (pid == 0)
        return 0;
    now = bpf_ktime_get_ns();
    bpf_map_update_elem(&wake_ts, &pid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_switch")
int on_switch(struct switch_ctx *ctx) {
    unsigned int pid = (unsigned int)ctx->next_pid;
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    struct sm_ev *e;

    if (pid == 0)
        return 0;
    tsp = bpf_map_lookup_elem(&wake_ts, &pid);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&wake_ts, &pid);
    if (delta > 60000000000ULL)
        return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = delta;
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid = pid;
    e->dev = 0;
    __builtin_memcpy(e->comm, ctx->next_comm, 16);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
