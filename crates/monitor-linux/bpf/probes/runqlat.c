/*
 * sched.runqlat 探针（issue #53 迁入探针家族框架）：
 *   sched_wakeup 记录被唤醒任务时间戳（hash: pid → ktime），
 *   sched_switch 在 next 任务上核时算出运行队列等待延迟并发到 ringbuf，
 *   用户态聚合成直方图（bpf-event/v1：value = p99 估计，完整直方图走 artifact_ref）。
 *
 * sched_* 字段偏移跨内核稳定（实测 7.0.14：pid@24 / next_pid@56），
 * 故此处直接按固定偏移读取。
 */
#include "common.h"

/* sched_wakeup 上下文：common(8) + comm[16]@8 + pid@24 + prio@28 + target_cpu@32 */
struct wakeup_ctx {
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

SEC("tracepoint/sched/sched_wakeup")
int on_wakeup(struct wakeup_ctx *ctx) {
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
    if (delta > 60000000000ULL) /* >60s：残留时间戳/异常，丢弃不进直方图 */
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
