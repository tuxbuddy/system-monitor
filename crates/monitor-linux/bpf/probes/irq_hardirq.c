/*
 * irq.hardirq 探针：硬中断处理耗时（微秒）。
 *
 * 配对键 = **(CPU, irq 号)**：
 *   - 含 CPU ⇒ 同一 IRQ 在不同 CPU 上并发不会串扰；
 *   - 含 irq ⇒ 同 CPU 上不同 IRQ 嵌套不会串扰（IRQ 本身不重入）。
 * 这正是 manage-agent#48 指出的正确性要求（CPU 维度、嵌套不串扰）。
 *
 * 偏移随内核变化 ⇒ 用户态解析 tracefs format 后经 offsets map 下发。
 */
#include "common.h"

/* offsets map 键：3=pid（common_pid）、8=irq */
#define OFF_COMMON_PID 3
#define OFF_IRQ 8

#define BPF_FUNC_get_smp_processor_id 8

static unsigned long long (*bpf_get_smp_processor_id)(void) =
    (void *)BPF_FUNC_get_smp_processor_id;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned long long);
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

/* 键 = (cpu << 32) | irq */
static inline unsigned long long irq_key(unsigned int irq) {
    unsigned long long cpu = bpf_get_smp_processor_id();
    return (cpu << 32) | (unsigned long long)irq;
}

SEC("tracepoint/irq/irq_handler_entry")
int on_irq_entry(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int irq = 0;
    unsigned int *off = offset_of(OFF_IRQ);

    unsigned long long key;

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&irq, sizeof(irq), (void *)ctx + *off))
        return 0;
    key = irq_key(irq);
    bpf_map_update_elem(&start_ts, &key, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/irq/irq_handler_exit")
int on_irq_exit(void *ctx) {
    unsigned int irq = 0;
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    unsigned int *off = offset_of(OFF_IRQ);
    unsigned long long key;
    struct sm_ev *e;

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&irq, sizeof(irq), (void *)ctx + *off))
        return 0;
    key = irq_key(irq);
    tsp = bpf_map_lookup_elem(&start_ts, &key);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts, &key);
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
    e->pid = 0;
    e->dev = irq; /* 以 dev 位承载 irq 号（便于聚合键区分） */
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
