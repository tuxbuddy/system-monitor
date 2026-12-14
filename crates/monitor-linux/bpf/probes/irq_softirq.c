/*
 * irq.softirq 探针：软中断处理耗时（微秒）。
 *
 * 配对键 = **(CPU, vec)**：同 CPU 上同一 vec 不重入 ⇒ 键天然防嵌套串扰；
 * 不同 CPU 上的同 vec 也不会互串（键含 CPU）。
 * 对账口径：/proc/softirqs 各 vec 计数增量。
 */
#include "common.h"

/* offsets map 键：9=vec（softirq 事件的字段名是 vec，不是 irq） */
#define OFF_VEC 9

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

/* 键 = (cpu << 32) | vec */
static inline unsigned long long vec_key(unsigned int vec) {
    unsigned long long cpu = bpf_get_smp_processor_id();
    return (cpu << 32) | (unsigned long long)vec;
}

SEC("tracepoint/irq/softirq_entry")
int on_softirq_entry(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int vec = 0;
    unsigned int *off = offset_of(OFF_VEC);

    unsigned long long key;

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&vec, sizeof(vec), (void *)ctx + *off))
        return 0;
    key = vec_key(vec);
    bpf_map_update_elem(&start_ts, &key, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/irq/softirq_exit")
int on_softirq_exit(void *ctx) {
    unsigned int vec = 0;
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    unsigned int *off = offset_of(OFF_VEC);
    unsigned long long key;
    struct sm_ev *e;

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&vec, sizeof(vec), (void *)ctx + *off))
        return 0;
    key = vec_key(vec);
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
    e->dev = vec;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
