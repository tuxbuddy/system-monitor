/*
 * sched.migrations 探针：任务跨 CPU 迁移次数（按任务名聚合）。
 *
 * 挂 sched:sched_migrate_task（字段：comm / pid / prio / orig_cpu / dest_cpu）。
 */
#include "common.h"

/* offsets map 键：3=pid */
#define OFF_PID 3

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

SEC("tracepoint/sched/sched_migrate_task")
int on_migrate_task(void *ctx) {
    unsigned int k = 0;
    unsigned int pid = 0;
    unsigned int *off = offset_of(OFF_PID);
    struct sm_ev *e;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        unsigned long long *d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = 1;
    e->cgroup_id = bpf_get_current_cgroup_id();
    if (off && *off)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off);
    e->pid = pid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
