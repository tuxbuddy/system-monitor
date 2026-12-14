/*
 * blockio.latency 探针：块 I/O 完成延迟（微秒）。
 *
 * 配对键 = request 指针（rq），**不用 (dev, sector)**：
 * 并发同扇区 / 拆分合并 / 部分完成都会让 (dev,sector) 错配
 * （manage-agent#46 记录的 P0 正确性问题）。
 *
 * 字段偏移随内核变化（实测 7.0.14：block_rq_issue **无 rq 字段**、dev 是 u32@8），
 * 因此不在 C 侧硬编码：偏移由用户态从 tracefs format 解析后写入 offsets map，
 * C 侧用 bpf_probe_read_kernel 按偏移读取。rq 不存在时本探针降级
 * （用户态在加载前就拒绝，不会产出读数）。
 */
#include "common.h"

/* offsets map 键：0=rq 1=dev 3=pid */
#define OFF_RQ 0
#define OFF_DEV 1
#define OFF_PID 3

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

SEC("tracepoint/block/block_rq_issue")
int on_rq_issue(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned long long rq = 0;
    unsigned int *off = offset_of(OFF_RQ);

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&rq, sizeof(rq), (void *)ctx + *off))
        return 0;
    if (!rq)
        return 0;
    bpf_map_update_elem(&start_ts, &rq, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/block/block_rq_complete")
int on_rq_complete(void *ctx) {
    unsigned long long now, delta, rq = 0, *tsp, *d;
    unsigned int k = 0;
    unsigned int dev = 0, pid = 0;
    unsigned int *off_rq = offset_of(OFF_RQ);
    unsigned int *off_dev = offset_of(OFF_DEV);
    unsigned int *off_pid = offset_of(OFF_PID);
    struct sm_ev *e;

    if (!off_rq || !*off_rq)
        return 0;
    if (bpf_probe_read_kernel(&rq, sizeof(rq), (void *)ctx + *off_rq))
        return 0;
    if (!rq)
        return 0;
    tsp = bpf_map_lookup_elem(&start_ts, &rq);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts, &rq);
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
    if (off_dev && *off_dev)
        bpf_probe_read_kernel(&dev, sizeof(dev), (void *)ctx + *off_dev);
    if (off_pid && *off_pid)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off_pid);
    e->pid = pid;
    e->dev = dev;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
