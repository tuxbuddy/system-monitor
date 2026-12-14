/*
 * blockio.error 探针：块设备 I/O 错误计数（坏盘预警信号）。
 * 挂 block_bio_complete，读 error 字段；error != 0 计一次。
 * 上游契约：manage-agent#44（同 kind 表）。
 *
 * 偏移随内核变化（实测 7.0.14：error@28、dev 是 u32@8、**无 comm 字段**），
 * 故偏移由用户态解析后下发；任务名用 bpf_get_current_comm（提交方上下文）。
 */
#include "common.h"

/* offsets map 键：1=dev 2=error 3=pid */
#define OFF_DEV 1
#define OFF_ERROR 2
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

SEC("tracepoint/block/block_bio_complete")
int on_bio_complete(void *ctx) {
    unsigned int k = 0;
    unsigned int dev = 0, pid = 0;
    int error = 0;
    unsigned int *off_err = offset_of(OFF_ERROR);
    unsigned int *off_dev = offset_of(OFF_DEV);
    unsigned int *off_pid = offset_of(OFF_PID);
    struct sm_ev *e;

    if (!off_err || !*off_err)
        return 0;
    if (bpf_probe_read_kernel(&error, sizeof(error), (void *)ctx + *off_err))
        return 0;
    if (!error)
        return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        unsigned long long *d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = 1;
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
