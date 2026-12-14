/*
 * memory.oom 探针：OOM 事件计数（OOM killer 触发次数）。
 *
 * oom 事件跨内核改名：老内核 oom:oom_mark_init，新内核 oom:mark_victim
 * （实测 7.0.14 只有 mark_victim，pid@8、comm 为 __data_loc）。
 * 程序段名固定（只决定程序类型），attach 时由用户态传入实际存在的事件名。
 * 任务名改用 bpf_get_current_comm（不依赖 __data_loc 动态字符串）。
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

SEC("tracepoint/oom/oom_mark_init")
int on_oom_mark_init(void *ctx) {
    unsigned int k = 0;
    unsigned int pid = 0;
    unsigned int *off_pid = offset_of(OFF_PID);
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
    if (off_pid && *off_pid)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off_pid);
    e->pid = pid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
