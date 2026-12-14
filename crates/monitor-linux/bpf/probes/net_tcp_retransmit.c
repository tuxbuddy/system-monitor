/*
 * net.tcp_retransmit 探针：TCP 重传段计数。
 *
 * 挂 tcp:tcp_retransmit_skb（内核 ≥4.16 提供该 tracepoint；旧内核无此事件 ⇒
 * 用户态 resolve_fields 降级 unsupported，不产出读数）。
 *
 * 对账口径：/proc/net/snmp 的 Tcp: 行 RetransSegs 增量（真机脚本逐项比对）。
 */
#include "common.h"

/* offsets map 键：6=common_pid（tcp 事件没有名为 pid 的字段） */
#define OFF_COMMON_PID 6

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

SEC("tracepoint/tcp/tcp_retransmit_skb")
int on_retransmit(void *ctx) {
    unsigned int k = 0;
    unsigned int pid = 0;
    unsigned int *off = offset_of(OFF_COMMON_PID);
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
