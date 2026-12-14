/*
 * net.skb_drop 探针：内核协议栈丢包计数（按 skb_drop_reason 归类）。
 *
 * 挂 skb:kfree_skb。≥5.17 的内核提供 reason 字段（enum skb_drop_reason）⇒ 按原因
 * 计数；老内核无该字段 ⇒ 用户态字段探测发现后**降级 unsupported**
 * （manage-agent#22 的口径：无法符号化时不伪造原因名）。
 */
#include "common.h"

/* offsets map 键：7=reason（skb_drop_reason 枚举；老内核无此字段 ⇒ 偏移 0） */
#define OFF_REASON 7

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

SEC("tracepoint/skb/kfree_skb")
int on_kfree_skb(void *ctx) {
    unsigned int k = 0;
    unsigned int reason = 0;
    unsigned int *off = offset_of(OFF_REASON);
    struct sm_ev *e;

    /* 无 reason 字段 ⇒ 不产出（用户态会先降级，这里是双保险） */
    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&reason, sizeof(reason), (void *)ctx + *off))
        return 0;
    if (!reason)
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
    e->pid = 0;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
