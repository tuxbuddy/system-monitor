/*
 * vfs.fsync 探针：fsync 落盘延迟（微秒）。
 *
 * 挂 sys_enter_fsync + sys_exit_fsync，按 tid 配对（syscall tracepoint 的
 * 触发线程）；偏移随内核变化 ⇒ 用户态解析 tracefs format 后经 offsets map 下发。
 *
 * 隐私口径（与 manage-agent#21 一致）：**不记录完整路径**，只按任务名聚合。
 */
#include "common.h"

/* offsets map 键：6=common_pid（syscall 事件的触发线程；键 3 是 "pid"，本事件没有） */
#define OFF_COMMON_PID 6

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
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

static inline int read_tid(void *ctx) {
    unsigned int tid = 0;
    unsigned int *off = offset_of(OFF_COMMON_PID);
    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&tid, sizeof(tid), (void *)ctx + *off))
        return 0;
    return (int)tid;
}

SEC("tracepoint/syscalls/sys_enter_fsync")
int on_enter_fsync(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int tid = (unsigned int)read_tid(ctx);
    if (!tid)
        return 0;
    bpf_map_update_elem(&start_ts, &tid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_fsync")
int on_exit_fsync(void *ctx) {
    unsigned int tid = (unsigned int)read_tid(ctx);
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    struct sm_ev *e;

    if (!tid)
        return 0;
    tsp = bpf_map_lookup_elem(&start_ts, &tid);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts, &tid);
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
    e->pid = tid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}


/* fdatasync 同族：**独立 map**（否则 enter_fsync 与 exit_fdatasync 会交叉配对） */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} start_ts_fdata SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_fdatasync")
int on_enter_fdatasync(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int tid = (unsigned int)read_tid(ctx);
    if (!tid)
        return 0;
    bpf_map_update_elem(&start_ts_fdata, &tid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_fdatasync")
int on_exit_fdatasync(void *ctx) {
    unsigned int tid = (unsigned int)read_tid(ctx);
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    struct sm_ev *e;

    if (!tid)
        return 0;
    tsp = bpf_map_lookup_elem(&start_ts_fdata, &tid);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts_fdata, &tid);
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
    e->pid = tid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}
