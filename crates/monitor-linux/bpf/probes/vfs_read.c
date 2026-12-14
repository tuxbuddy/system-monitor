/*
 * vfs.<op> 探针族：文件系统调用延迟（微秒）。
 *
 *   vfs.read   : sys_enter_read   + sys_exit_read
 *   vfs.write  : sys_enter_write  + sys_exit_write
 *   vfs.open   : sys_enter_openat + sys_exit_openat
 *   vfs.fsync  : sys_enter_fsync  + sys_exit_fsync（fdatasync 同事件族）
 *
 * 配对键 = tid（syscall tracepoint 的触发线程）；偏移随内核变化 ⇒ 用户态解析
 * tracefs format 后经 offsets map 下发（字段名 "id" 是 syscall 号）。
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

SEC("tracepoint/syscalls/sys_enter_read")
int on_enter_read(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int tid = (unsigned int)read_tid(ctx);
    if (!tid)
        return 0;
    bpf_map_update_elem(&start_ts, &tid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_read")
int on_exit_read(void *ctx) {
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
