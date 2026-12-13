/*
 * sched.runqlat 探针（issue #53，ebpf feature）：
 *   sched_wakeup 记录被唤醒任务时间戳（hash: pid → ktime），
 *   sched_switch 在 next 任务上核时算出运行队列等待延迟并发到 ringbuf，
 *   用户态聚合成直方图（bpf-event/v1：value = p99 估计，完整直方图走 artifact_ref）。
 *
 * 零头文件：只用稳定 UAPI 常量（helper id / map type），避免 -target bpf 下
 * asm/types.h 交叉包含问题。tracepoint 上下文按 TRACE_EVENT ABI 取固定偏移
 * （sched_wakeup / sched_switch 字段布局长期稳定；64 位平台假设，见设计记录）。
 */
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_ANY 0
#define BPF_FUNC_map_lookup_elem 1
#define BPF_FUNC_map_update_elem 2
#define BPF_FUNC_map_delete_elem 3
#define BPF_FUNC_ktime_get_ns 5
#define BPF_FUNC_ringbuf_reserve 131
#define BPF_FUNC_ringbuf_submit 132

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key,
                                   const void *value, unsigned long long flags) =
    (void *)BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_delete_elem;
static unsigned long long (*bpf_ktime_get_ns)(void) =
    (void *)BPF_FUNC_ktime_get_ns;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long long size,
                                    unsigned long long flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, unsigned long long flags) =
    (void *)BPF_FUNC_ringbuf_submit;

/* sched_wakeup 上下文：common(8) + comm[16] + target_pid@24 + prio + success */
struct wakeup_ctx {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
    char comm[16];
    int target_pid;
    int prio;
    int success;
};

/* sched_switch 上下文：common(8) + prev_comm[16] + prev_pid + prev_prio +
 * prev_state(long@32) + next_comm[16] + next_pid@56 + next_prio */
struct switch_ctx {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
    char prev_comm[16];
    int prev_pid;
    int prev_prio;
    long prev_state;
    char next_comm[16];
    int next_pid;
    int next_prio;
};

struct event {
    unsigned long long delta_ns;
    unsigned int pid;
    unsigned int _pad;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} wake_ts SEC(".maps");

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

SEC("tracepoint/sched/sched_wakeup")
int on_wakeup(struct wakeup_ctx *ctx) {
    unsigned int pid = (unsigned int)ctx->target_pid;
    unsigned long long now;

    if (pid == 0)
        return 0;
    now = bpf_ktime_get_ns();
    bpf_map_update_elem(&wake_ts, &pid, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_switch")
int on_switch(struct switch_ctx *ctx) {
    unsigned int pid = (unsigned int)ctx->next_pid;
    unsigned long long now, delta, *tsp, *d;
    unsigned int k = 0;
    struct event *e;

    if (pid == 0)
        return 0;
    tsp = bpf_map_lookup_elem(&wake_ts, &pid);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&wake_ts, &pid);
    if (delta > 60000000000ULL) /* >60s：残留时间戳/异常，丢弃不进直方图 */
        return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->delta_ns = delta;
    e->pid = pid;
    e->_pad = 0;
    __builtin_memcpy(e->comm, ctx->next_comm, 16);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
