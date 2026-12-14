/* 共享定义：所有探针 C 模块共用（零系统头文件，见设计档 §2）。
 * 只用稳定 UAPI 常量：避免 -target bpf 下 linux/bpf.h → asm/types.h 交叉失败。
 *
 * 字段偏移**不硬编码**：tracepoint 布局随内核版本变化（实测 7.0.14：
 * block_rq_issue 无 rq 字段、dev 是 u32@8、oom_mark_init 已改名 mark_victim），
 * 偏移由用户态从 tracefs format 解析后写入 offsets map，C 侧按偏移读取。 */
#ifndef SM_COMMON_H
#define SM_COMMON_H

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
#define BPF_FUNC_get_current_comm 16
#define BPF_FUNC_probe_read_kernel 113
/* 5.7+：当前任务所属 cgroup id（= cgroup 目录 inode）⇒ 事件可归因到容器 */
#define BPF_FUNC_get_current_cgroup_id 80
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
static long (*bpf_get_current_comm)(void *buf, unsigned int size) =
    (void *)BPF_FUNC_get_current_comm;
static void *(*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) =
    (void *)BPF_FUNC_probe_read_kernel;
static unsigned long long (*bpf_get_current_cgroup_id)(void) =
    (void *)BPF_FUNC_get_current_cgroup_id;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long long size,
                                    unsigned long long flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, unsigned long flags) =
    (void *)BPF_FUNC_ringbuf_submit;

/* 运行时下发的字段偏移（用户态从 tracefs format 解析后写入）：
 * 0=rq 1=dev 2=error 3=pid 4=sector 5=nr_sector 6=common_pid 7=reason
 * 8=irq（irq:* 事件） 9=vec（irq:softirq_* 事件）
 * 10=prev_pid 11=prev_state 12=next_pid 13=next_comm（sched:sched_switch，
 *    offcpu 探针按偏移读，见 probes/offcpu.c）；
 * 0 表示该字段不存在。
 * 注意：tracepoint 的「触发者 pid」字段名各事件不同（sched_waking 是 pid，
 * vmscan 回收事件只有 common_pid）⇒ 分开两个键。 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, unsigned int);
    __type(value, unsigned int);
} offsets SEC(".maps");

static unsigned int *offset_of(unsigned int key) {
    return bpf_map_lookup_elem(&offsets, &key);
}

/* 用户态统一事件结构（40B）：
 *   value     : 延迟类 = 纳秒；计数类 = 增量计数
 *   pid/dev   : 按 kind 语义填充（dev=0 表示不适用）
 *   comm      : 任务名（top-N 聚合键的一部分）
 *   cgroup_id : 当前任务所属 cgroup id（= cgroup 目录 inode）⇒ 归因到容器；
 *                内核 <5.7 或 helper 不可用时为 0（上层忽略该维度） */
struct sm_ev {
    unsigned long long value;
    unsigned int pid;
    unsigned int dev;
    char comm[16];
    unsigned long long cgroup_id;
};

#endif /* SM_COMMON_H */
