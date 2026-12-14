/*
 * sched.offcpu 探针（system-monitor#74）：Off-CPU 阻塞时间 + 等待类 + 阻塞栈。
 *
 * 挂载点：sched:sched_switch（经典 tracepoint，无 BTF 依赖；与 runqlat 同一事件）。
 *
 * 语义（与 manage-agent 的 ebpf-sensor offcpu 同口径）：
 *   - prev_state != 0（任务真正让出 CPU 进入睡眠/等待，而非被抢占）记切出时刻；
 *     同任务切回时计算 off-cpu 时长。被抢占（prev_state == 0）不计入 off-cpu
 *     （任务仍可运行）——这正是「锁等待/IO 等待/内存回收等待」与「排队延迟」的
 *     区分线（后者由 sched.runqlat 覆盖）。
 *   - 等待类按 prev_state 位分级（classify_wait / WAIT_*，契约
 *     docs/superpowers/specs/2026-12-15-offcpu-wait-class.json）。诚实边界：
 *     prev_state 层级无法区分「锁等待 vs 磁盘 IO」——二者同为
 *     uninterruptible/killable；direct-reclaim 归因需与 reclaim 探针同窗口对照，
 *     本层绝不臆造具体原因。
 *   - 切出时（此刻 current == prev）bpf_get_stackid 抓 prev 任务的内核阻塞栈；
 *     栈 id 随事件下发，用户态按 (pid, stackid, wait_class) 聚合后符号化。
 *
 * 产出通道：**探针本地记录**（histogram / wait_ns / wait_count / top / stacks），
 * 不产出 bpf-event/v1 事件——bpf-event 契约尚无 offcpu kind，manage-agent 的
 * offcpu 同样只发 offcpu.stats / offcpu.top / offcpu.stacks 本地记录
 * （见其包注释「输出边界」）。要加 kind 必须走两侧契约轮，本探针不越权。
 *
 * 聚合分工：切出配对、等待类累计、丢弃/失败计数在 BPF 侧（percpu，零事件量）；
 * 只有**超阈值**样本才进 ringbuf（默认 10ms，用户态写入 config），直方图、
 * Top-K、阻塞栈聚合与符号化都在用户态（与本仓其它探针一致）。
 *
 * 字段偏移不硬编码：prev_pid / prev_state / next_pid / next_comm 由用户态解析
 * tracefs format 后经 offsets map 下发（见 loader.rs OFFSET_KEYS）。
 * prev_state 按 64 位 long 读取（tracefs 的 `long prev_state`；本仓只支持 64 位内核）。
 *
 * 降级：内核栈图 / bpf_get_stackid 不可用（CONFIG_STACKTRACE 缺失、
 * sysctl_perf_event_max_stack 过小、验证器拒绝等）→ 加载 offcpu_nostack.o
 * （SENSOR_NO_STACKS 变体），直方图 / 等待类 / Top-K 照常，stackid 恒为 -1，
 * 用户态如实标 stack_quality=unsupported + 原因，绝不伪造栈内容。
 */
#include "common.h"

/* common.h 只带各探针共用的 map 类型 / helper，这里补 offcpu 独有的两个：
 * percpu 计数器（等待类累计）与内核栈图。 */
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_FUNC_get_stackid 27
#define BPF_MAP_TYPE_STACK_TRACE 7

#ifndef SENSOR_NO_STACKS
/* bpf_get_stackid(ctx, map, flags)：抓 current（此刻 == 切出任务）的内核栈，
 * 返回栈图 id（<0 = 失败，如栈过深 / 图满）。 */
static long (*bpf_get_stackid)(void *ctx, void *map, unsigned long long flags) =
    (void *)BPF_FUNC_get_stackid;
#endif

/* offsets map 键（与 loader.rs 的 OFFSET_KEYS 一致；0 = 该字段不存在） */
#define OFF_PREV_PID 10
#define OFF_PREV_STATE 11
#define OFF_NEXT_PID 12
#define OFF_NEXT_COMM 13

/* 等待类：与用户态 wait_class 契约（monitor_core::waitclass）严格一一对应，
 * 索引 0 保留为未分类。 */
#define WAIT_UNCLASSIFIED 0
#define WAIT_INTERRUPTIBLE 1   /* TASK_INTERRUPTIBLE：可中断睡眠（超时/可中断锁） */
#define WAIT_UNINTERRUPTIBLE 2 /* TASK_UNINTERRUPTIBLE：不可中断（磁盘 IO 或内核锁，此层不可分） */
#define WAIT_KILLABLE 3        /* TASK_KILLABLE = WAKEKILL|UNINTERRUPTIBLE */
#define WAIT_FROZEN 4          /* TASK_FROZEN（cgroup 冻结） */
#define WAIT_STOPPED 5         /* STOPPED / TRACED / PARKED */
#define WAIT_OTHER 6           /* 其余状态（退出态等） */
/* WAIT_SLOTS 是等待类计数的物理桶数（2 的幂）。掩码索引 cls&(WAIT_SLOTS-1)
 * 对任何重载路径都恒有界（umax=7 < 8）；classify_wait 只产出 0..6，第 8 桶
 * 结构性恒为 0（用户态只读前 7 桶）。分支式窄化在老验证器上会被「先溢出后
 * 窄化」击穿，故这里一律用掩码。 */
#define WAIT_SLOTS 8

/* 任务状态位（与现代内核 include/linux/sched.h 一致；老内核无 TASK_FROZEN 位时
 * 该位不置位，分级自然落到 uninterruptible，如实即可）。 */
#define SENSOR_TASK_INTERRUPTIBLE 0x0001
#define SENSOR_TASK_UNINTERRUPTIBLE 0x0002
#define SENSOR_TASK_STOPPED       0x0004
#define SENSOR_TASK_TRACED        0x0008
#define SENSOR_TASK_PARKED        0x0040
#define SENSOR_TASK_WAKEKILL      0x0100
#define SENSOR_TASK_FROZEN        0x8000

/* 内核栈深度与栈图条目（value_size/8 不得超 sysctl_perf_event_max_stack，
 * 内核默认 127；超限时栈图创建失败 → 用户态降级为无栈变体）。 */
#define SENSOR_STACK_DEPTH 127
#define SENSOR_STACK_ENTRIES 1024

/* 单事件上限：超过视为异常（残留时间戳 / 时钟问题），不进直方图。 */
#define OFFCPU_MAX_DELTA_NS 60000000000ULL
#define OFFCPU_DEFAULT_THRESHOLD_NS 10000000ULL

/* classify_wait 按 prev_state 位给出等待类（与契约 classify_order 同顺序）。
 * 只在 prev_state != 0 时被调用（prev_state == 0 = 被抢占，不计入 off-cpu）。 */
static unsigned int classify_wait(long long state) {
    if (state & SENSOR_TASK_FROZEN)
        return WAIT_FROZEN;
    if (state & SENSOR_TASK_INTERRUPTIBLE)
        return WAIT_INTERRUPTIBLE;
    if (state & SENSOR_TASK_UNINTERRUPTIBLE)
        return (state & SENSOR_TASK_WAKEKILL) ? WAIT_KILLABLE : WAIT_UNINTERRUPTIBLE;
    if (state & (SENSOR_TASK_STOPPED | SENSOR_TASK_TRACED | SENSOR_TASK_PARKED))
        return WAIT_STOPPED;
    return WAIT_OTHER;
}

/* pid → 切出快照（配对后整项删除；孤儿由用户态收窗清扫）。 */
struct offcpu_start {
    unsigned long long ts;
    long long stackid;          /* 切出时的内核栈 id；<0 = 未启用/抓取失败 */
    unsigned long long cgroup_id; /* 切出时 prev 任务的 cgroup（此刻 current == prev） */
    unsigned int wait_class;    /* WAIT_* */
    unsigned int _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned int);
    __type(value, struct offcpu_start);
} start SEC(".maps");

#ifndef SENSOR_NO_STACKS
/* 内核栈图：key = stackid，value = 地址序列（ips[0] = 最内层帧）。 */
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, SENSOR_STACK_ENTRIES);
    __type(key, unsigned int);
    __type(value, unsigned long long[SENSOR_STACK_DEPTH]);
} stacks SEC(".maps");
#endif /* !SENSOR_NO_STACKS */

/* 超阈值样本事件（48B）：value/pid/wait_class/comm/cgroup_id/stackid。
 * 只有超阈值样本进 ringbuf，配对与等待类累计在 BPF 侧 percpu 计数器完成。 */
struct offcpu_ev {
    unsigned long long value; /* off-cpu 纳秒（≥ 阈值） */
    unsigned int pid;         /* 被阻塞任务 pid（切回者） */
    unsigned int wait_class;  /* WAIT_* */
    char comm[16];
    unsigned long long cgroup_id;
    long long stackid;        /* <0 = 未启用/抓取失败 */
};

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

/* 配置：key0 = off-cpu 计入阈值（纳秒），用户态加载后写入。 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, unsigned int);
    __type(value, unsigned long long);
} config SEC(".maps");

/* 配对与等待类计数（percpu，读取时跨 CPU 求和）。 */
struct offcpu_counters {
    unsigned long long switch_out;   /* 真切出（非抢占）次数 */
    unsigned long long switch_in;    /* 切入次数 */
    unsigned long long in_no_start;  /* 切入无配对切出 */
    unsigned long long start_full;   /* start map 满导致丢失的切出 */
    unsigned long long counted;      /* 超阈值计入的次数（权威计数） */
    unsigned long long preempt;      /* 被抢占（不计 off-cpu）次数 */
    unsigned long long stack_ok;     /* 切出时内核栈抓取成功次数 */
    unsigned long long stack_err;    /* bpf_get_stackid 返回负值次数 */
    unsigned long long stale_drop;   /* 时长 >60s 的异常配对被剔除次数 */
    unsigned long long wait_ns[WAIT_SLOTS];  /* 按等待类的 off-cpu 纳秒（全部配对样本） */
    unsigned long long wait_cnt[WAIT_SLOTS]; /* 按等待类的配对样本数 */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, unsigned int);
    __type(value, struct offcpu_counters);
} counters SEC(".maps");

SEC("tracepoint/sched/sched_switch")
int on_switch(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned int prev = 0, next = 0;
    long long prev_state = 0;
    unsigned int *o_prev = offset_of(OFF_PREV_PID);
    unsigned int *o_state = offset_of(OFF_PREV_STATE);
    unsigned int *o_next = offset_of(OFF_NEXT_PID);
    unsigned int *o_comm = offset_of(OFF_NEXT_COMM);
    unsigned int k = 0;
    struct offcpu_counters *c;
    struct offcpu_ev *e;
    unsigned long long *d;
    struct offcpu_start st;
    /* 局部变量**不得**叫 start：map 变量名也是 start，遮蔽后 &start 会取到
     * 栈地址而不是 map 指针（验证器报 R1 type=fp expected=map_ptr）。 */
    struct offcpu_start *snap;
    unsigned long long delta, cg;
    unsigned int cls;
    long long sid;
    char comm[16];

    if (!o_prev || !*o_prev || !o_state || !*o_state || !o_next || !*o_next ||
        !o_comm || !*o_comm)
        return 0;
    if (bpf_probe_read_kernel(&prev, sizeof(prev), (void *)ctx + *o_prev))
        return 0;
    if (bpf_probe_read_kernel(&prev_state, sizeof(prev_state), (void *)ctx + *o_state))
        return 0;
    if (bpf_probe_read_kernel(&next, sizeof(next), (void *)ctx + *o_next))
        return 0;

    c = bpf_map_lookup_elem(&counters, &k);

    /* 切出：真切出（prev_state != 0）才记时刻并抓内核阻塞栈；被抢占仅计数。
     * 此刻 current == prev，bpf_get_stackid 抓到的正是切出任务的内核栈。 */
    if (prev && prev != next) {
        if (prev_state == 0) {
            if (c)
                c->preempt++;
        } else {
            if (c)
                c->switch_out++;
            __builtin_memset(&st, 0, sizeof(st));
            st.ts = now;
            st.wait_class = classify_wait(prev_state);
            st.stackid = -1;
            st.cgroup_id = bpf_get_current_cgroup_id();
#ifndef SENSOR_NO_STACKS
            {
                long id = bpf_get_stackid(ctx, &stacks, 0);
                if (id < 0) {
                    if (c)
                        c->stack_err++;
                } else {
                    st.stackid = id;
                    if (c)
                        c->stack_ok++;
                }
            }
#endif
            if (bpf_map_update_elem(&start, &prev, &st, BPF_ANY) != 0 && c)
                c->start_full++;
        }
    }

    /* 切入：与切出配对计算 off-cpu 时长。 */
    if (!next)
        return 0;
    if (c)
        c->switch_in++;
    snap = bpf_map_lookup_elem(&start, &next);
    if (!snap || snap->ts == 0) {
        if (c)
            c->in_no_start++;
        return 0;
    }
    /* 先把需要的字段拷到栈上，再删项（map value 指针删除后不可再读）。 */
    delta = now - snap->ts;
    cls = snap->wait_class;
    sid = snap->stackid;
    cg = snap->cgroup_id;
    bpf_map_delete_elem(&start, &next);

    if (delta > OFFCPU_MAX_DELTA_NS) {
        /* 残留切出（孤儿/时钟异常）：不进任何聚合，如实计数。 */
        if (c)
            c->stale_drop++;
        return 0;
    }

    /* 掩码索引（而非分支窄化）：见 WAIT_SLOTS 注释。全部配对样本都计入
     * 等待类累计（含低于阈值的快速切换），与 manage-agent 口径一致。 */
    if (c) {
        unsigned int wi = cls & (WAIT_SLOTS - 1);
        c->wait_ns[wi] += delta;
        c->wait_cnt[wi]++;
    }

    /* 阈值以下的快速切换零事件量：不进 ringbuf、不进直方图/Top-K/栈聚合。 */
    {
        unsigned int k0 = 0;
        unsigned long long *th = bpf_map_lookup_elem(&config, &k0);
        unsigned long long limit = th ? *th : OFFCPU_DEFAULT_THRESHOLD_NS;
        if (delta < limit)
            return 0;
    }
    if (c)
        c->counted++;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = delta;
    e->pid = next;
    e->wait_class = cls;
    e->cgroup_id = cg;
    e->stackid = sid;
    /* 任务名先读到栈上再拷入事件（probe_read 目标用栈指针，验证器最稳）。 */
    if (bpf_probe_read_kernel(comm, sizeof(comm), (void *)ctx + *o_comm))
        __builtin_memset(comm, 0, sizeof(comm));
    __builtin_memcpy(e->comm, comm, sizeof(comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
