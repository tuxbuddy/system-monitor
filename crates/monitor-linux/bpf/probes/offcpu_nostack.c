/*
 * sched.offcpu 无栈降级变体（system-monitor#74）。
 *
 * 内核栈图 / bpf_get_stackid 不可用（CONFIG_STACKTRACE 缺失、
 * sysctl_perf_event_max_stack 过小、验证器拒绝等）时加载本对象：
 * 直方图 / 等待类 / Top-K 照常工作，stackid 恒为 -1，用户态如实标
 * stack_quality=unsupported + 原因——绝不把「没有栈」混成「栈没问题」。
 *
 * 与有栈变体共用同一份源码，仅编译期关掉栈图与聚合路径（对齐 manage-agent
 * 的 SENSOR_NO_STACKS 口径）。
 */
#define SENSOR_NO_STACKS
#include "offcpu.c"
