package bpfschema

// Off-CPU 等待类分级契约（system-monitor#74，与 manage-agent 的 offcpu 对齐）。
//
// 单一真相：docs/superpowers/specs/2026-12-15-offcpu-wait-class.json
// （命名表、prev_state 位、判定顺序、两仓共用 cases）。Rust 侧实现在
// crates/monitor-core/src/waitclass.rs，两侧跑同一份 cases（见 waitclass_test.go）；
// manage-agent 侧权威实现是 plugins/ebpf-sensor/internal/probes/offcpu
// （BPF classify_wait / 用户态 waitClassNames / TestWaitClassName）。
//
// 诚实边界：等待类只回答「任务以哪种可中断性睡眠」。prev_state 层级无法区分
// 锁等待与磁盘 IO（同为 uninterruptible/killable），也不识别具体锁；本层绝不
// 臆造等待原因。

// WaitClassCount 是等待类数量（索引 0 = 未分类）。
const WaitClassCount = 7

// WaitClassNames 与 BPF 侧 WAIT_* 常量严格一一对应（契约 classes 段）。
var WaitClassNames = [WaitClassCount]string{
	"unclassified",
	"interruptible",
	"uninterruptible",
	"killable",
	"frozen",
	"stopped",
	"other",
}

// 任务状态位（与 manage-agent 的 SENSOR_TASK_* 一致，源自现代内核 sched.h）。
const (
	taskInterruptible   int64 = 0x0001
	taskUninterruptible int64 = 0x0002
	taskStopped         int64 = 0x0004
	taskTraced          int64 = 0x0008
	taskParked          int64 = 0x0040
	taskWakekill        int64 = 0x0100
	taskFrozen          int64 = 0x8000
)

// WaitClassName 返回等待类的稳定名称（越界回退 unclassified，不臆造）。
func WaitClassName(id uint32) string {
	if int(id) >= len(WaitClassNames) {
		return WaitClassNames[0]
	}
	return WaitClassNames[id]
}

// ClassifyWait 按 prev_state 位分级（与 manage-agent offcpu_kern.c 的
// classify_wait 同口径：frozen → interruptible → uninterruptible/killable →
// stopped → other）。只在 prev_state != 0 时被调用，见 OffcpuWaitClass。
func ClassifyWait(state int64) uint32 {
	switch {
	case state&taskFrozen != 0:
		return 4
	case state&taskInterruptible != 0:
		return 1
	case state&taskUninterruptible != 0:
		if state&taskWakekill != 0 {
			return 3
		}
		return 2
	case state&(taskStopped|taskTraced|taskParked) != 0:
		return 5
	default:
		return 6
	}
}

// OffcpuWaitClass 返回切出样本的等待类；ok=false 表示 prev_state == 0
// （被抢占，任务仍可运行，不计入 off-cpu，排队延迟归 sched.runqlat）。
func OffcpuWaitClass(state int64) (uint32, bool) {
	if state == 0 {
		return 0, false
	}
	return ClassifyWait(state), true
}
