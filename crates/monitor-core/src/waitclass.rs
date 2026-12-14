//! Off-CPU 等待类分级契约（system-monitor#74，与 manage-agent 的 offcpu 对齐）。
//!
//! 单一真相分两层：
//! - 机器可读契约：`docs/superpowers/specs/2026-12-15-offcpu-wait-class.json`
//!   （命名表、prev_state 位、判定顺序、两仓共用的 cases）；
//! - 本模块：Rust 侧实现（可执行、可单测），与 manage-agent 的
//!   `plugins/ebpf-sensor/internal/probes/offcpu` 逐行同口径
//!   （BPF 侧 `classify_wait` / 用户态 `waitClassNames`，其 `TestWaitClassName`
//!   为同口径单测）。Go 参考实现在 `interop/bpf-schema-go/waitclass.go`。
//!
//! 诚实边界：等待类只回答「任务以哪种可中断性睡眠」。`prev_state` 层级
//! **无法区分锁等待与磁盘 IO**（同为 uninterruptible/killable），也不识别具体锁；
//! direct-reclaim 归因需与 reclaim 探针同窗口对照。本层绝不臆造等待原因。
//!
//! 边界：本模块只做分级与命名，不加载 BPF、不采集内核数据。

/// 等待类数量（索引 0 = 未分类；必须与契约 `classes` 段一致）。
pub const WAIT_CLASS_COUNT: usize = 7;

/// 等待类稳定名称，与 BPF 侧 `WAIT_*` 常量严格一一对应。
pub const WAIT_CLASS_NAMES: [&str; WAIT_CLASS_COUNT] = [
    "unclassified",
    "interruptible",
    "uninterruptible",
    "killable",
    "frozen",
    "stopped",
    "other",
];

/// 未分类回退 id（越界一律回退到这里，不臆造）。
pub const WAIT_UNCLASSIFIED: u32 = 0;

/// 任务状态位（与 manage-agent 的 `SENSOR_TASK_*` 一致，源自现代内核 sched.h；
/// 老内核无 `TASK_FROZEN` 位时该位不置位，分级自然落到 uninterruptible，如实即可）。
const TASK_INTERRUPTIBLE: i64 = 0x0001;
const TASK_UNINTERRUPTIBLE: i64 = 0x0002;
const TASK_STOPPED: i64 = 0x0004;
const TASK_TRACED: i64 = 0x0008;
const TASK_PARKED: i64 = 0x0040;
const TASK_WAKEKILL: i64 = 0x0100;
const TASK_FROZEN: i64 = 0x8000;

/// 等待类 id → 稳定名称（越界回退 `unclassified`，不臆造）。
pub fn wait_class_name(id: u32) -> &'static str {
    WAIT_CLASS_NAMES
        .get(id as usize)
        .copied()
        .unwrap_or(WAIT_CLASS_NAMES[WAIT_UNCLASSIFIED as usize])
}

/// 按 `prev_state` 位分级（与 manage-agent `offcpu_kern.c` 的 `classify_wait`
/// 逐行同口径：判定顺序 frozen → interruptible → uninterruptible/killable →
/// stopped → other）。
///
/// 该函数只在 `prev_state != 0` 时被调用；`prev_state == 0` 是被抢占，
/// 见 [`offcpu_wait_class`]。
pub fn classify_wait(state: i64) -> u32 {
    if state & TASK_FROZEN != 0 {
        return 4;
    }
    if state & TASK_INTERRUPTIBLE != 0 {
        return 1;
    }
    if state & TASK_UNINTERRUPTIBLE != 0 {
        return if state & TASK_WAKEKILL != 0 { 3 } else { 2 };
    }
    if state & (TASK_STOPPED | TASK_TRACED | TASK_PARKED) != 0 {
        return 5;
    }
    6
}

/// 切出样本的等待类；`None` = `prev_state == 0`（被抢占，任务仍可运行，
/// **不计入 off-cpu**，排队延迟归 `sched.runqlat`）。
pub fn offcpu_wait_class(state: i64) -> Option<u32> {
    if state == 0 {
        None
    } else {
        Some(classify_wait(state))
    }
}

/// 切出样本的等待类名称；`None` = 被抢占不计入。
pub fn offcpu_wait_class_name(state: i64) -> Option<&'static str> {
    offcpu_wait_class(state).map(wait_class_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn contract() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/superpowers/specs/2026-12-15-offcpu-wait-class.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读取等待类契约 {} 失败：{e}", path.display()));
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("契约不是合法 JSON：{e}"))
    }

    #[test]
    fn contract_file_declares_same_classes_as_rust_table() {
        let c = contract();
        assert_eq!(c["schema"].as_str(), Some("offcpu-wait-class/v1"));
        let classes = c["classes"].as_array().expect("classes 必须是数组");
        assert_eq!(classes.len(), WAIT_CLASS_COUNT, "等待类数量漂移");
        for (i, cls) in classes.iter().enumerate() {
            assert_eq!(cls["id"].as_u64(), Some(i as u64), "第 {i} 个 id 不一致");
            assert_eq!(
                cls["name"].as_str(),
                Some(WAIT_CLASS_NAMES[i]),
                "第 {i} 个名称与实现不一致"
            );
        }
    }

    #[test]
    fn contract_cases_match_implementation() {
        let c = contract();
        for case in c["cases"].as_array().expect("cases 必须是数组") {
            let name = case["name"].as_str().expect("case 要有 name");
            let state = case["prev_state"].as_i64().expect("case 要有 prev_state");
            let got = offcpu_wait_class(state);
            if case["counted"].as_bool() == Some(false) {
                assert_eq!(got, None, "{name}：prev_state={state} 应判为被抢占不计入");
                continue;
            }
            let want = case["class_id"].as_u64().expect("计入的 case 要有 class_id") as u32;
            assert_eq!(got, Some(want), "{name}：prev_state={state} 分级不一致");
            assert_eq!(
                offcpu_wait_class_name(state),
                Some(wait_class_name(want)),
                "{name}：名称口径不一致"
            );
        }
    }

    #[test]
    fn contract_name_cases_cover_out_of_range_fallback() {
        let c = contract();
        for case in c["name_cases"].as_array().expect("name_cases 必须是数组") {
            let id = case["id"].as_u64().expect("name_case 要有 id") as u32;
            let want = case["name"].as_str().expect("name_case 要有 name");
            assert_eq!(wait_class_name(id), want, "id={id} 名称回退口径不一致");
        }
    }

    #[test]
    fn classify_order_matches_reference() {
        // 判定顺序：frozen > interruptible > uninterruptible/killable > stopped > other
        assert_eq!(classify_wait(0x8000 | 0x0001), 4, "frozen 优先于 interruptible");
        assert_eq!(classify_wait(0x0001 | 0x0002), 1, "interruptible 优先于 uninterruptible");
        assert_eq!(classify_wait(0x0100 | 0x0002), 3, "UNINT|WAKEKILL = killable");
        assert_eq!(classify_wait(0x0002), 2);
        assert_eq!(classify_wait(0x0004 | 0x0008 | 0x0040), 5);
        assert_eq!(classify_wait(0x0010), 6, "退出态等其余状态归 other");
        // 被抢占不计入（分级函数本身对 0 返回 other，但入口规则不调用它）
        assert_eq!(offcpu_wait_class(0), None);
        assert_eq!(offcpu_wait_class_name(0), None);
    }

    #[test]
    fn names_table_is_stable_contract() {
        assert_eq!(
            WAIT_CLASS_NAMES,
            [
                "unclassified",
                "interruptible",
                "uninterruptible",
                "killable",
                "frozen",
                "stopped",
                "other"
            ],
            "等待类名称表是跨仓契约，改动必须走契约文件轮"
        );
        assert_eq!(wait_class_name(0), "unclassified");
        assert_eq!(wait_class_name(99), "unclassified", "越界必须回退不臆造");
    }
}
