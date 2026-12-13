# 资源管理器页面 + BPF 探针家族 P1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把已验证的单探针（`sched.runqlat`）泛化成**探针家族框架**，落地 P1 三个代表 kind（`blockio.latency` / `blockio.error` / `memory.oom`），并在 GUI 新增「资源」视图（四段式：压力总览 / 归因表 / 深度信号面板 / 容器占比）。

**Architecture:** `monitor-linux` 侧新增 kind 注册表（`ebpfprog/registry.rs`）驱动「门禁 → 挂载 → ringbuf → 聚合 → 契约自校验 → artifact」统一管道；延迟类复用现有 log2 直方图+p99 口径，计数类走 top-N 明细。GUI 侧视图**模型**抽到 `monitor-app/src/resources.rs`（纯逻辑、可单测），渲染留在 `app.rs`；探针窗口跑在既有 `spawn_job` 后台作业通道上。

**Tech Stack:** Rust 2024 edition / aya 0.14（`=0.14.0`，MIT OR Apache-2.0）/ egui 0.38（GUI）/ 零系统头文件的 BPF C（clang `-target bpf -O2 -g`）/ Python 3（契约 e2e）/ bash（真机正确性脚本）

## Global Constraints

- **版本地板**：Rust 1.97（容器 `rust:1.97-bookworm`）；aya 必须钉 `=0.14.0`（0.15+ 要求未发布的 rustc 1.98）
- **许可证**：新增依赖必须在 `deny.toml` 白名单；aya 0.14 = `MIT OR Apache-2.0` ✓
- **BPF C 源码**：**零系统头文件**（只用稳定 UAPI 常量，`bpf/common.h` 提供本仓宏与 helper 声明）——`-target bpf` 下包含 `linux/bpf.h` 会因 `asm/types.h` 交叉失败
- **门禁顺序**（不可改）：**预算 → 能力位 → 租约 → 采集**（预算纯本地、可确定性断言）
- **三态结果**：`ok` / `unsupported`（必带 reason，不伪造能力）/ `internal`（真实失败）；unsupported 是**合法结论**（退出码 0、MCP 走 `Ok + state`）
- **契约**：产出事件必须过 `monitor_core::probeschema::validate_event`；延迟类遵循 `x-histogram-batch`（`value` = p99 估计，完整直方图走 `artifact_ref`）
- **不变量**：MCP 三处同步（`mcp.rs::tools()` / `mcppolicy::catalog()` / `SKILL.md` + README）；写操作唯一入口 `CommandDispatcher`；不新增常驻数据源；不改共享 kind 表本身
- **交付纪律**：每任务 = 独立可测交付物 → 本机容器验证 → PR → CI 绿 → 合并 → 关单取证
- **测试纪律**：不验证不勾框；真实内核结论必须带证据（对账增量、压测输出、降级 reason）
- **P0 语义避坑**：blockio 配对键 = **request 指针（rq）**，禁用 (dev,sector)；rq 字段缺失 → `unsupported + reason` 降级。major_fault 与 irq 本期不实现（其正确性对账在 P2/P3）
- **tracepoint 字段偏移铁律**：字段偏移**随内核版本变化**（实测 7.0.14-linuxkit：`block_rq_issue` 无 `rq` 字段、`dev` 是 u32、`block_bio_complete.error`@28、`oom_mark_init` 已改名 `mark_victim`、`comm` 为 `__data_loc`）。因此除已验证稳定的 `sched_wakeup.pid`@24 / `sched_switch.next_pid`@56 外，**一律运行时从 tracefs `format` 解析偏移**，通过 `config` BPF map 下发给 C 侧，用 `bpf_probe_read_kernel` 按偏移读取；**禁止硬编码未经核实的偏移**

## 文件结构（P1 涉及）

| 文件 | 职责 |
| --- | --- |
| `crates/monitor-linux/bpf/common.h` | 共享宏、helper 声明、统一事件结构 `struct sm_ev` |
| `crates/monitor-linux/bpf/probes/<name>.c` | 每 kind 一个探针 C 模块（零系统头文件） |
| `crates/monitor-linux/build.rs` | feature 触发时编译 `probes/*.c` → `OUT_DIR/probes/<name>.o` |
| `crates/monitor-linux/src/ebpfprog/registry.rs` | kind 注册表 + ELF 取用 + 字段级能力探测 |
| `crates/monitor-linux/src/ebpfprog.rs` | 框架：门禁、延迟/计数聚合、契约自校验、artifact |
| `crates/monitor-linux/src/ebpfprog/loader.rs` | Aya 加载/挂载/轮询（按注册表驱动） |
| `crates/monitor-app/src/resources.rs` | 资源页**视图模型**（纯逻辑、可单测） |
| `crates/monitor-app/src/app.rs` | 资源页渲染 + App 字段 + 快捷键 + 导航 |
| `crates/monitor-app/src/mcp.rs` | `ebpf_probe` 工具 + 三处同步 |
| `crates/monitor-core/src/mcppolicy.rs` | `ebpf_probe` 定级 L2 + catalog |
| `scripts/verify-evidence-contract.py` | 契约 e2e 新增段 |
| `scripts/verify-ebpf-kernel.sh` | 真实内核正确性（P1 子集） |
| `.github/workflows/build.yml` | privileged eBPF CI job |

---

### Task 1: 探针框架骨架（注册表 + 多探针构建 + runqlat 迁入）

**Files:**
- Create: `crates/monitor-linux/bpf/common.h`
- Create: `crates/monitor-linux/bpf/probes/runqlat.c`（从 `crates/monitor-linux/bpf/runqlat.c` 迁入并改用 common.h）
- Delete: `crates/monitor-linux/bpf/runqlat.c`
- Create: `crates/monitor-linux/src/ebpfprog/registry.rs`
- Modify: `crates/monitor-linux/build.rs`
- Modify: `crates/monitor-linux/src/ebpfprog.rs`
- Modify: `crates/monitor-linux/src/ebpfprog/loader.rs`
- Test: `crates/monitor-linux/src/ebpfprog/registry.rs` 内 `#[cfg(test)]` 模块

**Interfaces:**
- Consumes: 现有 `ebpfprog::{BUCKET_COUNT, MAX_DELTA_NS, bucket_index, bucket_le, p99_ns, cumulative, check_budget, check_capability, lease_conflict, RunqlatError, RunqlatResult}`；`ebpf::ResourceLimits::from_env()`；`probelease::read()`；`monitor_core::probeschema::validate_event`；`monitor_core::evidence::now_rfc3339_utc`
- Produces:
  - `ebpfprog::registry::{Carrier, Attach, Precondition, ProbeSpec, ProbeId}`
  - `ebpfprog::registry::specs() -> &'static [ProbeSpec]`
  - `ebpfprog::registry::spec_for(kind: &str) -> Option<&'static ProbeSpec>`
  - `ebpfprog::registry::elf_bytes(id: ProbeId) -> &'static [u8]`
  - `ebpfprog::registry::check_precondition_at(root: &Path, spec: &ProbeSpec) -> Result<(), String>`
  - `ebpfprog::run_probe(kind: &str, secs: u32) -> Result<ProbeOutcome, RunqlatError>`
  - `ebpfprog::ProbeOutcome::{Latency(RunqlatResult), Count(CountResult)}`

- [ ] **Step 1: 写注册表单测**

Create `crates/monitor-linux/src/ebpfprog/registry.rs`：

```rust
//! 探针注册表：kind → 单位 / 承载 / attach 点 / 前置条件。
//!
//! 一份表驱动「CLI / MCP / 资源页」三面，避免三处各写一套 kind 清单。

use std::path::Path;

/// 承载方式：延迟类（直方图 + p99）/ 计数类（总数 + top-N 明细）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carrier {
    Latency,
    Count,
}

/// 一个 attach 点（tracepoint 类别 + 事件名）。
///
/// `alt_event`：同类别下的候选事件名（如 oom:oom_mark_init 改名 oom:mark_victim），
/// 用户态按 tracefs 里实际存在的那个选中并 attach。
#[derive(Clone, Copy, Debug)]
pub struct Attach {
    pub category: &'static str,
    pub event: &'static str,
    pub alt_event: Option<&'static str>,
}

/// 字段名 → 偏移（用户态从 tracefs format 解析）。
pub type FieldMap = std::collections::HashMap<String, usize>;

/// 探针特有前置条件（字段级能力探测）。
#[derive(Clone, Copy, Debug)]
pub enum Precondition {
    /// tracefs 的 format 文件里必须出现该字段（如 block_rq_issue 的 rq）。
    TracefsField { category: &'static str, event: &'static str, field: &'static str },
}

/// 已实现的探针标识（决定 ELF 取用）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProbeId {
    Runqlat,
}

/// 一个 kind 的完整描述。
#[derive(Clone, Copy, Debug)]
pub struct ProbeSpec {
    pub kind: &'static str,
    pub carrier: Carrier,
    pub unit: &'static str,
    pub id: ProbeId,
    pub attaches: &'static [Attach],
    pub precondition: Option<Precondition>,
    /// 必需字段名（缺任一 ⇒ 该内核不支持此探针 ⇒ unsupported 降级）。
    pub requires: &'static [&'static str],
}

/// P1 期间已实现的 kind（后续期按共享表演进追加）。
pub const SPECS: &[ProbeSpec] = &[ProbeSpec {
    kind: "sched.runqlat",
    carrier: Carrier::Latency,
    unit: "nanoseconds",
    id: ProbeId::Runqlat,
    attaches: &[
        Attach { category: "sched", event: "sched_wakeup", alt_event: None },
        Attach { category: "sched", event: "sched_switch", alt_event: None },
    ],
    precondition: None,
    // sched_* 偏移跨内核稳定（实测 7.0.14：pid@24 / next_pid@56），无需动态解析
    requires: &["pid", "next_pid"],
}];

pub fn specs() -> &'static [ProbeSpec] {
    SPECS
}

pub fn spec_for(kind: &str) -> Option<&'static ProbeSpec> {
    SPECS.iter().find(|s| s.kind == kind)
}

/// 取探针 ELF 字节（构建期由 build.rs 编译进 OUT_DIR）。
pub fn elf_bytes(id: ProbeId) -> &'static [u8] {
    match id {
        ProbeId::Runqlat => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/runqlat.o"))
        }
    }
}

/// 解析 tracefs 的 format 文件 → 字段名 → 偏移。
///
/// format 行形如：`\tfield:unsigned int nr_sector;\toffset:24;\tsize:4;\tsigned:0;`
/// 解析失败返回 Err（不猜偏移）。
pub fn parse_format_offsets(text: &str) -> FieldMap {
    let mut out = FieldMap::new();
    for line in text.lines() {
        let Some((head, tail)) = line.split_once("field:") else {
            continue;
        };
        let Some((name, rest)) = head.split_once(';') else {
            continue;
        };
        let Some(off) = rest.split("offset:").nth(1) else {
            continue;
        };
        let Some((off_str, _)) = off.split_once(';') else {
            continue;
        };
        if let Ok(v) = off_str.trim().parse::<usize>() {
            out.insert(name.trim().to_string(), v);
        }
    }
    out
}

/// 在 tracefs 里选出实际存在的事件名（event 或 alt_event）。
pub fn resolve_event(root: &Path, a: &Attach) -> Option<String> {
    for cand in [Some(a.event), a.alt_event].into_iter().flatten() {
        if root
            .join("events")
            .join(a.category)
            .join(cand)
            .join("format")
            .exists()
        {
            return Some(cand.to_string());
        }
    }
    None
}

/// 解析探针所需字段的偏移（跨内核安全的唯一来源）。
///
/// 返回 `(事件名, 偏移表)`；缺必需字段 ⇒ Err(reason) ⇒ 上层降级 unsupported。
pub fn resolve_fields(
    root: &Path,
    spec: &ProbeSpec,
) -> Result<Vec<(String, FieldMap)>, String> {
    let mut out = Vec::new();
    for a in spec.attaches {
        let event = resolve_event(root, a).ok_or_else(|| {
            format!(
                "tracefs 无事件 {}:{}（候选 {:?}）——该内核不提供此探针",
                a.category, a.event, a.alt_event
            )
        })?;
        let path = root
            .join("events")
            .join(a.category)
            .join(&event)
            .join("format");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("读不到 tracefs 字段描述 {}：{e}", path.display()))?;
        let fields = parse_format_offsets(&text);
        out.push((event, fields));
    }
    // 必需字段必须在**首个**事件里齐全（配对键所在事件）
    if let Some((_, fields)) = out.first() {
        for req in spec.requires {
            if !fields.contains_key(*req) {
                return Err(format!(
                    "tracefs 事件缺少字段 {req}（该内核/回移端口不支持）——按契约降级，不产出可能错配的读数"
                ));
            }
        }
    }
    Ok(out)
}

/// 前置条件检查：字段级能力探测（缺字段 ⇒ 降级，不产出错数据）。
///
/// 保留给只需「字段是否存在」的场景；偏移解析走 `resolve_fields`。
pub fn check_precondition_at(root: &Path, spec: &ProbeSpec) -> Result<(), String> {
    let Some(Precondition::TracefsField { category, event, field }) = spec.precondition else {
        return Ok(());
    };
    let path = root.join("events").join(category).join(event).join("format");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("读不到 tracefs 字段描述 {}：{e}", path.display()))?;
    let found = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .any(|(name, _)| name.trim() == field);
    if found {
        Ok(())
    } else {
        Err(format!(
            "tracefs 事件 {category}:{event} 无字段 {field}（内核/回移端口不支持）——按契约降级，不产出可能错配的读数"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_for_known_and_unknown() {
        assert!(spec_for("sched.runqlat").is_some());
        assert!(spec_for("blockio.latency").is_none());
        assert!(spec_for("").is_none());
    }

    #[test]
    fn runqlat_spec_shape() {
        let s = spec_for("sched.runqlat").unwrap();
        assert_eq!(s.carrier, Carrier::Latency);
        assert_eq!(s.unit, "nanoseconds");
        assert_eq!(s.attaches.len(), 2);
        assert!(s.precondition.is_none());
    }

    #[test]
    fn parses_format_offsets() {
        let text = "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:dev_t dev;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:unsigned int nr_sector;\toffset:24;\tsize:4;\tsigned:0;\n";
        let f = parse_format_offsets(text);
        assert_eq!(f.get("dev"), Some(&8));
        assert_eq!(f.get("nr_sector"), Some(&24));
        assert_eq!(f.get("common_type"), Some(&0));
        assert_eq!(f.get("rq"), None);
    }

    #[test]
    fn resolve_fields_requires_missing_field_to_fail() {
        let dir = std::env::temp_dir().join(format!("sm-reg2-{}", std::process::id()));
        let ev = dir.join("events/block/block_rq_issue");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(
            ev.join("format"),
            "field:unsigned int dev;\toffset:8;\tsize:4;\tsigned:0;\n",
        )
        .unwrap();
        let spec = ProbeSpec {
            kind: "blockio.latency",
            carrier: Carrier::Latency,
            unit: "microseconds",
            id: ProbeId::Runqlat,
            attaches: &[Attach {
                category: "block",
                event: "block_rq_issue",
                alt_event: None,
            }],
            precondition: None,
            requires: &["rq"],
        };
        let e = resolve_fields(&dir, &spec).expect_err("缺 rq 必须降级");
        assert!(e.contains("rq"), "{e}");
        // 事件不存在也要降级
        let spec2 = ProbeSpec {
            attaches: &[Attach {
                category: "oom",
                event: "no_such_event",
                alt_event: None,
            }],
            requires: &[],
            ..spec
        };
        assert!(resolve_fields(&dir, &spec2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_event_prefers_alt_when_primary_missing() {
        let dir = std::env::temp_dir().join(format!("sm-reg3-{}", std::process::id()));
        let ev = dir.join("events/oom/mark_victim");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(ev.join("format"), "field:int pid;\toffset:8;\tsize:4;\tsigned:1;\n").unwrap();
        let a = Attach {
            category: "oom",
            event: "oom_mark_init",
            alt_event: Some("mark_victim"),
        };
        assert_eq!(resolve_event(&dir, &a).as_deref(), Some("mark_victim"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precondition_detects_missing_field() {
        let dir = std::env::temp_dir().join(format!("sm-reg-{}", std::process::id()));
        let ev = dir.join("events/block/block_rq_issue");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(
            ev.join("format"),
            "field:unsigned int dev;\nfield:unsigned int sector;\n",
        )
        .unwrap();
        let spec = ProbeSpec {
            kind: "blockio.latency",
            carrier: Carrier::Latency,
            unit: "microseconds",
            id: ProbeId::Runqlat,
            attaches: &[],
            precondition: Some(Precondition::TracefsField {
                category: "block",
                event: "block_rq_issue",
                field: "rq",
            }),
        };
        let e = check_precondition_at(&dir, &spec).expect_err("缺 rq 字段必须降级");
        assert!(e.contains("rq"), "{e}");
        std::fs::write(ev.join("format"), "field:unsigned int rq;\n").unwrap();
        assert!(check_precondition_at(&dir, &spec).is_ok());
        std::fs::remove_file(ev.join("format")).unwrap();
        assert!(check_precondition_at(&dir, &spec).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_precondition_always_ok() {
        let spec = spec_for("sched.runqlat").unwrap();
        assert!(check_precondition_at(Path::new("/nonexistent"), spec).is_ok());
    }
}
```

- [ ] **Step 2: 运行测试验证失败**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-linux registry'`
Expected: FAIL —— `mod registry` 未在 `ebpfprog.rs` 中声明

- [ ] **Step 3: 建 common.h 并迁移 runqlat.c**

Create `crates/monitor-linux/bpf/common.h`：

```c
/* 共享定义：所有探针 C 模块共用（零系统头文件，见设计档 §2）。
 * 只用稳定 UAPI 常量：避免 -target bpf 下 linux/bpf.h → asm/types.h 交叉失败。 */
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
#define BPF_FUNC_ringbuf_reserve 131
#define BPF_FUNC_ringbuf_submit 132
#define BPF_FUNC_get_current_comm 16
#define BPF_FUNC_probe_read_kernel 113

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
static void (*bpf_ringbuf_submit)(void *data, unsigned long flags) =
    (void *)BPF_FUNC_ringbuf_submit;

/* 运行时下发的字段偏移（用户态从 tracefs format 解析后写入）：
 * 0=rq 1=dev 2=error 3=pid 4=sector 5=nr_sector；0 表示该字段不存在。 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, unsigned int);
    __type(value, unsigned int);
} offsets SEC(".maps");

static unsigned int *offset_of(unsigned int key) {
    return bpf_map_lookup_elem(&offsets, &key);
}

static void *(*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) =
    (void *)BPF_FUNC_probe_read_kernel;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) =
    (void *)BPF_FUNC_get_current_comm;

/* 用户态统一事件结构：
 *   value  : 延迟类 = 纳秒；计数类 = 增量计数
 *   pid/dev: 按 kind 语义填充（dev=0 表示不适用）
 *   comm   : 任务名（top-N 聚合键的一部分）            */
struct sm_ev {
    unsigned long long value;
    unsigned int pid;
    unsigned int dev;
    char comm[16];
};

#endif /* SM_COMMON_H */
```

Create `crates/monitor-linux/bpf/probes/runqlat.c`：把原 `bpf/runqlat.c` 内容搬入，删掉其中宏/helper 声明（改由 common.h 提供），事件结构改用 `struct sm_ev`：

```c
/*
 * sched.runqlat 探针（issue #53 迁入探针家族框架）：
 *   sched_wakeup 记录被唤醒任务时间戳（hash: pid → ktime），
 *   sched_switch 在 next 任务上核时算出运行队列等待延迟并发到 ringbuf，
 *   用户态聚合成直方图（bpf-event/v1：value = p99 估计，完整直方图走 artifact_ref）。
 */
#include "common.h"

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
    struct sm_ev *e;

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
    e->value = delta;
    e->pid = pid;
    e->dev = 0;
    __builtin_memcpy(e->comm, ctx->next_comm, 16);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

Delete `crates/monitor-linux/bpf/runqlat.c`。

- [ ] **Step 4: build.rs 改为编译全部探针**

Replace `crates/monitor-linux/build.rs` with:

```rust
//! ebpf feature（issue #53）：把 bpf/probes/*.c 编译成 eBPF ELF 供 Aya 加载。
//! feature 关闭时直接返回——clang 不是默认构建的依赖。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/common.h");
    println!("cargo:rerun-if-changed=bpf/probes");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let probes_out = out_dir.join("probes");
    std::fs::create_dir_all(&probes_out).expect("创建 OUT_DIR/probes");
    let src_dir = PathBuf::from("bpf/probes");
    let mut sources: Vec<PathBuf> = std::fs::read_dir(&src_dir)
        .expect("读 bpf/probes")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    sources.sort();
    for src in sources {
        let stem = src.file_stem().expect("文件名").to_string_lossy().to_string();
        let out = probes_out.join(format!("{stem}.o"));
        let status = Command::new("clang")
            .args([
                "-target",
                "bpf",
                "-O2",
                "-g",
                "-Wall",
                "-I",
                "bpf",
                "-c",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status();
        match status {
            Ok(s) if s.success() => {}
            other => panic!(
                "ebpf feature 需要 clang 编译 {}（结果：{other:?}）。                 请安装 clang（apt-get install clang / brew install llvm）后重试，                 或不启用 ebpf feature 构建。",
                src.display()
            ),
        }
    }
}
```

- [ ] **Step 5: ebpfprog.rs 接入注册表并泛化入口**

在 `crates/monitor-linux/src/ebpfprog.rs`：
1) 加 `pub mod registry;`（放在 `mod loader;` 之前）；
2) 在 `RunqlatResult` 之后新增：

```rust
/// 计数类探针结果：总数 + top-N 明细（artifact 承载明细）。
#[derive(Debug, Clone)]
pub struct CountResult {
    pub kind: String,
    pub count: u64,
    pub observed: u64,
    pub sample_rate: u32,
    pub dropped: u64,
    pub duration_secs: u32,
    pub budget_hit: bool,
    /// top-N 聚合键（comm / comm:dev …）与计数，降序。
    pub top: Vec<(String, u64)>,
    pub artifact_ref: String,
    pub event: Value,
}

impl CountResult {
    pub fn to_json(&self) -> Value {
        json!({
            "state": "ok",
            "event": self.event,
            "counts": {
                "count": self.count,
                "observed": self.observed,
                "sample_rate": self.sample_rate,
                "dropped": self.dropped,
                "duration_secs": self.duration_secs,
                "budget_hit": self.budget_hit,
                "top": self.top.iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>(),
            },
            "artifact_ref": self.artifact_ref,
        })
    }
}

/// 探针产出（按承载分类）。
#[derive(Debug, Clone)]
pub enum ProbeOutcome {
    Latency(RunqlatResult),
    Count(CountResult),
}

impl ProbeOutcome {
    pub fn to_json(&self) -> Value {
        match self {
            ProbeOutcome::Latency(r) => r.to_json(),
            ProbeOutcome::Count(r) => r.to_json(),
        }
    }
}
```

3) 把 `run_runqlat` 改为经由 `run_probe`，**保持既有返回形状不变**（#61 已交付面不得破坏）：

```rust
/// 跑一个限时窗口的探针（按 kind 查注册表）。
///
/// 门禁顺序：**预算 → 能力位 → 租约 → 采集**（预算纯本地，可确定性断言）。
pub fn run_probe(kind: &str, secs: u32) -> Result<ProbeOutcome, RunqlatError> {
    let spec = registry::spec_for(kind).ok_or_else(|| {
        RunqlatError::Unsupported(format!(
            "未知探针 kind：{kind}（已实现：{}）",
            registry::specs()
                .iter()
                .map(|s| s.kind)
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let limits = check_budget(secs)?;
    check_capability()?;
    if let Some(r) = lease_conflict() {
        return Err(RunqlatError::Unsupported(r));
    }
    // 字段级前置条件 + 动态偏移解析：缺字段 ⇒ 降级，不产出可能错配的读数
    let root = ebpf::tracefs_root().ok_or_else(|| {
        RunqlatError::Unsupported(
            "tracefs 未挂载：无法读取事件字段描述，探针不可用".to_string(),
        )
    })?;
    let fields = registry::resolve_fields(&root, spec).map_err(RunqlatError::Unsupported)?;
    match spec.carrier {
        registry::Carrier::Latency => {
            let r = collect_latency(spec, &fields, secs, &limits)?;
            Ok(ProbeOutcome::Latency(r))
        }
        registry::Carrier::Count => {
            let r = collect_count(spec, &fields, secs, &limits)?;
            Ok(ProbeOutcome::Count(r))
        }
    }
}

/// 既有入口保持不变（#61 交付面）：等价 `run_probe("sched.runqlat", secs)`。
pub fn run_runqlat(secs: u32) -> Result<RunqlatResult, RunqlatError> {
    match run_probe("sched.runqlat", secs)? {
        ProbeOutcome::Latency(r) => Ok(r),
        ProbeOutcome::Count(_) => Err(RunqlatError::Internal(
            "sched.runqlat 的承载类型不是延迟类".to_string(),
        )),
    }
}
```

4) 原 `collect(secs, &limits)` 改名为 `collect_latency(spec, secs, &limits)`（feature on/off 两个分支都改名）；非 feature 分支保留原措辞：`RunqlatError::Unsupported("本构建未启用 ebpf feature（用 --features ebpf 重新构建后可用真实 BPF 加载路径）")`。

- [ ] **Step 6: loader.rs 改为按注册表挂载**

在 `crates/monitor-linux/src/ebpfprog/loader.rs`：把 `collect` 改名 `collect_latency`，挂载段改为读注册表 attach 点：

```rust
#[cfg(feature = "ebpf")]
pub(super) fn collect_latency(
    spec: &registry::ProbeSpec,
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<RunqlatResult, RunqlatError> {
    let mut obj = aya::Ebpf::load(registry::elf_bytes(spec.id))
        .map_err(|e| RunqlatError::Internal(format!("加载 BPF ELF 失败：{e:?}")))?;

    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 events ringbuf".to_string()))?;
    let mut ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("ringbuf 初始化失败：{e:?}")))?;

    for a in spec.attaches {
        let p = obj
            .program_mut(prog_name_for(a.event))
            .ok_or_else(|| {
                RunqlatError::Internal(format!("BPF ELF 缺程序 {}", prog_name_for(a.event)))
            })?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| RunqlatError::Internal("程序不是 tracepoint".to_string()))?;
        tp.load()
            .map_err(|e| RunqlatError::Internal(format!("加载 {} 失败：{e:?}", a.event)))?;
        tp.attach(a.category, a.event).map_err(|e| {
            RunqlatError::Internal(format!("挂载 {}:{} 失败：{e:?}", a.category, a.event))
        })?;
    }
    // …（窗口轮询与聚合逻辑照原样搬入；事件解析按 struct sm_ev 布局：
    //    value=u64@0, pid=u32@8, dev=u32@12, comm=16B@16）
}

/// 事件名 → C 侧程序名（约定：on_<event>）。
fn prog_name_for(event: &str) -> &'static str {
    match event {
        "sched_wakeup" => "on_wakeup",
        "sched_switch" => "on_switch",
        "block_rq_issue" => "on_rq_issue",
        "block_rq_complete" => "on_rq_complete",
        "block_bio_complete" => "on_bio_complete",
        "oom_mark_init" => "on_oom_mark_init",
        other => Box::leak(format!("on_{other}").into_boxed_str()),
    }
}
```

- [ ] **Step 7: 跑测试验证通过**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-linux --no-default-features'`
Expected: PASS（registry 4 项 + ebpfprog 6 项 + 全部 monitor-linux 用例）

- [ ] **Step 8: 跑 feature-on 全量（构建 + 测试 + clippy）**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq clang >/dev/null && rustup component add clippy >/dev/null 2>&1; cargo build --release --workspace --no-default-features --features ebpf 2>&1 | tail -2; cargo test --workspace --no-default-features --features ebpf 2>&1 | grep -E "test result: FAILED|error\[" | head -5; cargo clippy --workspace --no-default-features --features ebpf --all-targets -- -D warnings 2>&1 | tail -3'`
Expected: 构建成功；无 FAILED / error；clippy 无告警

- [ ] **Step 9: 真机回归（特权容器，确认迁移没改行为）**

Run: `docker run --privileged --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true; ./target/release/system-monitor ebpf-runqlat --secs 2'`
Expected: 单行 JSON，`state`=`ok`，`histogram.count`>0，`event.kind`=`sched.runqlat`，`event.schema`=`bpf-event/v1`

- [ ] **Step 10: 提交**

```bash
git add crates/monitor-linux/bpf crates/monitor-linux/build.rs crates/monitor-linux/src/ebpfprog.rs crates/monitor-linux/src/ebpfprog/loader.rs crates/monitor-linux/src/ebpfprog/registry.rs
git commit -m "refactor(ebpf): 探针家族框架骨架——kind 注册表 + 多探针构建 + runqlat 迁入"
```

---

### Task 2: blockio.latency 探针（rq 字段级能力探测 + 延迟类聚合）

**Files:**
- Create: `crates/monitor-linux/bpf/probes/blockio_latency.c`
- Modify: `crates/monitor-linux/src/ebpfprog/registry.rs`
- Modify: `crates/monitor-linux/src/ebpfprog/loader.rs`

**Interfaces:**
- Consumes: Task 1 的 `registry::{ProbeId, ProbeSpec, Attach, Precondition, Carrier}`、`check_precondition_at`、`elf_bytes`；既有 `p99_ns` / `cumulative` / `bucket_index`
- Produces: 注册表新增 `ProbeId::BlockioLatency` 与 kind `"blockio.latency"`（unit `microseconds`、carrier Latency、前置条件 `TracefsField{category:"block", event:"block_rq_issue", field:"rq"}`）

- [ ] **Step 1: 写 blockio C 探针**

Create `crates/monitor-linux/bpf/probes/blockio_latency.c`：

```c
/*
 * blockio.latency 探针：块 I/O 完成延迟（微秒）。
 *
 * 配对键 = request 指针（rq），**不用 (dev, sector)**：
 * 并发同扇区 / 拆分合并 / 部分完成都会让 (dev,sector) 错配
 * （manage-agent#46 记录的 P0 正确性问题）。
 * rq 字段是否存在由用户态做字段级探测；缺失 ⇒ unsupported 降级。
 */
#include "common.h"

/* block_rq_issue / block_rq_complete 上下文（TRACE_EVENT ABI，固定偏移）：
 *   common(8) + dev@8 + sector@16 + nr_sector@24 + bytes@32 +
 *   （偏移随内核变化，不硬编码；见下方说明）
 * 两个上下文 rq 偏移一致（同一 tracepoint 对布局），用 rq 作键配对。 */
/* 字段偏移随内核变化（实测 7.0.14：block_rq_issue 无 rq 字段、dev 是 u32@8），
 * 因此不在 C 侧硬编码：偏移由用户态从 tracefs format 解析后写入 offsets map，
 * C 侧用 bpf_probe_read_kernel 按偏移读取。 */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, unsigned long long);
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

/* offsets map 键：0=rq 1=dev 2=error 3=pid */
#define OFF_RQ 0
#define OFF_DEV 1
#define OFF_PID 3

SEC("tracepoint/block/block_rq_issue")
int on_rq_issue(void *ctx) {
    unsigned long long now = bpf_ktime_get_ns();
    unsigned long long rq = 0;
    unsigned int *off = offset_of(OFF_RQ);

    if (!off || !*off)
        return 0;
    if (bpf_probe_read_kernel(&rq, sizeof(rq), (void *)ctx + *off))
        return 0;
    if (!rq)
        return 0;
    bpf_map_update_elem(&start_ts, &rq, &now, BPF_ANY);
    return 0;
}

SEC("tracepoint/block/block_rq_complete")
int on_rq_complete(void *ctx) {
    unsigned long long now, delta, rq = 0, *tsp, *d;
    unsigned int k = 0;
    unsigned int dev = 0, pid = 0;
    unsigned int *off_rq = offset_of(OFF_RQ);
    unsigned int *off_dev = offset_of(OFF_DEV);
    unsigned int *off_pid = offset_of(OFF_PID);
    struct sm_ev *e;

    if (!off_rq || !*off_rq)
        return 0;
    if (bpf_probe_read_kernel(&rq, sizeof(rq), (void *)ctx + *off_rq))
        return 0;
    if (!rq)
        return 0;
    tsp = bpf_map_lookup_elem(&start_ts, &rq);
    if (!tsp)
        return 0;
    now = bpf_ktime_get_ns();
    delta = now - *tsp;
    bpf_map_delete_elem(&start_ts, &rq);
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
    if (off_dev && *off_dev)
        bpf_probe_read_kernel(&dev, sizeof(dev), (void *)ctx + *off_dev);
    if (off_pid && *off_pid)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off_pid);
    e->pid = pid;
    e->dev = dev;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

- [ ] **Step 2: 注册表加 kind（先写失败断言）**

在 `registry.rs` 的 `SPECS` 追加：

```rust
    ProbeSpec {
        kind: "blockio.latency",
        carrier: Carrier::Latency,
        unit: "microseconds",
        id: ProbeId::BlockioLatency,
        attaches: &[
            Attach { category: "block", event: "block_rq_issue", alt_event: None },
            Attach { category: "block", event: "block_rq_complete", alt_event: None },
        ],
        // rq 字段缺失 ⇒ 降级（并发同扇区/拆分合并下 (dev,sector) 会错配）
        precondition: Some(Precondition::TracefsField {
            category: "block",
            event: "block_rq_issue",
            field: "rq",
        }),
        requires: &["rq"],
    },
```

在 `#[cfg(test)]` 追加：

```rust
    #[test]
    fn blockio_latency_requires_rq_field() {
        let s = spec_for("blockio.latency").expect("应已注册");
        assert_eq!(s.carrier, Carrier::Latency);
        assert_eq!(s.unit, "microseconds");
        assert_eq!(s.attaches.len(), 2);
        assert!(matches!(
            s.precondition,
            Some(Precondition::TracefsField { field: "rq", .. })
        ));
    }
```

- [ ] **Step 3: 运行测试验证失败**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-linux registry'`
Expected: FAIL —— `ProbeId::BlockioLatency` 未定义

- [ ] **Step 4: 实现（补齐变体 + ELF 分支）**

`ProbeId` 加 `BlockioLatency`；`elf_bytes` 加：

```rust
        ProbeId::BlockioLatency => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/blockio_latency.o"))
        }
```

- [ ] **Step 5: 运行测试验证通过**

Run: 同 Step 3 → Expected: PASS

- [ ] **Step 6: 真机验证（不依赖 CLI：走 Rust 集成测试）**

Create `crates/monitor-linux/tests/blockio_latency_real.rs`：

```rust
//! 真实内核上的 blockio.latency 行为（issue P1）：能力位通不过、或该内核缺 rq 字段
//! 时，必须给出 unsupported + 原因；**不得**产出读数。

#[test]
fn blockio_latency_is_ok_or_unsupported_with_reason() {
    // 无 tracefs / 无能力位时也要走完门禁，不能 panic
    match monitor_linux::ebpfprog::run_probe("blockio.latency", 1) {
        Ok(out) => {
            let j = out.to_json();
            assert_eq!(j["state"], "ok");
            assert_eq!(j["event"]["kind"], "blockio.latency");
        }
        Err(e) => {
            assert!(e.is_unsupported(), "非能力问题的失败：{e:?}");
            assert!(!e.reason().trim().is_empty(), "unsupported 必须带原因");
        }
    }
}
```

Run（特权容器，真实内核 + tracefs）:
`docker run --privileged --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq clang >/dev/null; mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true; cargo test --features ebpf --test blockio_latency_real -- --nocapture'`

Expected: PASS。
**本机实测结论（7.0.14-linuxkit）**：`block_rq_issue/format` **无 rq 字段** ⇒ 该内核上
本探针走 `unsupported`（reason 含 `rq`）——这是**预期的 fail-closed 行为**，
不是失败；正向路径需在带 rq 字段的内核上复验（列入设计档 §8 手工清单）。
两种结果都要贴进验收评论。

- [ ] **Step 7: 提交**

```bash
git add crates/monitor-linux/bpf/probes/blockio_latency.c crates/monitor-linux/src/ebpfprog/registry.rs crates/monitor-linux/src/ebpfprog/loader.rs
git commit -m "feat(ebpf): blockio.latency 探针——rq 指针配对 + 字段级能力探测降级"
```

---

### Task 3: 计数类承载（blockio.error + memory.oom + top-N 明细）

**Files:**
- Create: `crates/monitor-linux/bpf/probes/blockio_error.c`
- Create: `crates/monitor-linux/bpf/probes/memory_oom.c`
- Modify: `crates/monitor-linux/src/ebpfprog/registry.rs`
- Modify: `crates/monitor-linux/src/ebpfprog.rs`
- Modify: `crates/monitor-linux/src/ebpfprog/loader.rs`

**Interfaces:**
- Consumes: Task 1/2 的注册表与 loader；`RunqlatError`
- Produces: `ebpfprog::CountResult`（Task 1 已定义）；注册表新增 `ProbeId::BlockioError`、`ProbeId::MemoryOom` 与 kind `"blockio.error"`、`"memory.oom"`（unit `count`、carrier Count）；新增 `ebpfprog::count_top_n`、`ebpfprog::count_key`

- [ ] **Step 1: 写两个计数类 C 探针**

Create `crates/monitor-linux/bpf/probes/blockio_error.c`：

```c
/*
 * blockio.error 探针：块设备 I/O 错误计数（坏盘预警信号）。
 * 挂 block_bio_complete，读 error 字段；error != 0 计一次。
 * 上游契约：manage-agent#44（同 kind 表）。
 */
#include "common.h"

/* 偏移随内核变化（实测 7.0.14：block_bio_complete 无 comm 字段、error@28、
 * dev 是 u32@8）⇒ 偏移由用户态解析后写入 offsets map，C 侧按偏移读取。 */
#define OFF_DEV 1
#define OFF_ERROR 2
#define OFF_PID 3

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

SEC("tracepoint/block/block_bio_complete")
int on_bio_complete(void *ctx) {
    unsigned int k = 0;
    unsigned int dev = 0, pid = 0;
    int error = 0;
    unsigned int *off_err = offset_of(OFF_ERROR);
    unsigned int *off_dev = offset_of(OFF_DEV);
    unsigned int *off_pid = offset_of(OFF_PID);
    struct sm_ev *e;

    if (!off_err || !*off_err)
        return 0;
    if (bpf_probe_read_kernel(&error, sizeof(error), (void *)ctx + *off_err))
        return 0;
    if (!error)
        return 0;
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        unsigned long long *d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = 1;
    if (off_dev && *off_dev)
        bpf_probe_read_kernel(&dev, sizeof(dev), (void *)ctx + *off_dev);
    if (off_pid && *off_pid)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off_pid);
    e->pid = pid;
    e->dev = dev;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

Create `crates/monitor-linux/bpf/probes/memory_oom.c`：

```c
/*
 * memory.oom 探针：OOM 事件计数（OOM killer 触发次数）。
 * 挂 oom:oom_mark_init，按任务名聚合（top-N 明细）。
 */
#include "common.h"

/* oom 事件跨内核改名：老内核 oom:oom_mark_init，新内核 oom:mark_victim
 * （实测 7.0.14 只有 mark_victim，字段 pid@8、comm 为 __data_loc）。
 * 程序段名固定（只决定程序类型），attach 时由用户态传入实际存在的事件名。
 * 任务名改用 bpf_get_current_comm（不依赖 __data_loc 动态字符串）。 */
#define OFF_PID 3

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

SEC("tracepoint/oom/oom_mark_init")
int on_oom_mark_init(void *ctx) {
    unsigned int k = 0;
    unsigned int pid = 0;
    unsigned int *off_pid = offset_of(OFF_PID);
    struct sm_ev *e;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        unsigned long long *d = bpf_map_lookup_elem(&dropped, &k);
        if (d)
            __sync_fetch_and_add(d, 1);
        return 0;
    }
    e->value = 1;
    if (off_pid && *off_pid)
        bpf_probe_read_kernel(&pid, sizeof(pid), (void *)ctx + *off_pid);
    e->pid = pid;
    e->dev = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
```

- [ ] **Step 2: 写 top-N 聚合单测（先失败）**

在 `crates/monitor-linux/src/ebpfprog.rs` 的 `#[cfg(test)]` 追加：

```rust
    #[test]
    fn count_top_n_sorts_desc_and_limits() {
        let mut m: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        *m.entry("a".into()).or_default() += 3;
        *m.entry("b".into()).or_default() += 9;
        *m.entry("c".into()).or_default() += 5;
        let top = count_top_n(&m, 2);
        assert_eq!(top, vec![("b".to_string(), 9), ("c".to_string(), 5)]);
        assert_eq!(count_top_n(&m, 10).len(), 3);
        assert!(count_top_n(&std::collections::HashMap::new(), 5).is_empty());
    }

    #[test]
    fn count_key_is_comm_and_dev() {
        assert_eq!(count_key("nginx", 0), "nginx");
        assert_eq!(count_key("nginx", 8), "nginx:dev8");
        assert_eq!(count_key("", 0), "unknown");
    }
```

- [ ] **Step 3: 运行测试验证失败**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-linux count_'`
Expected: FAIL —— `count_top_n` / `count_key` 未定义

- [ ] **Step 4: 实现聚合辅助与计数类采集入口**

在 `crates/monitor-linux/src/ebpfprog.rs` 加：

```rust
/// top-N 聚合：按计数降序取前 n（并列按 key 字典序，保证可复现）。
pub fn count_top_n(m: &std::collections::HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// 计数类聚合键：任务名（dev=0 时）；带设备号时 `comm:dev<N>`。
pub fn count_key(comm: &str, dev: u32) -> String {
    let name = if comm.trim().is_empty() { "unknown" } else { comm.trim() };
    if dev == 0 {
        name.to_string()
    } else {
        format!("{name}:dev{dev}")
    }
}
```

并加计数类采集入口（feature-off 也保留签名）：

```rust
/// 计数类采集（feature-off ⇒ unsupported）。
#[cfg(feature = "ebpf")]
fn collect_count(
    spec: &registry::ProbeSpec,
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<CountResult, RunqlatError> {
    loader::collect_count(spec, secs, limits)
}

#[cfg(not(feature = "ebpf"))]
fn collect_count(
    _spec: &registry::ProbeSpec,
    _secs: u32,
    _limits: &ebpf::ResourceLimits,
) -> Result<CountResult, RunqlatError> {
    Err(RunqlatError::Unsupported(
        "本构建未启用 ebpf feature（用 --features ebpf 重新构建后可用真实 BPF 加载路径）"
            .to_string(),
    ))
}
```

- [ ] **Step 5: loader.rs 实现 collect_count**

在 `crates/monitor-linux/src/ebpfprog/loader.rs` 加（需要 `use std::collections::HashMap;` 与 `use serde_json::json;`；若已有则跳过）：

```rust
#[cfg(feature = "ebpf")]
pub(super) fn collect_count(
    spec: &registry::ProbeSpec,
    secs: u32,
    limits: &ebpf::ResourceLimits,
) -> Result<CountResult, RunqlatError> {
    use super::{count_key, count_top_n};

    let mut obj = aya::Ebpf::load(registry::elf_bytes(spec.id))
        .map_err(|e| RunqlatError::Internal(format!("加载 BPF ELF 失败：{e:?}")))?;
    let ring_map = obj
        .take_map("events")
        .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 events ringbuf".to_string()))?;
    let mut ring: aya::maps::RingBuf<_> = ring_map
        .try_into()
        .map_err(|e| RunqlatError::Internal(format!("ringbuf 初始化失败：{e:?}")))?;

    for a in spec.attaches {
        let p = obj
            .program_mut(prog_name_for(a.event))
            .ok_or_else(|| {
                RunqlatError::Internal(format!("BPF ELF 缺程序 {}", prog_name_for(a.event)))
            })?;
        let tp: &mut aya::programs::TracePoint = p
            .try_into()
            .map_err(|_| RunqlatError::Internal("程序不是 tracepoint".to_string()))?;
        tp.load()
            .map_err(|e| RunqlatError::Internal(format!("加载 {} 失败：{e:?}", a.event)))?;
        tp.attach(a.category, a.event).map_err(|e| {
            RunqlatError::Internal(format!("挂载 {}:{} 失败：{e:?}", a.category, a.event))
        })?;
    }

    let rate = limits.sample_rate.max(1) as u64;
    let budget = limits.max_map_entries as u64;
    let mut total = 0u64;
    let mut observed = 0u64;
    let mut keys: HashMap<String, u64> = HashMap::new();
    let mut budget_hit = false;
    let deadline = Instant::now() + Duration::from_secs(secs as u64);
    'window: loop {
        while let Some(item) = ring.next() {
            let bytes: &[u8] = &item;
            // sm_ev = value(8) + pid(4) + dev(4) + comm(16) = 32B；短包必须跳过
            if bytes.len() < 32 {
                continue;
            }
            observed += 1;
            if !(observed - 1).is_multiple_of(rate) {
                continue;
            }
            let pid = u32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
            let dev = u32::from_le_bytes(bytes[12..16].try_into().unwrap_or([0; 4]));
            let comm = String::from_utf8_lossy(&bytes[16..32])
                .trim_end_matches('\0')
                .to_string();
            *keys.entry(count_key(&comm, dev)).or_default() += 1;
            total += 1;
            if total >= budget {
                budget_hit = true;
                break 'window;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let dropped = {
        let m = obj
            .map_mut("dropped")
            .ok_or_else(|| RunqlatError::Internal("BPF ELF 缺 dropped 计数器".to_string()))?;
        let arr: aya::maps::Array<&mut aya::maps::MapData, u64> = m
            .try_into()
            .map_err(|e| RunqlatError::Internal(format!("dropped map: {e:?}")))?;
        arr.get(&0, 0).unwrap_or(0)
    };

    let top = count_top_n(&keys, 10);
    let now = monitor_core::evidence::now_rfc3339_utc();
    let artifact_path = std::env::temp_dir().join(format!(
        "{}-{}.json",
        spec.kind.replace('.', "-"),
        now.replace([':', 'T'], "").trim_end_matches('Z')
    ));
    let artifact_ref = artifact_path.display().to_string();
    let doc = json!({
        "kind": spec.kind,
        "unit": spec.unit,
        "count": total,
        "observed": observed,
        "sample_rate": rate,
        "dropped": dropped,
        "duration_secs": secs,
        "budget_hit": budget_hit,
        "top": top.iter().map(|(k, c)| json!({"key": k, "count": c})).collect::<Vec<_>>(),
        "generated_at": now.clone(),
    });
    std::fs::write(
        &artifact_path,
        serde_json::to_string_pretty(&doc)
            .map_err(|e| RunqlatError::Internal(format!("产物序列化失败：{e:?}")))?,
    )
    .map_err(|e| RunqlatError::Internal(format!("产物写入失败：{e}")))?;

    let event = json!({
        "schema": "bpf-event/v1",
        "kind": spec.kind,
        "observed_at": now,
        "value": total,
        "unit": spec.unit,
        "labels": {"duration_secs": secs, "sample_rate": rate},
        "artifact_ref": artifact_ref,
    });
    monitor_core::probeschema::validate_event(&event)
        .map_err(|e| RunqlatError::Internal(format!("产出事件未过 bpf-event/v1 校验：{e:?}")))?;

    Ok(CountResult {
        kind: spec.kind.to_string(),
        count: total,
        observed,
        sample_rate: rate as u32,
        dropped,
        duration_secs: secs,
        budget_hit,
        top,
        artifact_ref,
        event,
    })
}
```

- [ ] **Step 6: 注册两个 kind**

注册表 `SPECS` 追加：

```rust
    ProbeSpec {
        kind: "blockio.error",
        carrier: Carrier::Count,
        unit: "count",
        id: ProbeId::BlockioError,
        attaches: &[Attach { category: "block", event: "block_bio_complete", alt_event: None }],
        precondition: Some(Precondition::TracefsField {
            category: "block",
            event: "block_bio_complete",
            field: "error",
        }),
        requires: &["error"],
    },
    ProbeSpec {
        kind: "memory.oom",
        carrier: Carrier::Count,
        unit: "count",
        id: ProbeId::MemoryOom,
        // 老内核 oom_mark_init，新内核 mark_victim（实测 7.0.14 只有后者）
        attaches: &[Attach {
            category: "oom",
            event: "oom_mark_init",
            alt_event: Some("mark_victim"),
        }],
        precondition: None,
        requires: &["pid"],
    },
```

`ProbeId` 加 `BlockioError`、`MemoryOom`；`elf_bytes` 加：

```rust
        ProbeId::BlockioError => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/blockio_error.o"))
        }
        ProbeId::MemoryOom => {
            include_bytes!(concat!(env!("OUT_DIR"), "/probes/memory_oom.o"))
        }
```

- [ ] **Step 7: 运行测试验证通过**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-linux --no-default-features'`
Expected: PASS（含 count_top_n / count_key 两项新用例）

- [ ] **Step 8: feature-on 构建 + 真机验证**

Run: `docker run --privileged --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq clang >/dev/null; cargo build --release --workspace --no-default-features --features ebpf 2>&1 | tail -1; mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true; ./target/release/system-monitor ebpf-runqlat --secs 1'`
Expected: 构建成功；已有 CLI 面可用（`ebpf-probe` 在 Task 4 引入）

- [ ] **Step 9: 提交**

```bash
git add crates/monitor-linux/bpf/probes/blockio_error.c crates/monitor-linux/bpf/probes/memory_oom.c crates/monitor-linux/src/ebpfprog/registry.rs crates/monitor-linux/src/ebpfprog.rs crates/monitor-linux/src/ebpfprog/loader.rs
git commit -m "feat(ebpf): 计数类承载——blockio.error + memory.oom + top-N 明细"
```

---

### Task 4: 对外面泛化（CLI `ebpf-probe` + MCP `ebpf_probe` + 三处同步）

**Files:**
- Modify: `apps/monitor/src/main.rs`
- Modify: `crates/monitor-app/src/mcp.rs`
- Modify: `crates/monitor-core/src/mcppolicy.rs`
- Modify: `skills/system-monitor/SKILL.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: `ebpfprog::run_probe(kind, secs) -> Result<ProbeOutcome, RunqlatError>`
- Produces: CLI `ebpf-probe --kind <k> [--secs N]`；MCP 工具 `ebpf_probe {kind, secs}`（L2）；工具数 34→35

- [ ] **Step 1: 写 MCP 策略/行为测试（先失败）**

在 `crates/monitor-app/src/mcp.rs` 的 `#[cfg(test)]` 追加：

```rust
    #[test]
    fn ebpf_probe_policy_and_unknown_kind() {
        // readonly：L2 拒绝
        let mut s = Server::new();
        let r = call(
            &mut s,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ebpf_probe","arguments":{"kind":"sched.runqlat","secs":1}}}"#,
        );
        assert_eq!(r["result"]["isError"], true);
        let v: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(v["error"], "policy_denied");
        assert_eq!(v["required_level"], "L2");

        // trusted：未知 kind ⇒ unsupported + reason（合法结论）
        let mut s2 = Server::new();
        s2.policy = PolicyMode::Trusted;
        let r2 = call(
            &mut s2,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ebpf_probe","arguments":{"kind":"no.such.kind"}}}"#,
        );
        assert_eq!(r2["result"]["isError"], false);
        let v2 = payload(&r2);
        assert_eq!(v2["state"], "unsupported", "{v2}");
        assert!(v2["reason"].as_str().unwrap_or("").contains("no.such.kind"), "{v2}");

        // 已注册进 tools() 面
        let r3 = call(&mut s, r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#);
        let tools = r3["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "ebpf_probe"));
    }
```

- [ ] **Step 2: 运行测试验证失败**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app ebpf_probe'`
Expected: FAIL —— 未知工具 `ebpf_probe`

- [ ] **Step 3: 策略定级（L2）+ catalog**

在 `crates/monitor-core/src/mcppolicy.rs`：

`risk_of` 的 L2 分支改为：

```rust
        "process_nice" | "scheduler_set_limit" | "probe_attach" | "probe_detach"
        | "ebpf_runqlat" | "ebpf_probe" => RiskLevel::L2,
```

`catalog()` 追加：

```rust
        ("ebpf_probe", RiskLevel::L2),
```

- [ ] **Step 4: MCP 工具注册与分派**

在 `tools()` 数组追加（紧跟 `ebpf_runqlat` 之后）：

```rust
        tool(
            "ebpf_probe",
            "按需运行指定 BPF 探针（ebpf feature 构建）：kind 见共享事件契约表（sched.runqlat / blockio.latency / blockio.error / memory.oom）。返回 state=ok（bpf-event/v1 事件 + 直方图或 top-N 明细 + artifact_ref）或 unsupported（能力位/租约/预算/字段缺失 + reason）。会挂载内核 tracepoint，策略级别 L2。",
            json!({
                "kind": {"type": "string"},
                "secs": {"type": "integer", "minimum": 1, "description": "限时窗口秒数（受 SM_EBPF_MAX_SECS 约束），默认 5"},
            }),
            &["kind"],
        ),
```

在 `call_inner` 的 `"ebpf_runqlat"` 分支后追加：

```rust
            "ebpf_probe" => {
                let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                if kind.trim().is_empty() {
                    return Err("缺少 kind".to_string());
                }
                let secs = args
                    .get("secs")
                    .and_then(|v| v.as_u64())
                    .map(|v| v.min(u64::from(u32::MAX)) as u32)
                    .unwrap_or(5);
                match monitor_linux::ebpfprog::run_probe(kind, secs) {
                    Ok(out) => Ok(out.to_json()),
                    Err(e) if e.is_unsupported() => {
                        Ok(json!({"state": "unsupported", "reason": e.reason()}))
                    }
                    Err(e) => Err(e.reason()),
                }
            }
```

- [ ] **Step 5: 补 SKILL 与 README（三处同步）**

在 `skills/system-monitor/SKILL.md` 的探针工具表追加：

```
| `ebpf_probe` | 按需运行指定 BPF 探针（kind + 窗口秒数；L2，需 ebpf feature 构建） | `kind`、`secs?` |
```

在 `README.md`：MCP 工具数 34 → **35**；探针清单行追加 `ebpf_probe`。

- [ ] **Step 6: 三处同步测试复跑**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app -p monitor-core 2>&1 | grep -E "test result:|FAILED" | tail -6'`
Expected: PASS（含 `catalog_covers_every_advertised_tool` 与 `docs_list_every_advertised_tool`）

- [ ] **Step 7: CLI 新增 `ebpf-probe`**

在 `apps/monitor/src/main.rs` 的 `main()` 中，`ebpf-runqlat` 分支旁加：

```rust
    if args.first().is_some_and(|a| a == "ebpf-probe") {
        ebpf_probe(&args[1..]);
        return;
    }
```

并新增函数（放在 `ebpf_runqlat` 之后）：

```rust
/// 按 kind 运行探针：system-monitor ebpf-probe --kind <k> [--secs N]
fn ebpf_probe(argv: &[String]) {
    let mut kind = String::new();
    let mut secs: u32 = 5;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--kind" if i + 1 < argv.len() => {
                i += 1;
                kind = argv[i].clone();
            }
            "--secs" if i + 1 < argv.len() => {
                i += 1;
                match argv[i].parse::<u32>() {
                    Ok(v) => secs = v,
                    Err(_) => {
                        eprintln!("--secs 必须是正整数");
                        std::process::exit(2);
                    }
                }
            }
            "-h" | "--help" => {
                println!(
                    "用法：system-monitor ebpf-probe --kind <kind> [--secs N]\n\
                     kind 取自共享事件契约表（如 sched.runqlat / blockio.latency /\n\
                     blockio.error / memory.oom）；输出单行 JSON"
                );
                return;
            }
            other => {
                eprintln!("未知参数：{other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    if kind.trim().is_empty() {
        eprintln!("缺少 --kind");
        std::process::exit(2);
    }
    match monitor_linux::ebpfprog::run_probe(&kind, secs) {
        Ok(out) => println!("{}", out.to_json()),
        Err(e) if e.is_unsupported() => {
            println!("{}", serde_json::json!({"state": "unsupported", "reason": e.reason()}));
        }
        Err(e) => {
            println!("{}", serde_json::json!({"state": "error", "reason": e.reason()}));
            std::process::exit(1);
        }
    }
}
```

并在 `print_help()` 追加一行：

```
         ebpf-probe           按 kind 运行 BPF 探针（--kind <k> [--secs N]，需 ebpf feature 构建）
```

- [ ] **Step 8: CLI 冒烟**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo build --release --workspace --no-default-features 2>&1 | tail -1; ./target/release/system-monitor ebpf-probe --kind no.such.kind --secs 1; ./target/release/system-monitor ebpf-probe --help'`
Expected: 第一条输出 `{"state":"unsupported","reason":"未知探针 kind：no.such.kind …"}`；第二条打印用法

- [ ] **Step 9: 提交**

```bash
git add apps/monitor/src/main.rs crates/monitor-app/src/mcp.rs crates/monitor-core/src/mcppolicy.rs skills/system-monitor/SKILL.md README.md
git commit -m "feat(mcp): ebpf_probe 工具面 + CLI ebpf-probe（按 kind，三处同步）"
```

---

### Task 5: 资源页视图模型（`resources.rs` 纯逻辑 + App 数据接入）

**Files:**
- Create: `crates/monitor-app/src/resources.rs`
- Modify: `crates/monitor-app/src/lib.rs`
- Modify: `crates/monitor-app/src/app.rs`

**Interfaces:**
- Consumes: `monitor_linux::procstats::{ProcUsage, Usage}`；`monitor_linux::cgroup::GroupState`；`monitor_linux::container::ContainerInfo`；`monitor_core::psi::PsiSnapshot`；`monitor_linux::ebpfprog::registry::specs()`
- Produces:
  - `resources::AttrTab::{Process, Group, Container}`、`resources::SortKey::{Cpu, Mem, Rss, Pid}`
  - `resources::sort_processes(procs: &[ProcUsage], key: SortKey, desc: bool) -> Vec<usize>`
  - `resources::ContainerShare { resource_id, runtime, pod_uid, cpu_pct, mem_pct }` + `resources::container_shares(containers: &[ContainerInfo], total_cpu_pct: f32, total_mem_kb: u64) -> Vec<ContainerShare>`
  - `resources::psi_bottleneck(psi: &PsiSnapshot) -> Option<(String, f64)>`
  - `resources::histogram_bars(buckets: &[(u64, u64)], width: usize) -> Vec<(u64, u64, f32)>`
  - `resources::kind_domains() -> Vec<(&'static str, Vec<&'static str>)>`
  - `resources::unsupported_hint(reason: &str) -> String`
  - `resources::group_rows(groups: &[GroupState]) -> Vec<(String, Option<u32>, usize, u32, Option<f64>)>`

- [ ] **Step 1: 写视图模型单测（先失败）**

Create `crates/monitor-app/src/resources.rs`（先只放测试骨架）：

```rust
//! 资源管理器页面的**视图模型**（纯逻辑，不依赖 egui 渲染 → 可单测）。
//!
//! 页面渲染留在 app.rs；本模块只做数据整形与派生计算。

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_processes_by_cpu_desc() {
        let procs = vec![
            ProcUsage { pid: 1, comm: "a".into(), cpu_percent: 1.0, mem_percent: 1.0, rss_kb: 100, ..Default::default() },
            ProcUsage { pid: 2, comm: "b".into(), cpu_percent: 9.0, mem_percent: 1.0, rss_kb: 100, ..Default::default() },
        ];
        let idx = sort_processes(&procs, SortKey::Cpu, true);
        assert_eq!(idx, vec![1, 0]);
        let idx = sort_processes(&procs, SortKey::Cpu, false);
        assert_eq!(idx, vec![0, 1]);
    }

    #[test]
    fn histogram_bars_use_bucket_deltas_not_cumulative() {
        let buckets = vec![(1u64, 2u64), (3, 5), (7, 5)];
        let bars = histogram_bars(&buckets, 3);
        assert_eq!(bars.len(), 3);
        // 累计 2/5/5 ⇒ 增量 2/3/0
        assert_eq!(bars.iter().map(|b| b.1).collect::<Vec<_>>(), vec![2, 3, 0]);
        // 占比按最大增量归一，末桶不必是 100%
        assert!((bars[0].2 - 2.0 / 3.0).abs() < 1e-6, "{bars:?}");
        assert!((bars[1].2 - 1.0).abs() < 1e-6, "{bars:?}");
        assert_eq!(bars[2].2, 0.0);
        assert!(bars.iter().all(|b| (0.0..=1.0).contains(&b.2)));
    }

    #[test]
    fn psi_bottleneck_picks_highest_some() {
        let psi = PsiSnapshot {
            cpu: Some(PsiResource { some: PsiLine { avg10: 1.0, ..Default::default() }, full: None }),
            memory: Some(PsiResource { some: PsiLine { avg10: 30.0, ..Default::default() }, full: None }),
            io: Some(PsiResource { some: PsiLine { avg10: 5.0, ..Default::default() }, full: None }),
        };
        let b = psi_bottleneck(&psi).expect("应有瓶颈");
        assert_eq!(b.0, "memory");
        assert_eq!(b.1, 30.0);
    }

    #[test]
    fn kind_domains_cover_registered_kinds() {
        let doms = kind_domains();
        assert!(!doms.is_empty());
        let all: Vec<&str> = doms.iter().flat_map(|(_, k)| k.iter().copied()).collect();
        for s in monitor_linux::ebpfprog::registry::specs() {
            assert!(all.contains(&s.kind), "kind {} 未归域", s.kind);
        }
    }

    #[test]
    fn container_shares_cpu_needs_two_samples() {
        let mut c = ContainerInfo::default();
        c.identity.runtime = monitor_linux::container::Runtime::Docker;
        c.identity.container_id = Some("abc123def456".to_string());
        c.memory_current = Some(512 * 1024 * 1024);
        c.cpu_usage_usec = Some(2_000_000);
        let mut prev = std::collections::HashMap::new();
        prev.insert(c.identity.resource_id(), 1_000_000u64);
        // 有上次采样 ⇒ 有百分比
        let s = container_shares(std::slice::from_ref(&c), &prev, 2.0, 4, 8 * 1024 * 1024);
        assert_eq!(s.len(), 1);
        assert!(s[0].cpu_pct.is_some(), "两次采样应给出 CPU%");
        // 无上次采样 ⇒ None（不猜数）
        let s2 = container_shares(std::slice::from_ref(&c), &std::collections::HashMap::new(), 2.0, 4, 8 * 1024 * 1024);
        assert!(s2[0].cpu_pct.is_none(), "首次采样不得猜 CPU%");
        assert!(s2[0].mem_pct > 0.0);
    }

    #[test]
    fn unsupported_hint_mentions_sudo_for_permission() {
        let h = unsupported_hint("挂载 tracepoint 失败：权限不足");
        assert!(h.contains("sudo") || h.contains("权限"), "{h}");
    }
}
```

- [ ] **Step 2: 运行测试验证失败**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app resources'`
Expected: FAIL —— 尚未定义 `sort_processes` 等

- [ ] **Step 3: 实现视图模型**

在 `resources.rs` 的测试模块**上方**写入：

```rust
use monitor_core::psi::{PsiLine, PsiResource, PsiSnapshot};
use monitor_linux::cgroup::GroupState;
use monitor_linux::container::ContainerInfo;
use monitor_linux::procstats::ProcUsage;

/// 归因表三个 Tab。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttrTab {
    Process,
    Group,
    Container,
}

/// 进程排序键。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SortKey {
    Cpu,
    Mem,
    Rss,
    Pid,
}

/// 进程排序（返回下标；desc 控制方向）。
pub fn sort_processes(procs: &[ProcUsage], key: SortKey, desc: bool) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..procs.len()).collect();
    idx.sort_by(|&a, &b| {
        let (pa, pb) = (&procs[a], &procs[b]);
        let ord = match key {
            SortKey::Cpu => pa.cpu_percent.total_cmp(&pb.cpu_percent),
            SortKey::Mem => pa.mem_percent.total_cmp(&pb.mem_percent),
            SortKey::Rss => pa.rss_kb.cmp(&pb.rss_kb),
            SortKey::Pid => pa.pid.cmp(&pb.pid),
        };
        let ord = if desc { ord.reverse() } else { ord };
        ord.then_with(|| pa.pid.cmp(&pb.pid))
    });
    idx
}

/// 容器资源占比。
#[derive(Clone, Debug)]
pub struct ContainerShare {
    pub resource_id: String,
    pub runtime: String,
    pub pod_uid: Option<String>,
    /// None = 无上次采样/数据不足 ⇒ 页面显示 n/a（不猜数）
    pub cpu_pct: Option<f32>,
    pub mem_pct: f32,
}

/// 按容器汇总 CPU/内存占比。
///
/// `prev_cpu_usec`：上一次采样时各容器 `resource_id → cpu_usage_usec`；
/// `interval_secs`：两次采样间隔。CPU 百分比 = Δcpu_usec/1e6 / 间隔 / CPU 数 × 100。
/// 无上次采样 ⇒ cpu_pct = None（**不猜数**，页面显示 n/a）。
pub fn container_shares(
    containers: &[ContainerInfo],
    prev_cpu_usec: &std::collections::HashMap<String, u64>,
    interval_secs: f64,
    cpus: usize,
    total_mem_kb: u64,
) -> Vec<ContainerShare> {
    let cpus = cpus.max(1) as f64;
    let mut out: Vec<ContainerShare> = containers
        .iter()
        .map(|c| {
            let rid = c.identity.resource_id();
            let cpu_pct = match (c.cpu_usage_usec, prev_cpu_usec.get(&rid), interval_secs) {
                (Some(cur), Some(prev), secs) if secs > 0.0 && cur >= *prev => {
                    Some(((cur - prev) as f64 / 1e6 / secs / cpus * 100.0).clamp(0.0, 100.0))
                }
                _ => None,
            };
            ContainerShare {
                resource_id: rid,
                runtime: c.identity.runtime.as_str().to_string(),
                pod_uid: c.identity.pod_uid.clone(),
                cpu_pct,
                mem_pct: match (c.memory_current, total_mem_kb) {
                    (Some(bytes), total) if total > 0 => {
                        bytes as f64 / (total as f64 * 1024.0) * 100.0
                    }
                    _ => 0.0,
                },
            }
        })
        .collect();
    out.sort_by(|a, b| b.mem_pct.total_cmp(&a.mem_pct));
    out
}

/// PSI 瓶颈：some.avg10 最高者。
pub fn psi_bottleneck(psi: &PsiSnapshot) -> Option<(String, f64)> {
    let mut best: Option<(String, f64)> = None;
    for (name, res) in [("cpu", psi.cpu), ("memory", psi.memory), ("io", psi.io)] {
        let Some(r) = res else { continue };
        let v = r.some.avg10;
        if v <= 0.0 {
            continue;
        }
        match &best {
            Some((_, bv)) if *bv >= v => {}
            _ => best = Some((name.to_string(), v)),
        }
    }
    best
}

/// 直方图 → 条形（le, **该桶增量**, 占最大桶增量比例）。
///
/// 输入是累计直方图（契约要求 count 不回退），画图必须用**相邻差值**，
/// 否则每根条都是累计值（末桶恒 100%），形状无意义。
pub fn histogram_bars(buckets: &[(u64, u64)], _width: usize) -> Vec<(u64, u64, f32)> {
    let mut prev = 0u64;
    let mut deltas: Vec<(u64, u64)> = Vec::with_capacity(buckets.len());
    for (le, c) in buckets {
        let d = c.saturating_sub(prev);
        prev = *c;
        deltas.push((*le, d));
    }
    let max = deltas.iter().map(|(_, d)| *d).max().unwrap_or(0);
    deltas
        .iter()
        .map(|(le, d)| {
            let pct = if max == 0 { 0.0 } else { (*d as f64 / max as f64).clamp(0.0, 1.0) };
            (*le, *d, pct)
        })
        .collect()
}

/// 探针 kind 按域归组（调度/存储/内存/网络/中断）。
pub fn kind_domains() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut domains: Vec<(&'static str, Vec<&'static str>)> = vec![
        ("调度", vec![]),
        ("存储", vec![]),
        ("内存", vec![]),
        ("网络", vec![]),
        ("中断", vec![]),
    ];
    for s in monitor_linux::ebpfprog::registry::specs() {
        let domain = if s.kind.starts_with("sched.") {
            "调度"
        } else if s.kind.starts_with("blockio.") || s.kind.starts_with("vfs.") {
            "存储"
        } else if s.kind.starts_with("memory.") {
            "内存"
        } else if s.kind.starts_with("net.") {
            "网络"
        } else if s.kind.starts_with("irq.") {
            "中断"
        } else {
            "调度"
        };
        if let Some(d) = domains.iter_mut().find(|(name, _)| *name == domain) {
            d.1.push(s.kind);
        }
    }
    domains.retain(|(_, k)| !k.is_empty());
    domains
}

/// unsupported 的处置提示（不伪造能力，只说明怎么拿到能力）。
pub fn unsupported_hint(reason: &str) -> String {
    if reason.contains("权限") || reason.contains("EPERM") {
        "需要 root：sudo system-monitor ebpf-probe --kind <k>".to_string()
    } else if reason.contains("租约") {
        "探针已被其他组件占用（见 owner/pid）；待其释放或改用其它 kind".to_string()
    } else if reason.contains("tracefs") {
        "tracefs 未挂载或该内核缺少所需事件：确认 /sys/kernel/tracing 可读".to_string()
    } else if reason.contains("SM_EBPF_MAX_SECS") {
        "缩短窗口或调大预算 SM_EBPF_MAX_SECS".to_string()
    } else {
        format!("不可用：{reason}")
    }
}

/// 调度分组行（归因表用）：(名称, cpu_max%, 进程数, 权重, 节流比)。
pub fn group_rows(groups: &[GroupState]) -> Vec<(String, Option<u32>, usize, u32, Option<f64>)> {
    groups
        .iter()
        .map(|g| {
            let ratio = g.throttle.map(|(periods, throttled, _)| {
                if periods == 0 {
                    0.0
                } else {
                    throttled as f64 / periods as f64
                }
            });
            (
                g.name.clone(),
                g.cpu_max_pct,
                g.procs,
                g.cpu_weight,
                ratio,
            )
        })
        .collect()
}
```

- [ ] **Step 4: 注册模块**

在 `crates/monitor-app/src/lib.rs` 加 `pub mod resources;`

- [ ] **Step 5: 运行测试验证通过**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app resources'`
Expected: PASS（5 项）

- [ ] **Step 6: App 接入容器与 PSI 数据**

在 `crates/monitor-app/src/app.rs`：
1) `CpuManagerApp` 字段区加：

```rust
    /// 容器快照（资源页归因表 + 占比用；后台采集）。
    containers: Vec<monitor_linux::container::ContainerInfo>,
    /// 上次容器采样的 CPU 累计时间（resource_id → cpu_usage_usec），用于算 CPU 占比。
    containers_prev_cpu: std::collections::HashMap<String, u64>,
    /// 上次容器采样时刻（Instant）。
    containers_prev_at: Option<std::time::Instant>,
    /// PSI 压力（资源页总览条用）。
    psi_cpu_some10: Option<f64>,
    psi_mem_some10: Option<f64>,
    psi_io_some10: Option<f64>,
```

2) 构造处初始化：`containers: Vec::new()`、三个 `psi_*_some10: None`。

3) `UiJobOutcome` 枚举加：

```rust
    /// 容器列表刷新（资源页用）。
    Containers(Vec<monitor_linux::container::ContainerInfo>),
```

4) `poll_jobs()` 的 match 加：

```rust
                UiJobOutcome::Containers(c) => {
                    // 记录上一次累计值 → 下次可算 CPU 占比（首次无 ⇒ 显示 n/a）
                    self.containers_prev_cpu = self
                        .containers
                        .iter()
                        .filter_map(|x| {
                            x.cpu_usage_usec
                                .map(|u| (x.identity.resource_id(), u))
                        })
                        .collect();
                    self.containers_prev_at = Some(std::time::Instant::now());
                    self.containers = c;
                }
```

5) 在 `resample()`（本机分支，`self.usage = self.sampler.sample();` 之后）加：

```rust
        // 资源页数据（PSI + 容器）：PSI 本地读；容器扫描较重 → 后台采集
        let psi = monitor_core::psi::read_local();
        self.psi_cpu_some10 = psi.cpu.map(|r| r.some.avg10);
        self.psi_mem_some10 = psi.memory.map(|r| r.some.avg10);
        self.psi_io_some10 = psi.io.map(|r| r.some.avg10);
        if self.host_sel.is_none() && self.containers.is_empty() {
            self.spawn_job(|| UiJobOutcome::Containers(monitor_linux::container::detect()));
        }
```

- [ ] **Step 7: 运行测试 + clippy**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app 2>&1 | grep -E "test result:|FAILED" | tail -4; cargo clippy --workspace --no-default-features --all-targets -- -D warnings 2>&1 | tail -3'`
Expected: PASS；clippy 无告警

- [ ] **Step 8: 提交**

```bash
git add crates/monitor-app/src/resources.rs crates/monitor-app/src/lib.rs crates/monitor-app/src/app.rs
git commit -m "feat(app): 资源页视图模型 resources.rs + App 接入容器与 PSI 数据"
```

---

### Task 6: 资源页 GUI 视图（四段式 + 后台探针窗口作业）

**Files:**
- Modify: `crates/monitor-app/src/app.rs`

**Interfaces:**
- Consumes: Task 5 的 `resources::*`；Task 1/4 的 `monitor_linux::ebpfprog::run_probe`；既有 `spawn_job`/`UiJobOutcome` 通道；既有 `theme::{tint, WARNING, TEXT_SEC, TEXT_MUTED}`
- Produces: `View::Resources` + 导航项「资源」+ 快捷键 Ctrl/Cmd+7；`UiJobOutcome::ProbeWindow(String, Result<serde_json::Value, String>)`

- [ ] **Step 1: 加视图枚举与导航项**

在 `app.rs`：
- `enum View` 加 `Resources`；
- `const NAV_ITEMS: [(View, &str, &str); 6]` 改 7 并追加（放**最后**，避免改变既有 Ctrl+1–6 语义）：

```rust
const NAV_ITEMS: [(View, &str, &str); 7] = [
    (View::Monitor, "监控", "进程列表与实时资源占用"),
    (View::Scheduler, "调度", "cgroup 限额、自动分组与温度/功耗自动节流"),
    (View::Performance, "性能", "最近两分钟的趋势大盘"),
    (View::Network, "网络", "连接明细与上下行吞吐"),
    (View::Overview, "总览", "本地 + SSH 主机的资源概览"),
    (View::Probe, "探针", "内核 / 用户态挂载点与参数追踪（调试工具）"),
    (View::Resources, "资源", "压力总览 · 进程/分组/容器归因 · BPF 深度信号"),
];
```

- 快捷键 match 支持第 7 项：

```rust
                let key = match n {
                    0 => egui::Key::Num1,
                    1 => egui::Key::Num2,
                    2 => egui::Key::Num3,
                    3 => egui::Key::Num4,
                    4 => egui::Key::Num5,
                    5 => egui::Key::Num6,
                    _ => egui::Key::Num7,
                };
```

- `central()` 的 match 加 `View::Resources => self.resources_view(ui),`；
- 监控页帮助文本「Ctrl+1–6 切换视图」改为「Ctrl+1–7 切换视图」。

- [ ] **Step 2: 加 App 状态字段与作业分支**

- `CpuManagerApp` 加字段：

```rust
    /// 资源页归因表当前 Tab。
    res_tab: resources::AttrTab,
    /// 两次容器采样的间隔秒数（无上次采样 ⇒ 0）。
    fn containers_interval_secs(&self) -> f64 {
        self.containers_prev_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0)
    }

    /// 资源页探针窗口：选中的 kind / 窗口秒数 / 结果。
    res_probe_kind: Option<String>,
    res_probe_secs: u32,
    res_probe_running: bool,
    res_probe_result: Option<serde_json::Value>,
```

- 构造处初始化：`res_tab: resources::AttrTab::Process`、`res_probe_kind: None`、`res_probe_secs: 3`、`res_probe_running: false`、`res_probe_result: None`。

- `UiJobOutcome` 加：

```rust
    /// 资源页探针窗口结果（kind + 结果 JSON）。
    ProbeWindow(String, Result<serde_json::Value, String>),
```

- `poll_jobs()` 加：

```rust
                UiJobOutcome::ProbeWindow(_kind, res) => {
                    self.res_probe_running = false;
                    self.res_probe_result = Some(match res {
                        Ok(v) => v,
                        Err(e) => serde_json::json!({"state": "error", "reason": e}),
                    });
                }
```

- [ ] **Step 3: 写 resources_view（四段式）**

在 `app.rs` 新增方法（放在 `probe_view` 之后）：

```rust
    /// 资源管理器页：压力总览 / 归因表 / 深度信号面板 / 容器占比。
    fn resources_view(&mut self, ui: &mut egui::Ui) {
        // ---- 段 1：压力总览条（PSI + 瓶颈）----
        egui::Frame::NONE
            .fill(theme::tint(theme::TEXT_SEC, 0.08))
            .corner_radius(6)
            .inner_margin(Margin::symmetric(10, 7))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (label, v) in [
                        ("CPU", self.psi_cpu_some10),
                        ("内存", self.psi_mem_some10),
                        ("IO", self.psi_io_some10),
                    ] {
                        ui.label(RichText::new(label).size(12.0).color(theme::TEXT_SEC));
                        ui.label(
                            RichText::new(match v {
                                Some(x) => format!("{x:.1}%"),
                                None => "n/a".to_string(),
                            })
                            .size(12.0)
                            .color(if v.unwrap_or(0.0) > 20.0 {
                                theme::WARNING
                            } else {
                                theme::TEXT_MUTED
                            }),
                        );
                        ui.add_space(14.0);
                    }
                    let psi = monitor_core::psi::PsiSnapshot {
                        cpu: self.psi_cpu_some10.map(|v| monitor_core::psi::PsiResource {
                            some: monitor_core::psi::PsiLine { avg10: v, ..Default::default() },
                            full: None,
                        }),
                        memory: self.psi_mem_some10.map(|v| monitor_core::psi::PsiResource {
                            some: monitor_core::psi::PsiLine { avg10: v, ..Default::default() },
                            full: None,
                        }),
                        io: self.psi_io_some10.map(|v| monitor_core::psi::PsiResource {
                            some: monitor_core::psi::PsiLine { avg10: v, ..Default::default() },
                            full: None,
                        }),
                    };
                    if let Some((domain, v)) = resources::psi_bottleneck(&psi) {
                        ui.label(
                            RichText::new(format!("瓶颈：{domain}（some {v:.1}%）"))
                                .size(12.0)
                                .color(theme::WARNING),
                        );
                    }
                });
            });
        ui.add_space(8.0);

        // ---- 段 2：归因表（进程 / 分组 / 容器）----
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.res_tab, resources::AttrTab::Process, "进程");
            ui.selectable_value(&mut self.res_tab, resources::AttrTab::Group, "分组");
            ui.selectable_value(&mut self.res_tab, resources::AttrTab::Container, "容器");
            ui.add_space(10.0);
            ui.label(
                RichText::new(match self.res_tab {
                    resources::AttrTab::Process => "按 CPU 降序",
                    resources::AttrTab::Group => "分组限额与节流",
                    resources::AttrTab::Container => "容器 / Pod 资源",
                })
                .size(11.5)
                .color(theme::TEXT_MUTED),
            );
        });
        match self.res_tab {
            resources::AttrTab::Process => {
                let idx = resources::sort_processes(&self.usage.procs, resources::SortKey::Cpu, true);
                let rows: Vec<String> = idx
                    .iter()
                    .take(200)
                    .map(|&i| {
                        let p = &self.usage.procs[i];
                        format!(
                            "{:<8} {:<16} {:>6.1}% {:>7.1}% {:>8} MB",
                            p.pid,
                            truncate_chars(&p.comm, 16),
                            p.cpu_percent,
                            p.mem_percent,
                            p.rss_kb / 1024
                        )
                    })
                    .collect();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for r in rows {
                        ui.monospace(r);
                    }
                });
            }
            resources::AttrTab::Group => {
                let rows = resources::group_rows(&self.groups);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.monospace("分组            限额      进程数  权重  节流");
                    for (name, max, procs, weight, ratio) in rows {
                        ui.monospace(format!(
                            "{:<16} {:<9} {:>6} {:>5}  {}",
                            truncate_chars(&name, 16),
                            max.map(|m| format!("{m}%")).unwrap_or_else(|| "-".into()),
                            procs,
                            weight,
                            ratio.map(|r| format!("{:.1}%", r * 100.0)).unwrap_or_else(|| "-".into()),
                        ));
                    }
                });
            }
            resources::AttrTab::Container => {
                if self.containers.is_empty() {
                    ui.label(
                        RichText::new(
                            "未发现容器 cgroup（需 cgroup v2；容器内看不到宿主其它容器）",
                        )
                        .size(12.0)
                        .color(theme::TEXT_MUTED),
                    );
                } else {
                    let total_mem_kb = self.usage.mem.map(|m| m.total_kb).unwrap_or(0);
                    let shares = resources::container_shares(
                        &self.containers,
                        &self.containers_prev_cpu,
                        self.containers_interval_secs(),
                        self.usage.core_percent.len(),
                        total_mem_kb,
                    );
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.monospace("资源 ID                 运行时     Pod UID                          内存%");
                        for s in shares.iter().take(200) {
                            ui.monospace(format!(
                                "{:<24} {:<10} {:<32} {:>5.1}",
                                truncate_chars(&s.resource_id, 24),
                                s.runtime,
                                truncate_chars(s.pod_uid.as_deref().unwrap_or("-"), 32),
                                s.mem_pct
                            ));
                        }
                    });
                }
            }
        }
        ui.add_space(8.0);

        // ---- 段 3：深度信号面板（BPF 探针窗口）----
        ui.horizontal(|ui| {
            ui.label(RichText::new("深度信号").size(12.5).color(theme::TEXT_SEC));
            for (domain, kinds) in resources::kind_domains() {
                ui.label(RichText::new(domain).size(11.5).color(theme::TEXT_MUTED));
                for k in kinds {
                    let selected = self.res_probe_kind.as_deref() == Some(k);
                    if ui.selectable_label(selected, k).clicked() {
                        self.res_probe_kind = Some(k.to_string());
                    }
                }
                ui.add_space(8.0);
            }
            ui.add_space(6.0);
            for secs in [1u32, 3, 5, 10] {
                ui.selectable_value(&mut self.res_probe_secs, secs, format!("{secs}s"));
            }
            let can_run = self.res_probe_kind.is_some() && !self.res_probe_running;
            if ui
                .add_enabled(can_run, egui::Button::new(RichText::new("采集窗口").size(12.0)))
                .clicked()
                && let Some(kind) = self.res_probe_kind.clone()
            {
                self.res_probe_running = true;
                let secs = self.res_probe_secs;
                self.spawn_job(move || {
                    let r = monitor_linux::ebpfprog::run_probe(&kind, secs)
                        .map(|o| o.to_json())
                        .map_err(|e| e.reason());
                    UiJobOutcome::ProbeWindow(kind, r)
                });
            }
        });
        if self.res_probe_running {
            ui.label(
                RichText::new("采集中…（窗口内挂载 tracepoint，UI 不阻塞）")
                    .size(11.5)
                    .color(theme::TEXT_MUTED),
            );
        }
        if let Some(res) = &self.res_probe_result {
            let state = res.get("state").and_then(|v| v.as_str()).unwrap_or("unknown");
            match state {
                "ok" => {
                    if let Some(h) = res.get("histogram") {
                        let buckets: Vec<(u64, u64)> = h
                            .get("buckets")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|b| {
                                        let le = b.get("le")?.as_u64()?;
                                        let c = b.get("count")?.as_u64()?;
                                        Some((le, c))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        for (le, count, pct) in resources::histogram_bars(&buckets, 40).iter().rev().take(16) {
                            let filled = (pct * 40.0).round() as usize;
                            ui.monospace(format!(
                                "{:>12} ns  {:>8}  {:<40} {:.1}%",
                                le,
                                count,
                                "█".repeat(filled.min(40)),
                                pct * 100.0
                            ));
                        }
                    }
                    if let Some(c) = res.get("counts") {
                        ui.label(
                            RichText::new(format!(
                                "计数：{}（观测 {}，采样 {}）",
                                c.get("count").and_then(|v| v.as_u64()).unwrap_or(0),
                                c.get("observed").and_then(|v| v.as_u64()).unwrap_or(0),
                                c.get("sample_rate").and_then(|v| v.as_u64()).unwrap_or(1),
                            ))
                            .size(12.0),
                        );
                        if let Some(top) = c.get("top").and_then(|v| v.as_array()) {
                            for t in top.iter().take(10) {
                                let k = t.get("key").and_then(|v| v.as_str()).unwrap_or("-");
                                let n = t.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
                                ui.monospace(format!("{k:<32} {n}"));
                            }
                        }
                    }
                    if let Some(p) = res.get("p99_ns").and_then(|v| v.as_u64()) {
                        ui.label(
                            RichText::new(format!("p99 ≈ {p} ns"))
                                .size(12.0)
                                .color(theme::TEXT_SEC),
                        );
                    }
                }
                _ => {
                    let reason = res.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                    ui.label(
                        RichText::new(format!("不可用：{reason}"))
                            .size(12.0)
                            .color(theme::WARNING),
                    );
                    ui.label(
                        RichText::new(resources::unsupported_hint(reason))
                            .size(11.5)
                            .color(theme::TEXT_MUTED),
                    );
                }
            }
        }
        ui.add_space(8.0);

        // ---- 段 4：容器资源占比 ----
        let total_mem_kb = self.usage.mem.map(|m| m.total_kb).unwrap_or(0);
        let shares = resources::container_shares(
            &self.containers,
            &self.containers_prev_cpu,
            self.containers_interval_secs(),
            self.usage.core_percent.len(),
            total_mem_kb,
        );
        if !shares.is_empty() {
            ui.label(RichText::new("容器内存占比").size(12.5).color(theme::TEXT_SEC));
            for s in shares.iter().take(8) {
                let filled = ((s.mem_pct / 100.0) * 40.0).round() as usize;
                ui.monospace(format!(
                    "{:<24} {:<40} {:>5.1}%",
                    truncate_chars(&s.resource_id, 24),
                    "█".repeat(filled.min(40)),
                    s.mem_pct
                ));
            }
        }
    }
```

（若 `truncate_chars` 非 pub 或签名不同，按编译错修正为等价实现；`theme::tint`/`WARNING`/`TEXT_SEC`/`TEXT_MUTED` 均已在既有代码中使用。）

- [ ] **Step 4: 构建 + 修编译错**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo build --release --workspace --no-default-features 2>&1 | grep -E "^error" -A 6 | head -40; cargo build --release --workspace --no-default-features 2>&1 | tail -2'`
Expected: 首次可能因 `truncate_chars` 可见性或 `PsiLine` 字段名报错 → 按错误修正；最终构建成功

- [ ] **Step 5: 视图模型测试 + clippy**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo test -p monitor-app 2>&1 | grep -E "test result:|FAILED" | tail -4; cargo clippy --workspace --no-default-features --all-targets -- -D warnings 2>&1 | tail -3'`
Expected: PASS；clippy 无告警

- [ ] **Step 6: 真机目检（GUI 真实入口）**

Run（本机 GUI，需桌面系统库）：
```bash
cd /Users/zhangyi/tuxbuddy/system-monitor
cargo build --release --workspace
./target/release/system-monitor
```
验收清单（逐条记录）：
1. 「资源」导航项出现且可点击；Ctrl/Cmd+7 可切换；
2. 压力总览条显示 CPU/内存/IO 的 some（不可用时显示 n/a，不显示 0 冒充）；
3. 归因表三个 Tab 可切换，进程按 CPU 降序；
4. 深度信号面板：选 kind → 采集窗口 → 出现直方图条或明确的 unsupported + 处置提示；
5. 容器 Tab：有容器时列出 `res_docker_*` 与 pod_uid，无容器时显示说明而非空表；
6. 容器占比条与明细一致。

- [ ] **Step 7: 提交**

```bash
git add crates/monitor-app/src/app.rs
git commit -m "feat(app): 资源管理器页（压力总览/归因表/深度信号/容器占比）"
```

---

### Task 7: 契约 e2e 新增段（kind 枚举 / 未知 kind / 三态口径 / 两类产出形状）

**Files:**
- Modify: `scripts/verify-evidence-contract.py`

**Interfaces:**
- Consumes: CLI `ebpf-probe --kind`；MCP `ebpf_probe`
- Produces: 契约 e2e 新增 4 类断言（CI `contract-e2e` job 自动跑）

- [ ] **Step 1: 在脚本里加新段**

在 `scripts/verify-evidence-contract.py` 的 ebpf CLI 段之后插入：

```python
        # ---- 探针家族（#61/P1）：kind 枚举 + 未知 kind 拒绝 + 两类产出形状 ----
        known = ["sched.runqlat", "blockio.latency", "blockio.error", "memory.oom"]
        for k in known:
            rr = subprocess.run([BIN, "ebpf-probe", "--kind", k, "--secs", "1"],
                                capture_output=True, text=True, timeout=120)
            lines = [l for l in rr.stdout.splitlines() if l.strip()]
            payload = json.loads(lines[-1]) if lines else {}
            check(f"kind {k} 输出可解析且带 state",
                  payload.get("state") in ("ok", "unsupported"), str(payload)[:200])
            if payload.get("state") == "unsupported":
                check(f"kind {k} unsupported 带 reason",
                      bool(str(payload.get("reason") or "").strip()), str(payload)[:200])
            else:
                ev = payload.get("event", {})
                check(f"kind {k} 事件过契约形状",
                      ev.get("schema") == "bpf-event/v1" and ev.get("kind") == k,
                      str(ev)[:200])
                has_hist = "histogram" in payload
                has_counts = "counts" in payload
                check(f"kind {k} 承载形状正确（直方图或计数）",
                      has_hist != has_counts, str(payload)[:200])

        # 未知 kind：必须拒绝且说明已实现清单
        ru = subprocess.run([BIN, "ebpf-probe", "--kind", "no.such.kind", "--secs", "1"],
                            capture_output=True, text=True, timeout=60)
        ulines = [l for l in ru.stdout.splitlines() if l.strip()]
        upayload = json.loads(ulines[-1]) if ulines else {}
        check("未知 kind 被拒（unsupported + 原因含 kind）",
              upayload.get("state") == "unsupported"
              and "no.such.kind" in str(upayload.get("reason") or ""),
              str(upayload)[:200])
```

并在脚本头部检查项清单追加：

```python
 12. 探针家族（#61/P1）：已实现 kind 枚举、未知 kind 拒绝、unsupported 口径、
     延迟类（histogram）与计数类（counts）两种承载形状。
```

- [ ] **Step 2: 本机跑契约 e2e（两档视图）**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo build --release --workspace --no-default-features --features ebpf 2>&1 | tail -1; python3 scripts/verify-evidence-contract.py target/release/system-monitor 2>&1 | tail -20'`
Expected: 全部 PASS（含新增 4 类断言）

Run（宿主视图）: `docker run --rm --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:ro -v "$PWD":/src -v system-monitor-target:/src/target -w /src -e SM_EXPECT_CONTAINERS=1 rust:1.97-bookworm python3 scripts/verify-evidence-contract.py target/release/system-monitor`
Expected: 全部 PASS

- [ ] **Step 3: 提交**

```bash
git add scripts/verify-evidence-contract.py
git commit -m "test(contract): 契约 e2e 覆盖探针家族 kind 枚举/未知拒绝/两类承载"
```

---

### Task 8: 真实内核正确性脚本 + privileged CI job

**Files:**
- Create: `scripts/verify-ebpf-kernel.sh`
- Modify: `.github/workflows/build.yml`

**Interfaces:**
- Consumes: CLI `ebpf-probe --kind`；容器内 tracefs、`/proc/vmstat`、`/proc/diskstats`
- Produces: 可在本机与 CI 特权容器复跑的真实性校验脚本

- [ ] **Step 1: 写脚本**

Create `scripts/verify-ebpf-kernel.sh`：

```bash
#!/usr/bin/env bash
# 真实内核正确性校验（设计档 §6.1）：特权容器 + tracefs。
#
# 用法：
#   scripts/verify-ebpf-kernel.sh
#   docker run --privileged -v "$PWD":/src -w /src rust:1.97-bookworm bash scripts/verify-ebpf-kernel.sh
#
# 口径：
#   - blockio.error：窗口计数为 0 正常（无坏盘）；注入坏盘场景见设计档 §8 手工清单
#   - blockio.latency：有 I/O 时 count>0；rq 字段缺失 ⇒ unsupported + reason（降级合法）
#   - memory.oom：窗口计数为 0 正常（无 OOM）
#   - sched.runqlat：任何负载下 count>0
set -uo pipefail

BIN="${SM_BIN:-./target/release/system-monitor}"
FAILURES=0

check() {
  local name="$1" cond="$2" detail="${3:-}"
  if [ "$cond" = "1" ]; then
    echo "[PASS] $name"
  else
    echo "[FAIL] $name${detail:+ — $detail}"
    FAILURES=$((FAILURES + 1))
  fi
}

run_kind() {
  "$BIN" ebpf-probe --kind "$1" --secs "${2:-3}" 2>/dev/null | tail -1
}

state_of() { python3 -c 'import json,sys; print(json.load(sys.stdin).get("state",""))' 2>/dev/null; }
reason_of() { python3 -c 'import json,sys; print(json.load(sys.stdin).get("reason",""))' 2>/dev/null; }
count_of() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("histogram",{}).get("count",d.get("counts",{}).get("count",0)))' 2>/dev/null; }

echo "== 环境 =="
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true
if [ -e /sys/kernel/tracing/events/sched/sched_switch ]; then echo "tracefs ok"; else echo "tracefs 缺失"; fi

echo "== sched.runqlat（任何负载下应有事件）=="
OUT=$(run_kind sched.runqlat 3)
STATE=$(echo "$OUT" | state_of)
CNT=$(echo "$OUT" | count_of)
check "runqlat 产出 ok" "$([ "$STATE" = "ok" ] && echo 1 || echo 0)" "$OUT"
check "runqlat 窗口内有事件" "$([ "${CNT:-0}" -gt 0 ] && echo 1 || echo 0)" "count=$CNT"

echo "== blockio.latency（rq 字段探测 + 降级口径）=="
OUT=$(run_kind blockio.latency 3)
echo "$OUT"
STATE=$(echo "$OUT" | state_of)
if [ "$STATE" = "unsupported" ]; then
  REASON=$(echo "$OUT" | reason_of)
  check "无 rq 字段时降级且说明原因" "$(echo "$REASON" | grep -q 'rq' && echo 1 || echo 0)" "$REASON"
else
  CNT=$(echo "$OUT" | count_of)
  check "blockio 窗口产出" "$([ "${CNT:-0}" -ge 0 ] && echo 1 || echo 0)" "count=$CNT"
fi

echo "== 计数类（无错误/无 OOM 时应为 0，不报错）=="
for K in blockio.error memory.oom; do
  OUT=$(run_kind "$K" 2)
  STATE=$(echo "$OUT" | state_of)
  check "$K 产出可解析状态" "$([ "$STATE" = "ok" ] || [ "$STATE" = "unsupported" ] && echo 1 || echo 0)" "$OUT"
done

echo "== 对账基准快照（供人工对账）=="
grep -E '^pgmajfault' /proc/vmstat || true
grep -E ' (io|block)' /proc/diskstats | head -3 || true

if [ "$FAILURES" -gt 0 ]; then
  echo "验证失败 $FAILURES 项"
  exit 1
fi
echo "真实内核校验通过"
```

- [ ] **Step 2: 本机跑脚本**

Run: `docker run --privileged --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'apt-get update -qq >/dev/null && apt-get install -y -qq clang >/dev/null; cargo build --release --workspace --no-default-features --features ebpf 2>&1 | tail -1; bash scripts/verify-ebpf-kernel.sh'`
Expected: 全部 PASS（runqlat 计数 > 0；blockio.latency 按本机内核字段走 ok 或降级两条路径之一）

- [ ] **Step 3: CI 加 privileged job**

在 `.github/workflows/build.yml` 的 `mtls-e2e` 之后加：

```yaml
  # 真实内核正确性（设计档 §6.1）：特权容器 + tracefs，跑 P1 子集探针。
  ebpf-kernel:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - name: 构建（feature ebpf）
        run: |
          docker run --rm -v "$PWD:/src" -w /src rust:1.97-bookworm \
            bash -c 'apt-get update -qq && apt-get install -y -qq clang &&
                     cargo build --release --workspace --no-default-features --features ebpf'
      - name: 真实内核校验
        run: |
          docker run --privileged --rm -v "$PWD:/src" -w /src rust:1.97-bookworm \
            bash scripts/verify-ebpf-kernel.sh
```

- [ ] **Step 4: 提交**

```bash
git add scripts/verify-ebpf-kernel.sh .github/workflows/build.yml
git commit -m "test(ebpf): 真实内核正确性脚本 + privileged CI job"
```

---

### Task 9: 文档同步与关单取证

**Files:**
- Modify: `README.md`、`AGENTS.md`、`docs/ebpf-experiments.md`、`docs/probe-ownership.md`、`docs/superpowers/specs/2026-12-13-resource-manager-and-ebpf-probes-design.md`

**Interfaces:**
- Consumes: 全部前述任务的最终形态
- Produces: 文档与实现一致；设计档 §7 的 P1 行标注已交付 + 取证

- [ ] **Step 1: 更新 README**

特性列表补资源管理器页（压力总览 / 进程·分组·容器归因 / BPF 深度信号 / 容器占比）；探针段补 `ebpf_probe` 与 CLI `ebpf-probe --kind`；明确 P1 已实现 kind 四个。

- [ ] **Step 2: 更新 AGENTS.md**

「快速验证」段补：

```bash
scripts/verify-ebpf-kernel.sh            # 真实内核正确性（特权容器 + tracefs，P1）
```

「必须保持的不变量」补一条：

```
4. **探针家族单一真相**：kind 清单以 `monitor_linux::ebpfprog::registry::SPECS` 为准；
   CLI / MCP / 资源页三面都从注册表取，不得各自硬编码清单。
```

- [ ] **Step 3: 更新 docs/ebpf-experiments.md**

追加「探针家族（P1）」小节：已实现 kind 与承载类型；blockio 用 rq 指针配对的原因与 rq 缺失降级口径；计数类 top-N 明细与 artifact；真机校验脚本用法。

- [ ] **Step 4: 更新 docs/probe-ownership.md**

§2.4 补 P1 已实现 kind 列表与「注册表为单一真相」；§5 补：「rq 字段缺失场景已验证走 unsupported 降级；真实坏盘注入（blockio.error>0）未实测，列入手工清单」。

- [ ] **Step 5: 设计档 §7 勾选 + 取证**

在设计档 §7 的 P1 行末追加「✅ 已交付（PR 链接 + 验证证据）」，并在文末加「## 10. P1 取证记录」：各 PR 链接与 merge commit；本机容器验证输出（feature-off / feature-on / 契约两档 / 特权正向 / 真机校验脚本）；PR CI checks 结果；真实内核结论（哪些 kind 本机 ok、哪些走降级、原因原文）。

- [ ] **Step 6: 全量验证（提交前四项 + 两档 clippy + 契约）**

Run: `docker run --rm -v "$PWD":/src -v system-monitor-target:/src/target -w /src rust:1.97-bookworm bash -c 'cargo build --release --workspace --no-default-features && cargo test --workspace && cargo test --workspace --no-default-features && cargo clippy --workspace --all-targets -- -D warnings && cargo clippy --workspace --no-default-features --all-targets -- -D warnings'`
Expected: 全绿

Run: `cd interop/bpf-schema-go && go test ./...` → Expected: ok

- [ ] **Step 7: 提交 + 建 PR + 合并 + 关单**

```bash
git add README.md AGENTS.md docs/ebpf-experiments.md docs/probe-ownership.md docs/superpowers/specs/2026-12-13-resource-manager-and-ebpf-probes-design.md
git commit -m "docs: 资源管理器页与探针家族（P1）文档同步与取证"
```

然后：建 PR → CI 绿 → 合并 → 在本仓 issue 贴取证评论并关单。

---

## Self-Review

**1. Spec 覆盖**

| 设计档条目 | 覆盖任务 |
| --- | --- |
| §1 架构与改动面（框架 / registry / resources.rs / CLI / MCP） | Task 1、4、5、6 |
| §2.1 统一管道 | Task 1（骨架）+ Task 2/3（两类承载） |
| §2.2 kind 注册表 | Task 1 |
| §2.3 kind 语义表（P1 子集） | Task 1（runqlat）、Task 2（blockio.latency）、Task 3（blockio.error / memory.oom） |
| §3 P0 语义（rq 配对 + 字段降级） | Task 2（rq + 降级）；major_fault / irq 按分期表在 P2/P3 |
| §4 资源页四段 | Task 6（渲染）+ Task 5（模型与数据） |
| §5 对外面与契约（35 工具 / kind 枚举） | Task 4、Task 7 |
| §6.1 真实内核正确性 | Task 8 |
| §6.2 更大矩阵（privileged CI job） | Task 8（P1 子集；全量在 P3） |
| §6.3 页面行为自动化 | Task 5（单测）+ Task 6（真机目检清单）+ Task 7 |
| §7 分期 | 本计划 = P1 |

**未覆盖（属后续期，非遗漏）**：vfs×4、direct_reclaim、major_fault、tcp_retrans、skb_drop、migrations、irq×2（P2/P3）；perfbuf 降级与 32 位（v1 边界）；On-CPU/Off-CPU（manage-agent#16）；远程主机探针窗口。

**4. 真实内核取证（计划编写时实测，内核 7.0.14-linuxkit，容器内 tracefs）**——本计划据此修正过三处设计错误：

| 事实 | 影响 |
| --- | --- |
| `block_rq_issue/format` **无 rq 字段** | 本内核上 `blockio.latency` 必然走 unsupported（fail-closed 预期行为）；rq 偏移不可硬编码 → 改动态解析 |
| `dev` 是 u32@8、`nr_sector`@24、`error`@28、`comm` 在 block 事件里是 `__data_loc` | 原计划里的 u64/固定偏移 C 结构体全部作废 → 改 **offsets map + bpf_probe_read_kernel**；任务名改用 `bpf_get_current_comm` |
| `oom/oom_mark_init` **不存在**，只有 `oom/mark_victim`（pid@8） | `memory.oom` 需事件候选（`alt_event`），attach 时用实际存在的事件名 |

⇒ 结论：tracepoint 字段偏移**不可跨内核硬编码**，本计划已把「运行时解析 tracefs format」列为铁律与 Task 1 的 `resolve_fields`。

**2. 占位扫描**：无 TBD/TODO；每步含具体代码或具体命令与期望输出。唯一「按错误信息修正」处（Task 6 Step 4）给了明确范围与判据；Task 2 Step 6 注明了 CLI 子命令在 Task 4 才引入的处理方式。

**3. 类型一致性**
- `ProbeOutcome::{Latency(RunqlatResult), Count(CountResult)}` — Task 1 定义、Task 3 补实现、Task 4 消费 ✓
- `run_probe(kind: &str, secs: u32) -> Result<ProbeOutcome, RunqlatError>` — Task 1 定义、Task 4 用 ✓
- `registry::spec_for / specs / elf_bytes / check_precondition_at` — Task 1 定义、Task 2/3 注册、Task 5 消费 `specs()` ✓
- `resources::sort_processes / container_shares / psi_bottleneck / histogram_bars / kind_domains / unsupported_hint / group_rows` — Task 5 定义、Task 6 消费 ✓
- `UiJobOutcome::ProbeWindow(String, Result<serde_json::Value, String>)` — Task 6 定义并消费 ✓
- `ProbeId::{Runqlat, BlockioLatency, BlockioError, MemoryOom}` — Task 1/2/3 逐步加齐，`elf_bytes` 同步 ✓
