//! 离线诊断复盘报告（#85）：从已持久化的诊断会话生成脱敏 Markdown。
//!
//! 设计边界（与仓库不变量对齐）：
//! - 纯函数：本模块无 IO、无网络、无系统副作用。会话由调用方只读加载
//!   （[`crate::diagnose::load_session_file`]），本模块不写会话存储、
//!   不触发任何采集或恢复执行。
//! - 白名单输出：报告模型只按白名单字段构造。自由文本（fact / hypothesis /
//!   reason / 方案描述 / 回滚 / 验证指标 / 验证说明）经 [`sanitize_text`]
//!   脱敏后保留；执行回显（`execution.message`，被批准命令在主机上的真实
//!   输出，内容不可控）缺省不导出，显式打开
//!   [`ReportOptions::include_exec_output`] 后同样先脱敏再输出；原始命令
//!   （plans.command）、环境变量值、凭据、审批令牌、制品正文与 `artifact_ref`
//!   整体不进报告。
//! - 资源代号：`resource_id`（可能内嵌 user@host）在报告内一律替换为稳定
//!   代号 `r-01`、`r-02`…（按证据首次出现顺序分配，同一资源全报告同一代号，
//!   同名进程分属不同资源时靠代号区分）；代号表不回显原始 resource_id。
//! - 不伪造数据：缺测一律写作「—」并保留 `quality` 与 `reason`；假设恒标注
//!   为推断（未经证实），不因置信度高升级为结论；未完成阶段显式列出。

use std::collections::HashSet;

use serde_json::Value;

use monitor_core::evidence::{self, Quality};

use crate::diagnose::{DiagnosticSession, Evidence, ExecutionResult, Phase};

/// 报告导出选项（[`Default`] = 最小导出面）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReportOptions {
    /// 是否导出执行回显（`execution.message`）。回显是被批准的诊断命令在
    /// 主机上的实际输出（进程列表、连接端点、日志片段等），内容不可控，
    /// 是报告里自由度最高的文本——缺省不导出，只保留成败与时间；显式打开
    /// 后仍先经 [`sanitize_text`] 脱敏。
    pub include_exec_output: bool,
}

/// 生成脱敏 Markdown 报告（最小导出面：不含执行回显）。
///
/// `generated_at_unix` 由调用方注入（确定性入口）：CLI 传当前时刻，
/// 测试/文档示例传固定时刻，保证同一会话存档渲染结果逐字节一致。
pub fn render_report(session: &DiagnosticSession, generated_at_unix: u64) -> String {
    render_report_with(session, generated_at_unix, &ReportOptions::default())
}

/// 按 [`ReportOptions`] 生成脱敏 Markdown 报告。
pub fn render_report_with(
    session: &DiagnosticSession,
    generated_at_unix: u64,
    opts: &ReportOptions,
) -> String {
    // ---- 资源代号：按证据首次出现顺序分配（确定性）----
    let mut resource_ids: Vec<String> = Vec::new();
    for e in &session.evidences {
        if !resource_ids.contains(&e.resource_id) {
            resource_ids.push(e.resource_id.clone());
        }
    }
    let redactor = Redactor::new(session, &resource_ids);

    // ---- 证据按资源分组；组内按时间升序（缺时间戳的排最后；稳定排序）----
    let mut grouped: Vec<(String, Vec<&Evidence>)> = resource_ids
        .iter()
        .map(|rid| (rid.clone(), Vec::new()))
        .collect();
    for e in &session.evidences {
        if let Some(slot) = grouped.iter_mut().find(|(rid, _)| rid == &e.resource_id) {
            slot.1.push(e);
        }
    }
    for (_, list) in grouped.iter_mut() {
        list.sort_by_key(|e| (e.ts_unix == 0, e.ts_unix, e.id));
    }

    let mut out = String::new();

    // ---- 报告头 ----
    out.push_str("# 诊断复盘报告（脱敏）\n\n");
    out.push_str(&format!("- 会话：{}\n", session.id));
    out.push_str(&format!(
        "- 会话创建：{}（UTC）\n",
        evidence::rfc3339_utc(session.created_at())
    ));
    out.push_str(&format!(
        "- 报告生成：{}（UTC）\n",
        evidence::rfc3339_utc(generated_at_unix)
    ));
    out.push_str(&format!(
        "- 会话状态：{}（{}）\n",
        session.phase.as_str(),
        phase_label(session.phase)
    ));
    let mut times: Vec<u64> = session
        .evidences
        .iter()
        .map(|e| e.ts_unix)
        .filter(|t| *t > 0)
        .collect();
    times.sort_unstable();
    let window = match times.first().zip(times.last()) {
        Some((first, last)) => format!(
            "{} ～ {}（UTC）",
            evidence::rfc3339_utc(*first),
            evidence::rfc3339_utc(*last)
        ),
        None => "（无证据时间记录）".to_string(),
    };
    out.push_str(&format!("- 证据时间窗：{window}\n"));
    out.push_str("- 来源：本机诊断会话存档，只读导出；生成过程不联网、不采集、不改动会话。\n\n");
    out.push_str(
        "> 白名单输出：原始命令与执行参数、环境变量、凭据、审批令牌、制品正文与真实主机/账号标识不进入报告；\n\
         > 资源一律使用本报告内的代号（r-01…）。自由文本中命中的敏感片段以「[已隐去]」/「[已隐去标识]」标注。\n\n",
    );

    // ---- 资源代号表（不回显原始 resource_id）----
    out.push_str("## 资源代号\n\n");
    if resource_ids.is_empty() {
        out.push_str("（本会话无证据记录）\n\n");
    } else {
        out.push_str("| 代号 | 证据数 | 有效 | 过期 | 不可用 | 错误 | 涉及指标 |\n");
        out.push_str("|------|--------|------|------|--------|------|----------|\n");
        for (idx, (_rid, list)) in grouped.iter().enumerate() {
            let mut kinds: Vec<&str> = list.iter().map(|e| e.kind.as_str()).collect();
            kinds.sort_unstable();
            kinds.dedup();
            let mut c = [0usize; 4];
            for e in list {
                c[quality_slot(e.quality)] += 1;
            }
            out.push_str(&format!(
                "| r-{:02} | {} | {} | {} | {} | {} | {} |\n",
                idx + 1,
                list.len(),
                c[0],
                c[1],
                c[2],
                c[3],
                md_cell(&kinds.join("、"))
            ));
        }
        out.push('\n');
    }

    // ---- 分资源详情 ----
    let mut hypothesis_no = 0usize;
    for (idx, (_rid, list)) in grouped.iter().enumerate() {
        out.push_str(&format!("## 资源 r-{:02}\n\n", idx + 1));

        // 现象（自由文本，已脱敏）
        out.push_str("### 现象（自由文本，已脱敏）\n\n");
        let mut fact_lines = 0usize;
        for e in list {
            if e.fact.trim().is_empty() {
                continue;
            }
            fact_lines += 1;
            out.push_str(&format!(
                "- {}（{}）：{}\n",
                evidence::evidence_id(e.id),
                time_label(e.ts_unix),
                redactor.clean(&e.fact)
            ));
        }
        if fact_lines == 0 {
            out.push_str("（无自由文本现象记录）\n");
        }
        out.push('\n');

        // 观测读数（结构化白名单字段）
        out.push_str("### 观测读数\n\n");
        out.push_str("| 证据 | 时间（UTC） | 指标 | 读数 | 单位 | 窗口 | 质量 | 说明 |\n");
        out.push_str("|------|------------|------|------|------|------|------|------|\n");
        for e in list {
            let unit = e.unit.as_deref().map(md_cell).unwrap_or_else(|| "—".into());
            let win = e
                .window
                .as_deref()
                .map(md_cell)
                .unwrap_or_else(|| "—".into());
            let quality_cell = match e.quality {
                Quality::Valid => "有效",
                Quality::Stale => "过期",
                Quality::Unsupported => "不可用",
                Quality::Error => "错误",
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
                evidence::evidence_id(e.id),
                time_cell(e.ts_unix),
                md_cell(&e.kind),
                value_cell(e.value.as_ref(), &redactor),
                unit,
                win,
                quality_cell,
                md_cell(&remark_cell(e, &redactor)),
            ));
        }
        out.push('\n');

        // 假设与置信度（恒为推断，未经证实）
        let hyps: Vec<&&Evidence> = list.iter().filter(|e| e.hypothesis.is_some()).collect();
        out.push_str("### 假设与置信度（均为推断，未经证实）\n\n");
        if hyps.is_empty() {
            out.push_str("（该资源未产生假设）\n\n");
        } else {
            for e in hyps {
                hypothesis_no += 1;
                let hyp = e.hypothesis.as_deref().unwrap_or_default();
                let mut cite = format!("依据 {}", evidence::evidence_id(e.id));
                if e.ts_unix > 0 {
                    cite.push_str(&format!("，{}", evidence::rfc3339_utc(e.ts_unix)));
                }
                if let Some(w) = e.window.as_deref() {
                    cite.push_str(&format!("，窗口 {w}"));
                }
                out.push_str(&format!(
                    "- H{}（置信度：{}；{}）：{}（未经证实）\n",
                    hypothesis_no,
                    e.confidence.as_str(),
                    cite,
                    redactor.clean(hyp)
                ));
            }
            out.push('\n');
        }
    }

    // ---- 已执行动作摘要（不含原始命令与执行参数）----
    out.push_str("## 已执行动作摘要\n\n");
    let mut plans: Vec<_> = session.plans.values().collect();
    plans.sort_by_key(|p| (p.id, p.hash));
    if plans.is_empty() {
        out.push_str("（无动作记录）\n\n");
    } else {
        for (i, p) in plans.iter().enumerate() {
            out.push_str(&format!(
                "- 动作 A{}（风险 {}）：{}\n",
                i + 1,
                p.risk.as_str(),
                redactor.clean(&p.description)
            ));
            let cites: Vec<String> = p
                .evidence_ids
                .iter()
                .map(|ev_id| {
                    let code = session
                        .evidences
                        .iter()
                        .find(|e| evidence::evidence_id(e.id) == *ev_id)
                        .map(|e| {
                            resource_ids
                                .iter()
                                .position(|rid| rid == &e.resource_id)
                                .map(|i| format!("r-{:02}", i + 1))
                                .unwrap_or_else(|| "（未归类）".into())
                        })
                        .unwrap_or_else(|| "（代号未分配）".into());
                    format!("{ev_id}（资源 {code}）")
                })
                .collect();
            if !cites.is_empty() {
                out.push_str(&format!("  - 引用证据：{}\n", cites.join("、")));
            }
            if !p.verify_metric.trim().is_empty() {
                out.push_str(&format!(
                    "  - 预期验证指标：{}\n",
                    redactor.clean(&p.verify_metric)
                ));
            }
            if !p.rollback.trim().is_empty() {
                out.push_str(&format!("  - 回滚：{}\n", redactor.clean(&p.rollback)));
            }
            match session.approved {
                Some((hash, at)) if hash == p.hash => {
                    out.push_str(&format!(
                        "  - 审批：已审批（{}）\n",
                        evidence::rfc3339_utc(at)
                    ));
                    match session.execution.as_ref() {
                        Some(ex) => out.push_str(&format!(
                            "  - 执行：{}（{}）：{}\n",
                            if ex.ok { "成功" } else { "失败" },
                            evidence::rfc3339_utc(ex.at_unix),
                            exec_text(ex, opts, &redactor)
                        )),
                        None => out.push_str("  - 执行：未执行（无执行记录）\n"),
                    }
                }
                _ => out.push_str("  - 审批：未审批\n"),
            }
        }
        out.push('\n');
    }
    // 执行结果存在但未关联到任何已审批计划（存档异常）：如实呈现，不强行归因。
    let approved_hash_linked = session
        .approved
        .is_some_and(|(h, _)| plans.iter().any(|p| p.hash == h));
    if let Some(ex) = session.execution.as_ref().filter(|_| !approved_hash_linked) {
        out.push_str(&format!(
            "- 执行结果（存档未关联到已审批计划）：{}（{}）：{}\n\n",
            if ex.ok { "成功" } else { "失败" },
            evidence::rfc3339_utc(ex.at_unix),
            exec_text(ex, opts, &redactor)
        ));
    }

    // ---- 验证结果 ----
    out.push_str("## 验证结果\n\n");
    match session.verify_note.as_deref() {
        Some(note) if !note.trim().is_empty() => {
            out.push_str(&format!("- 复采验证：{}\n", redactor.clean(note)));
        }
        _ => out.push_str("- 复采验证：未完成（存档中没有验证说明）\n"),
    }
    out.push('\n');

    // ---- 会话状态与未完成阶段 ----
    out.push_str("## 会话状态与未完成阶段\n\n");
    out.push_str(&format!(
        "- 会话状态：{}（{}）\n",
        session.phase.as_str(),
        phase_label(session.phase)
    ));
    let milestones = [
        ("采集", !session.evidences.is_empty()),
        ("方案", !session.plans.is_empty()),
        ("审批", session.approved.is_some()),
        ("执行", session.execution.is_some()),
        (
            "验证",
            session.verify_note.is_some() || session.phase == Phase::Done,
        ),
        ("归档", session.phase == Phase::Done),
    ];
    let unfinished: Vec<&str> = milestones
        .iter()
        .filter(|(_, done)| !done)
        .map(|(name, _)| *name)
        .collect();
    let prefix = if session.phase == Phase::Aborted {
        "会话已中止；未完成阶段："
    } else {
        "未完成阶段："
    };
    if unfinished.is_empty() {
        out.push_str("- 未完成阶段：无（会话已归档）\n");
    } else {
        out.push_str(&format!("- {prefix}**{}**\n", unfinished.join("、")));
    }
    out.push_str(
        "- 说明：未完成阶段以存档记录如实标示，不推断中断之后的结果；假设不因置信度升高当作结论。\n\n",
    );

    // ---- 数据边界 ----
    out.push_str("## 数据边界（白名单外内容未导出）\n\n");
    out.push_str(
        "- 原始命令与执行参数（plans.command）：未导出（自由文本中逐字出现的已批准命令同样隐去）\n",
    );
    if opts.include_exec_output {
        out.push_str(
            "- 执行回显（execution.message）：已按要求导出，内容经脱敏；\n  逐字回显的原始命令已隐去，改写后回显的命令无法识别——外发前请人工复核\n",
        );
    } else {
        out.push_str(
            "- 执行回显（execution.message）：未导出（缺省；加 --include-exec-output 导出脱敏后的回显）\n",
        );
    }
    out.push_str("- 自由文本中的凭据、令牌（含审批令牌）、私钥块、环境变量值、用户目录路径：命中即以「[已隐去]」标注\n");
    out.push_str("- 真实主机/账号标识：resource_id 一律替换为本报告代号；自由文本中命中的标识、IP 地址与域名形式的主机名以「[已隐去标识]」标注\n");
    out.push_str("- 产物正文与产物引用（artifact_ref）：未导出\n");
    out.push_str("- 缺测不补 0：无读数的位置一律为「—」并保留质量与原因\n");
    out.push_str("- 假设不因置信度升级为结论：是否证实只取决于验证记录\n");
    out
}

// ---------- 脱敏（白名单之外的自由文本经此函数后进报告） ----------

/// 秘密键（小写；同一起点长的在前，避免 `sig` 抢先命中 `signature`、
/// `auth` 抢先命中 `authorization`）。
const SECRET_KEYS: [&str; 15] = [
    "authorization",
    "approval_token",
    "private_key",
    "access_key",
    "credential",
    "signature",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "sig",
    "token",
    "auth",
    "pwd",
];

/// 已知凭据的发行方前缀：命中即整段隐去（无键名语境也可识别）。
const TOKEN_PREFIXES: [&str; 13] = [
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "glpat-",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "sk-live-",
    "sk-ant-",
    "sk-proj-",
];

/// 域名形式主机名的末段（常见 TLD 与内网命名后缀）。
const HOST_SUFFIXES: [&str; 25] = [
    "com", "net", "org", "io", "cn", "dev", "cloud", "ai", "co", "me", "info", "local", "lan",
    "internal", "corp", "intranet", "home", "arpa", "k8s", "svc", "example", "test", "staging",
    "prod", "cluster",
];

/// 单字停用词：resource_id 拆段后不做种子（避免误伤常见叙述词）。
const SEED_STOPWORDS: [&str; 8] = [
    "res", "local", "user", "root", "admin", "system", "monitor", "host",
];

/// 从会话内出现过的 resource_id 收集「主机/账号标识种子」。
///
/// `resource_id_for_host` 把 `user@host` 折叠成 `res_<seg>_<seg>`，这里反过来
/// 拆段：相邻段拼接覆盖 `root@pi-01 → res_root_pi_01 → "pi_01"`；单段（≥3、
/// 含字母、非停用词）覆盖裸账号/主机词。纯数字段不收（噪声太大）。
pub fn host_token_seeds(resource_ids: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for rid in resource_ids {
        if rid.is_empty() || rid == "res_local" {
            continue;
        }
        let body = rid.strip_prefix("res_").unwrap_or(rid);
        let segs: Vec<&str> = body.split('_').filter(|s| !s.is_empty()).collect();
        for i in 0..segs.len() {
            for j in (i + 1)..segs.len() {
                let joined = segs[i..=j].join("_");
                if joined.chars().any(|c| c.is_ascii_alphabetic()) {
                    out.push(joined);
                }
            }
        }
        for s in &segs {
            if s.chars().count() >= 3
                && s.chars().any(|c| c.is_ascii_alphabetic())
                && !SEED_STOPWORDS.contains(s)
            {
                out.push((*s).to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// 自由文本脱敏（无 regex 依赖，手工扫描；规则与样本见单元测试）：
///
/// 1. `Bearer <token>`：值隐去（先于键值规则跑，避免 `Authorization: Bearer x`
///    的值被键值规则截断在 `Bearer` 处而漏掉真正的令牌）。
/// 2. PEM 块（`-----BEGIN … -----` 至 `-----END … -----`）：整块隐去——私钥
///    正文是 base64，不带任何键名语境。
/// 3. 无键名语境的已知凭据：按发行方前缀识别（`ghp_…`、`github_pat_…`、
///    `glpat-…`、`xox[abp]-…`、`sk-live-…`、`sk-ant-…`、`AKIA`/`ASIA…`、
///    `AIza…`）、JWT（`eyJ….eyJ….…`）、Slack webhook 路径；令牌整体隐去。
/// 4. 秘密键值：`password=…` / `token: …` / `approval_token=…` / `signature=…`
///    等的值整体隐去；无分隔符时仅当值 token 含数字才隐去（如
///    `token v1.9f8e…`），避免误伤叙述。
/// 5. 大写环境变量赋值：`LD_PRELOAD=/tmp/x.so` 值隐去；纯数字/百分比读数
///    （`CPU=95%`）保留，避免把指标读数当环境变量抹掉。
/// 6. `user[:pass]@host`：整段替换为「[已隐去标识]」。
/// 7. 用户目录路径：`/home/<user>/…`、`/Users/<user>/…` 的用户名段隐去
///    （系统路径 `/proc`、`/var/log` 等不含个人标识，保留）。
/// 8. IP 与 MAC 地址：替换为「[已隐去标识]」（`127.0.0.1`、`0.0.0.0`、`::`、
///    `::1` 不标识环境，保留）。四段十进制的版本号（如 OpenSSL `1.1.1.1`）
///    会被一并隐去——宁可多隐。
/// 9. 域名形式的主机名（末段为常见后缀，如 `mirror.corp.example.internal`）：
///    替换为「[已隐去标识]」——覆盖不属于本会话 resource_id 的主机。
/// 10. 主机标识种子：与 resource_id 同源的主机/账号词（含 `pi-01`、`prod.db`
///     等分隔变体）替换为「[已隐去标识]」。
///
/// 脱敏按形态识别，无法穷举所有敏感信息：既无键名、也不呈已知形态的自由
/// 文本会原样保留——这是执行回显缺省不导出的原因。
pub fn sanitize_text(text: &str, host_tokens: &[String]) -> String {
    let s = mask_bearer(text);
    let s = mask_pem_blocks(&s);
    let s = mask_known_tokens(&s);
    let s = mask_secret_values(&s);
    let s = mask_env_assignments(&s);
    let s = mask_at_identities(&s);
    let s = mask_home_paths(&s);
    let s = mask_ipv4(&s);
    let s = mask_ipv6_and_mac(&s);
    let s = mask_hostnames(&s);
    mask_seeded_tokens(&s, host_tokens)
}

/// 报告内自由文本的脱敏上下文：主机标识种子 + 已批准命令原文。
struct Redactor {
    host_seeds: Vec<String>,
    /// 各已批准 exec 命令的 shell 原文，长的在前。
    commands: Vec<String>,
}

impl Redactor {
    fn new(session: &DiagnosticSession, resource_ids: &[String]) -> Self {
        Self {
            host_seeds: host_token_seeds(resource_ids),
            commands: command_seeds(session),
        }
    }

    /// 自由文本统一出口：先隐去逐字出现的原始命令，再按形态脱敏。
    fn clean(&self, text: &str) -> String {
        sanitize_text(&mask_command_echo(text, &self.commands), &self.host_seeds)
    }
}

/// 已批准 exec 命令的 shell 原文（`command_json.cmd`）。只取命令行本身：
/// `cg_set` 等方案的参数（分组名等）常被方案描述与假设以普通词提及，进了种子
/// 会把正当叙述也抹掉。
fn command_seeds(session: &DiagnosticSession) -> Vec<String> {
    let mut out: Vec<String> = session
        .plans
        .values()
        .filter_map(|p| p.command_json.get("cmd").and_then(Value::as_str))
        .filter(|s| s.trim().len() >= 4)
        .map(str::to_string)
        .collect();
    // 长的在前：短种子先替换会把长种子的命中打散
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out.dedup();
    out
}

/// 文本中逐字出现的原始命令整条隐去。shell 报错（`bash: line 1: <cmd>:
/// command not found`）、`set -x`、工具回打 argv、验证说明「已执行 <cmd>」都会
/// 把命令带进存档；改写后（换行、引号变化）再出现则无法识别。
fn mask_command_echo(text: &str, commands: &[String]) -> String {
    let mut out = text.to_string();
    for cmd in commands {
        if out.contains(cmd.as_str()) {
            out = out.replace(cmd.as_str(), "[已隐去]");
        }
    }
    out
}

fn mask_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN") {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        // 结束位置 = `-----END` 之后的第一个 `-----`（标签行结尾）；找不到就隐到文末
        let end = tail.find("-----END").and_then(|e| {
            let after = e + "-----END".len();
            tail[after..]
                .find("-----")
                .map(|c| after + c + "-----".len())
        });
        out.push_str("[已隐去]");
        match end {
            Some(end) => rest = &tail[end..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// 「凭据 token」字符集：字母数字与令牌/URL 里常见的连接符。
fn is_token_ch(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '~' | '/' | '+' | '=' | ':')
}

/// 无键名语境的已知凭据判定（见 [`sanitize_text`] 第 3 条）。
fn is_known_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if TOKEN_PREFIXES.iter().any(|p| {
        tok.starts_with(p)
            && tok.len() >= p.len() + 8
            && tok[p.len()..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }) {
        return true;
    }
    // AWS Access Key ID / 临时凭据 ID：20 位，AKIA / ASIA 打头，其余为大写字母数字
    if bytes.len() == 20
        && (tok.starts_with("AKIA") || tok.starts_with("ASIA"))
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return true;
    }
    // Google API Key：AIza 打头，39 位
    if tok.starts_with("AIza") && bytes.len() == 39 {
        return true;
    }
    // JWT：三段 base64url，前两段以 eyJ（即 base64 的 `{"`）打头
    let mut parts = tok.split('.');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if a.starts_with("eyJ") && b.starts_with("eyJ") && !c.is_empty() && tok.len() >= 30
    )
}

fn mask_known_tokens(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        if !is_token_ch(chars[i]) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_token_ch(chars[i]) {
            i += 1;
        }
        let run: String = chars[start..i].iter().collect();
        out.push_str(&mask_known_in_run(&run));
    }
    out
}

/// 单个 token 内的已知凭据：整段是凭据、或 `key=value` / `key:value` 的值是
/// 凭据（键名不在秘密键表里时，如 `id=ghp_…`），以及 Slack webhook 路径。
/// token 尾部的 `. - _ ~` 视为标点保留。
fn mask_known_in_run(run: &str) -> String {
    let body = run.trim_end_matches(['.', '-', '_', '~']);
    if body.contains("hooks.slack.com/services/") || is_known_token(body) {
        return format!("[已隐去]{}", &run[body.len()..]);
    }
    if let Some(pos) = run.rfind(['=', ':']) {
        let value = &run[pos + 1..];
        let value_body = value.trim_end_matches(['.', '-', '_', '~']);
        if is_known_token(value_body) {
            return format!("{}[已隐去]{}", &run[..=pos], &value[value_body.len()..]);
        }
    }
    run.to_string()
}

/// 值终止符：空白与常见标点（不含 `.` `/` `=` `:`——token/路径/URL 需要完整隐去）。
fn is_value_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            ',' | ';'
                | ')'
                | '('
                | '"'
                | '\''
                | '|'
                | '，'
                | '；'
                | '）'
                | '、'
                | '。'
                | '（'
                | '「'
                | '【'
        )
}

fn mask_secret_values(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let lower: Vec<char> = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = String::new();
    let mut i = 0usize;
    'scan: while i < chars.len() {
        for key in SECRET_KEYS {
            let kl = key.chars().count();
            let at_boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
            if !at_boundary || i + kl > lower.len() {
                continue;
            }
            if !lower[i..i + kl].iter().copied().eq(key.chars()) {
                continue;
            }
            // 键后紧跟字母数字/下划线 = 更长的别的词（signum、tokens），不是本键
            if i + kl < chars.len()
                && (chars[i + kl].is_ascii_alphanumeric() || chars[i + kl] == '_')
            {
                continue;
            }
            let mut q = i + kl;
            while q < chars.len() && (chars[q] == ' ' || chars[q] == '\t') {
                q += 1;
            }
            let has_sep = q < chars.len() && (chars[q] == '=' || chars[q] == ':');
            if has_sep {
                q += 1;
                while q < chars.len() && (chars[q] == ' ' || chars[q] == '\t') {
                    q += 1;
                }
            }
            let mut end = q;
            while end < chars.len() && !is_value_delim(chars[end]) {
                end += 1;
            }
            let value: String = chars[q.min(end)..end].iter().collect();
            let plausible = has_sep
                || (!value.is_empty()
                    && value
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '/')
                    && value.chars().any(|c| c.is_ascii_digit()));
            if end > q && plausible {
                out.push_str(&chars[i..q].iter().collect::<String>());
                out.push_str("[已隐去]");
                i = end;
                // 吞掉紧随的既有「[已隐去]」（如 Bearer 先行隐去的令牌），避免重复标签
                let mut t = i;
                while t < chars.len() && (chars[t] == ' ' || chars[t] == '\t') {
                    t += 1;
                }
                let label: Vec<char> = "[已隐去]".chars().collect();
                if chars[t..].starts_with(&label[..]) {
                    i = t + label.len();
                }
                continue 'scan;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn mask_bearer(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let lower: Vec<char> = chars.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = String::new();
    let mut i = 0usize;
    'scan: while i < chars.len() {
        let key = "bearer";
        let at_boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        if at_boundary
            && i + key.len() <= lower.len()
            && lower[i..i + key.len()].iter().copied().eq(key.chars())
        {
            let mut q = i + key.len();
            while q < chars.len() && (chars[q] == ' ' || chars[q] == '\t') {
                q += 1;
            }
            let mut end = q;
            while end < chars.len() && !is_value_delim(chars[end]) {
                end += 1;
            }
            if end > q {
                out.push_str(&chars[i..q].iter().collect::<String>());
                out.push_str("[已隐去]");
                i = end;
                continue 'scan;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn mask_env_assignments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let at_boundary = i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_');
        if at_boundary && (chars[i].is_ascii_uppercase() || chars[i] == '_') {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_uppercase() || chars[j].is_ascii_digit() || chars[j] == '_')
            {
                j += 1;
            }
            // 名字至少 2 个字符，且紧跟 `=`（紧排版式）
            if j >= i + 2 && j < chars.len() && chars[j] == '=' {
                let mut k = j + 1;
                while k < chars.len() && !is_value_delim(chars[k]) {
                    k += 1;
                }
                let value: String = chars[j + 1..k].iter().collect();
                // 纯数字/百分比是指标读数；单字符（如 CONFIG_PSI=n）遮了没收益，均豁免
                let reading_like = value.len() <= 1
                    || value
                        .chars()
                        .all(|c| c.is_ascii_digit() || c == '.' || c == '%');
                if k > j + 1 && !reading_like && !value.starts_with("[已隐去") {
                    out.push_str(&chars[i..=j].iter().collect::<String>());
                    out.push_str("[已隐去]");
                    i = k;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_ident_ch(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':')
}

fn mask_at_identities(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        // 从标识段起点扫描：`user[:pass]@host` 命中时整段替换。
        // （不能走到 '@' 再回看——左侧字符那时已写入输出缓冲，替换不掉。）
        if is_ident_ch(chars[i]) {
            let mut j = i;
            while j < chars.len() && is_ident_ch(chars[j]) {
                j += 1;
            }
            if j < chars.len() && chars[j] == '@' {
                let mut k = j + 1;
                while k < chars.len() && is_ident_ch(chars[k]) && chars[k] != ':' {
                    k += 1;
                }
                let left_ok = chars[i..j].iter().any(|c| c.is_ascii_alphanumeric());
                let right_ok = k > j + 1 && chars[j + 1..k].iter().any(|c| c.is_ascii_alphabetic());
                if left_ok && right_ok {
                    out.push_str("[已隐去标识]");
                    i = k;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn mask_home_paths(text: &str) -> String {
    let mut out = text.to_string();
    for prefix in ["/home/", "/Users/"] {
        let mut search = 0usize;
        while let Some(rel) = out[search..].find(prefix) {
            let start = search + rel + prefix.len();
            let rest = &out[start..];
            let seg_end = rest
                .find(|c: char| c == '/' || is_value_delim(c))
                .unwrap_or(rest.len());
            let seg = &rest[..seg_end];
            if !seg.is_empty()
                && seg != "[已隐去]"
                && seg.chars().any(|c| c.is_ascii_alphanumeric())
            {
                out.replace_range(start..start + seg_end, "[已隐去]");
                search = start + "[已隐去]".len();
            } else {
                search = start;
            }
        }
    }
    out
}

/// IPv4 地址替换为「[已隐去标识]」（端口保留）；`127.0.0.1`、`0.0.0.0` 不标识
/// 环境，保留。前一位是字母数字或 `.` 时不匹配（`v1.2.3.4`、长数字串内部）。
fn mask_ipv4(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let at_boundary = i == 0 || !(chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '.');
        if at_boundary
            && chars[i].is_ascii_digit()
            && let Some((octets, end)) = parse_ipv4(&chars, i)
            && octets != [127, 0, 0, 1]
            && octets != [0, 0, 0, 0]
        {
            out.push_str("[已隐去标识]");
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 从 `start` 起解析 `a.b.c.d`（每段 1–3 位、≤255），返回四段与结束位置。
fn parse_ipv4(chars: &[char], start: usize) -> Option<([u8; 4], usize)> {
    let mut octets = [0u8; 4];
    let mut i = start;
    for (n, slot) in octets.iter_mut().enumerate() {
        let digits_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() && i - digits_start < 3 {
            i += 1;
        }
        if i == digits_start {
            return None;
        }
        let mut v = 0u32;
        for c in &chars[digits_start..i] {
            v = v * 10 + c.to_digit(10)?;
        }
        if v > 255 {
            return None;
        }
        *slot = v as u8;
        if n < 3 {
            if i >= chars.len() || chars[i] != '.' {
                return None;
            }
            i += 1;
        }
    }
    Some((octets, i))
}

/// IPv6 与 MAC 地址替换为「[已隐去标识]」。通配 `::` 与回环 `::1` 不标识环境，
/// 保留；时刻（`05:56:00`，无 `::`）不受影响。
fn mask_ipv6_and_mac(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let at_boundary = i == 0
            || !(chars[i - 1].is_ascii_alphanumeric() || matches!(chars[i - 1], ':' | '.' | '_'));
        if at_boundary && (chars[i].is_ascii_hexdigit() || chars[i] == ':') {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_hexdigit() || matches!(chars[i], ':' | '.' | '%'))
            {
                i += 1;
            }
            let run: String = chars[start..i].iter().collect();
            let colons = run.matches(':').count();
            let is_mac = colons == 5
                && run
                    .split(':')
                    .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()));
            let is_ipv6 = (run.contains("::") && run.len() > 3) || colons >= 7;
            out.push_str(if is_mac || is_ipv6 {
                "[已隐去标识]"
            } else {
                &run
            });
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 域名形式的主机名（≥2 段、末段为常见后缀）替换为「[已隐去标识]」，覆盖
/// 不属于本会话 resource_id 的主机。句末的 `.` 不算段分隔符。
fn mask_hostnames(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let at_boundary = i == 0
            || !(chars[i - 1].is_ascii_alphanumeric() || matches!(chars[i - 1], '.' | '-' | '_'));
        if at_boundary && chars[i].is_ascii_alphabetic() {
            let (labels, end) = domain_labels(&chars, i);
            if labels.len() >= 2
                && labels
                    .last()
                    .is_some_and(|l| HOST_SUFFIXES.contains(&l.as_str()))
            {
                out.push_str("[已隐去标识]");
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 从 `start`（首字符为 ASCII 字母）起读取点分标签；`.` 后面不再是标签字符
/// 时视为句末标点，就此结束。返回各段与结束位置。
fn domain_labels(chars: &[char], start: usize) -> (Vec<String>, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut i = start;
    loop {
        let mut label = String::new();
        while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '-') {
            label.push(chars[i]);
            i += 1;
        }
        labels.push(label);
        let more = i + 1 < chars.len()
            && chars[i] == '.'
            && (chars[i + 1].is_ascii_alphanumeric() || chars[i + 1] == '-');
        if more {
            i += 1;
        } else {
            return (labels, i);
        }
    }
}

/// 归一化：小写、非 ASCII 字母数字折叠为 `_`；修剪首尾 `_`
/// （兼容紧贴中日韩文字的主机名，如「主机prod-db-01卡顿」）。
fn norm_token(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    t.trim_matches('_').to_string()
}

fn flush_token(tok: &mut String, out: &mut String, set: &HashSet<String>) {
    if tok.is_empty() {
        return;
    }
    if set.contains(&norm_token(tok)) {
        out.push_str("[已隐去标识]");
    } else {
        out.push_str(tok);
    }
    tok.clear();
}

fn mask_seeded_tokens(text: &str, seeds: &[String]) -> String {
    if seeds.is_empty() {
        return text.to_string();
    }
    let set: HashSet<String> = seeds.iter().map(|s| norm_token(s)).collect();
    let mut out = String::new();
    let mut tok = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() || matches!(c, '-' | '.' | '_') {
            tok.push(c);
        } else {
            flush_token(&mut tok, &mut out, &set);
            out.push(c);
        }
    }
    flush_token(&mut tok, &mut out, &set);
    out
}

// ---------- 渲染辅助 ----------

fn phase_label(p: Phase) -> &'static str {
    match p {
        Phase::Collecting => "采集中",
        Phase::Planning => "方案制定中",
        Phase::AwaitingApproval => "已审批待执行",
        Phase::Executing => "执行中",
        Phase::Verifying => "验证中",
        Phase::Done => "已归档",
        Phase::Aborted => "已中止",
    }
}

fn quality_slot(q: Quality) -> usize {
    match q {
        Quality::Valid => 0,
        Quality::Stale => 1,
        Quality::Unsupported => 2,
        Quality::Error => 3,
    }
}

/// 时间标签：ts=0（存档缺时间戳）不渲染 1970，如实标「时间未记录」。
fn time_label(ts: u64) -> String {
    if ts == 0 {
        "时间未记录".to_string()
    } else {
        evidence::rfc3339_utc(ts)
    }
}

fn time_cell(ts: u64) -> String {
    if ts == 0 {
        "—".to_string()
    } else {
        evidence::rfc3339_utc(ts)
    }
}

/// 执行回显的呈现：缺省不导出（内容不可控），显式打开后输出脱敏文本。
fn exec_text(ex: &ExecutionResult, opts: &ReportOptions, redactor: &Redactor) -> String {
    if ex.message.trim().is_empty() {
        return "（无回显）".to_string();
    }
    if opts.include_exec_output {
        return redactor.clean(&ex.message);
    }
    "回显未导出（缺省；显式要求导出时输出脱敏后的回显）".to_string()
}

/// 读数单元格：缺测一律「—」，绝不补 0；字符串读数走脱敏。
fn value_cell(v: Option<&Value>, redactor: &Redactor) -> String {
    match v {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => redactor.clean(s),
        _ => "—（无读数）".to_string(),
    }
}

/// 说明单元格：非 valid 质量必须带原因（契约保证；缺则如实标注）。
/// reason 同为自由文本，必须走脱敏。
fn remark_cell(e: &Evidence, redactor: &Redactor) -> String {
    let reason = e.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    let shown = reason.map(|r| redactor.clean(r));
    match (e.quality, shown) {
        (Quality::Valid, None) => String::new(),
        (Quality::Valid, Some(r)) => format!("备注：{r}"),
        (Quality::Stale, Some(r)) => format!("过期原因：{r}；读数为旧值，不作为当前状态依据"),
        (Quality::Unsupported, Some(r)) => format!("不可用原因：{r}"),
        (Quality::Error, Some(r)) => format!("采集错误：{r}"),
        (_, None) => "（存档未记录原因）".to_string(),
    }
}

/// Markdown 表格单元格转义。
fn md_cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ---------- 脱敏函数 ----------

    #[test]
    fn secrets_are_masked() {
        let seeds = [];
        assert_eq!(
            sanitize_text("密码 password=hunter2 已改", &seeds),
            "密码 password=[已隐去] 已改"
        );
        assert_eq!(
            sanitize_text("token: v1.9f8e7d6c5b4a3f 已过期", &seeds),
            "token: [已隐去] 已过期"
        );
        assert_eq!(
            sanitize_text("approval_token=v1.deadbeef00cafe 用后失效", &seeds),
            "approval_token=[已隐去] 用后失效"
        );
        assert_eq!(
            sanitize_text("Authorization: Bearer eyJhbGci.x.y", &seeds),
            "Authorization: [已隐去]"
        );
    }

    #[test]
    fn env_values_are_masked_but_numeric_readings_kept() {
        let seeds = [];
        assert_eq!(
            sanitize_text("启动环境含 LD_PRELOAD=/tmp/libprof.so 注入", &seeds),
            "启动环境含 LD_PRELOAD=[已隐去] 注入"
        );
        // 指标读数形态（纯数字/百分比）不是环境变量值，保留
        assert!(sanitize_text("看到 CPU=95% 的读数", &seeds).contains("CPU=95%"));
        // 小写键不是环境变量命名习惯，保留（PSI 读数 avg10=45）
        assert!(sanitize_text("psi some avg10=45", &seeds).contains("avg10=45"));
        assert!(sanitize_text("cpu.max=50000 100000", &seeds).contains("cpu.max=50000"));
    }

    #[test]
    fn credentials_and_hosts_are_masked() {
        let seeds = [];
        assert_eq!(
            sanitize_text(
                "连接串 postgres://admin:s3cret@db1.internal:5432/app 超时",
                &seeds
            ),
            "连接串 postgres://[已隐去标识]:5432/app 超时"
        );
        assert!(sanitize_text("通过 root@pi-01 采集", &seeds).contains("[已隐去标识]"));
        assert!(!sanitize_text("通过 root@pi-01 采集", &seeds).contains("pi-01"));
    }

    #[test]
    fn home_paths_mask_username_but_keep_system_paths() {
        let seeds = [];
        assert_eq!(
            sanitize_text("配置在 /home/alice/.config/app.log", &seeds),
            "配置在 /home/[已隐去]/.config/app.log"
        );
        assert_eq!(
            sanitize_text("日志 /Users/bob/Desktop/a.txt", &seeds),
            "日志 /Users/[已隐去]/Desktop/a.txt"
        );
        // 系统路径不含个人标识，保留
        assert!(
            sanitize_text("读取 /proc/pressure/cpu 与 /var/log/syslog", &seeds)
                .contains("/proc/pressure/cpu")
        );
    }

    #[test]
    fn seeded_host_tokens_are_masked_including_bare_forms() {
        let seeds = host_token_seeds(&[
            "res_root_pi_01".to_string(),
            "res_root_prod_db_01".to_string(),
        ]);
        assert!(seeds.contains(&"pi_01".to_string()));
        assert!(seeds.contains(&"prod_db".to_string()));
        // 裸主机名（含分隔变体）与紧贴中文的形式
        for text in [
            "主机 prod-db-01 卡顿",
            "主机prod-db-01卡顿",
            "采样自 pi-01 的缓存",
            "prod.db 重启",
        ] {
            let got = sanitize_text(text, &seeds);
            assert!(got.contains("[已隐去标识]"), "text={text} got={got}");
            assert!(
                !got.contains("prod-db-01") && !got.contains("prod_db") && !got.contains("pi-01"),
                "{got}"
            );
        }
        // 停用词与普通词不受影响
        assert!(
            sanitize_text("root 分组与 local 缓存正常，ffmpeg 转码中", &seeds)
                .contains("root 分组与 local 缓存正常，ffmpeg 转码中")
        );
    }

    #[test]
    fn known_tokens_without_key_context_are_masked() {
        let seeds = [];
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let jwt_text = format!("请求头里的 JWT {jwt} 被拒");
        let presigned = "预签名 https://s3.example.com/report?X-Amz-Signature=deadbeef1234&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20260101 被转发";
        for (text, leaked) in [
            ("CI 令牌 ghp_16C7Vx1pL3mN4oPqRsT8 写进了备注", "ghp_16C7"),
            (
                "细粒度令牌 github_pat_11ABCDEFG0abcdefghij_abcdefghij1234 失效",
                "github_pat_",
            ),
            ("GitLab glpat-abcdefgh1234567890 泄露", "glpat-"),
            ("AWS 密钥 AKIAIOSFODNN7EXAMPLE 到期", "AKIAIOSFODNN7"),
            ("临时凭据 ASIAABCDEFGHIJKLMNOP 续期", "ASIAABCDEFGH"),
            (
                "Google API Key AIzaSyB1234567890abcdefghijklmnopqrstuv",
                "AIzaSyB",
            ),
            (
                jwt_text.as_str(),
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
            (
                "webhook https://hooks.slack.com/services/T0A1B2C3/B0D4E5F6/xYz1234567890abcdef 410",
                "hooks.slack.com/services/",
            ),
            ("键名不在表里：id=ghp_16C7Vx1pL3mN4oPqRsT8", "ghp_16C7"),
            (presigned, "deadbeef1234"),
            (presigned, "AKIAIOSFODNN7"),
            (presigned, "s3.example.com"),
        ] {
            let got = sanitize_text(text, &seeds);
            assert!(!got.contains(leaked), "未脱敏 {text:?} → {got:?}");
        }
        // 发行方前缀逐个覆盖：令牌在运行时用占位符拼出（全是虚构样本）。不写成
        // 字面量——Slack 令牌的字面量即便全是占位符也命中 GitHub push protection
        for prefix in TOKEN_PREFIXES {
            let token = format!("{prefix}{}", "q7".repeat(10));
            assert_eq!(
                sanitize_text(&format!("bot {token} 挂了"), &seeds),
                "bot [已隐去] 挂了",
                "prefix={prefix}"
            );
        }
        // 键名不在表里时键保留、只隐去值；两条规则先后命中不产生重复标签
        assert_eq!(
            sanitize_text("键名不在表里：id=ghp_16C7Vx1pL3mN4oPqRsT8", &seeds),
            "键名不在表里：id=[已隐去]"
        );
        // `&` 不是值终止符：签名的值连同其后的查询串一并隐去（URL 整段隐去）
        assert_eq!(
            sanitize_text(presigned, &seeds),
            "预签名 https://[已隐去标识]/report?X-Amz-Signature=[已隐去] 被转发"
        );
        // 签名参数（Azure SAS 等）按键名规则隐去
        assert_eq!(
            sanitize_text(
                "下载 https://blob.example.com/x?sv=2025-01-01&sig=abc123def456",
                &seeds
            ),
            "下载 https://[已隐去标识]/x?sv=2025-01-01&sig=[已隐去]"
        );
        // 键只是别的词的前缀时不算命中（sig → signum / sigma，token → tokens）
        for kept in [
            "signum=2 与 sigma=0.95",
            "tokens=5",
            "信号 signal 15 已送达",
        ] {
            assert_eq!(sanitize_text(kept, &seeds), kept, "误伤 {kept:?}");
        }
        assert_eq!(sanitize_text("sig=abc123def", &seeds), "sig=[已隐去]");
    }

    #[test]
    fn pem_blocks_are_masked_whole() {
        let seeds = [];
        assert_eq!(
            sanitize_text(
                "私钥：-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----\n结束",
                &seeds
            ),
            "私钥：[已隐去]\n结束"
        );
        // 缺 END 行（截断的块）：隐到文末
        assert_eq!(
            sanitize_text("证书 -----BEGIN CERTIFICATE-----\nMIIBfzCC", &seeds),
            "证书 [已隐去]"
        );
    }

    #[test]
    fn addresses_and_domains_are_masked_but_not_versions_or_knobs() {
        let seeds = [];
        for (text, leaked) in [
            ("对端 10.60.226.43:19443 握手超时", "10.60.226.43"),
            ("网段 192.168.1.0/24 内无响应", "192.168.1.0"),
            (
                "监听 fe80::1%eth0 与 2408:8207:1234:5678:90ab:cdef:1234:5678",
                "fe80::1",
            ),
            (
                "监听 fe80::1%eth0 与 2408:8207:1234:5678:90ab:cdef:1234:5678",
                "2408:8207",
            ),
            ("网卡 AA:BB:CC:DD:EE:FF 反复重连", "AA:BB:CC:DD:EE:FF"),
            (
                "同步自 mirror.corp.example.internal 的包索引",
                "mirror.corp.example.internal",
            ),
            (
                "上传到 storage.example.com 的 Bucket",
                "storage.example.com",
            ),
            ("跳板 bastion.bigco.internal。", "bastion.bigco.internal"),
        ] {
            let got = sanitize_text(text, &seeds);
            assert!(!got.contains(leaked), "未脱敏 {text:?} → {got:?}");
            assert!(got.contains("[已隐去标识]"), "text={text:?} got={got}");
        }
        assert_eq!(
            sanitize_text("对端 10.60.226.43:19443 握手超时", &seeds),
            "对端 [已隐去标识]:19443 握手超时"
        );
        // 不标识环境/不是地址的形态不受影响
        for kept in [
            "内核 6.8.0-40-generic",
            "回环 127.0.0.1:8080 与通配 0.0.0.0:22",
            "监听 [::]:22 与 [::1]:631",
            "时刻 05:56:00 的采样",
            "读取 /proc/pressure/cpu 与 /var/log/syslog",
            "sysctl net.ipv4.ip_forward=1、vm.swappiness",
            "指标 psi.cpu.some avg10 < 20，net.tcp_retrans 增量 < 5",
            "配置 /etc/apt/sources.list.d/docker.list 与 worker.service",
            "ffmpeg pid=1201 nice=0 占用 180%",
            "缩写 e.g. 与 i.e. 保留",
        ] {
            assert_eq!(sanitize_text(kept, &seeds), kept, "误伤 {kept:?}");
        }
    }

    // ---------- 合成敏感样本会话（快照测试夹具，全部为虚构数据） ----------

    /// 覆盖：同名进程分属两资源、PSI 不可用、过期证据、中断会话（verifying）、
    /// 凭据/令牌/密码/环境变量/用户路径/主机名等敏感样本。
    fn sensitive_fixture() -> DiagnosticSession {
        let v = json!({
            "id": "diag-1766123400-4242-1",
            "phase": "verifying",
            "created_at": 1766123400u64,
            "evidences": [
                {"id": 1, "ts": 1766123460u64, "source": "/proc/pressure/cpu",
                 "fact": "桌面交互卡顿，光标停顿",
                 "hypothesis": "CPU 满负荷来自 ffmpeg 转码而非内核",
                 "confidence": "high",
                 "evidence_id": "ev_001", "resource_id": "res_root_pi_01",
                 "kind": "psi.cpu.some", "value": 45, "unit": "percent", "window": "10s",
                 "quality": "valid"},
                {"id": 2, "ts": 1766123520u64, "source": "/proc/stat",
                 "fact": "cpu 82% 为旧采样（root@pi-01 连接中断前的缓存）",
                 "hypothesis": null, "confidence": "high",
                 "evidence_id": "ev_002", "resource_id": "res_root_pi_01",
                 "kind": "cpu.throttling", "value": 82, "unit": "percent", "window": "5m",
                 "quality": "stale", "reason": "采样缓存 40 秒未刷新（SSH 连接中断）"},
                {"id": 3, "ts": 1766123580u64, "source": "ps",
                 "fact": "ffmpeg pid=1201 nice=0 占用 180% CPU",
                 "hypothesis": null, "confidence": "high",
                 "evidence_id": "ev_003", "resource_id": "res_root_pi_01",
                 "kind": "process.cpu", "value": 180, "unit": "percent", "window": "instant",
                 "quality": "valid"},
                {"id": 4, "ts": 1766123640u64, "source": "system-monitor",
                 "fact": "数据库连接串 postgres://admin:s3cret@db1.internal:5432/app 超时重传",
                 "hypothesis": "审批令牌 approval_token=v1.9f8e7d6c5b4a3f00d1 使用后网络抖动，疑与重启相关",
                 "confidence": "medium",
                 "evidence_id": "ev_004", "resource_id": "res_root_prod_db_01",
                 "kind": "net.tcp_retrans", "value": 12, "unit": "count", "window": "5m",
                 "quality": "valid"},
                {"id": 5, "ts": 1766123650u64, "source": "psi",
                 "fact": "PSI 不可用，无法判断内存压力",
                 "hypothesis": null, "confidence": "medium",
                 "evidence_id": "ev_005", "resource_id": "res_root_prod_db_01",
                 "kind": "psi.mem.some", "value": null, "unit": null, "window": null,
                 "quality": "unsupported", "reason": "内核未启用 PSI（CONFIG_PSI=n）"},
                {"id": 6, "ts": 1766123660u64, "source": "ps",
                 "fact": "同名进程 ffmpeg pid=4410 占用 95% CPU；启动环境含 LD_PRELOAD=/tmp/libprof.so 与 password=hunter2（现场排查记录原文）",
                 "hypothesis": null, "confidence": "high",
                 "evidence_id": "ev_006", "resource_id": "res_root_prod_db_01",
                 "kind": "process.cpu", "value": 95, "unit": "percent", "window": "instant",
                 "quality": "valid",
                 "artifact_ref": "file:///home/alice/captures/cap-01.txt"}
            ],
            "plans": [
                {"id": 7, "hash": "0f1e2d3c4b5a6978",
                 "description": "重启 worker 服务以清除异常环境变量注入",
                 "risk": "L3",
                 "command": {"kind": "exec", "cmd": "systemctl restart worker@prod-db-01 --quiet"},
                 "rollback": "还原 /home/alice/app/worker.env 后重启",
                 "verify_metric": "net.tcp_retrans 增量 < 5",
                 "evidence_ids": ["ev_004"]}
            ],
            "approved": {"plan_hash": "0f1e2d3c4b5a6978", "at": 1766123700u64},
            "execution": {"ok": true, "at": 1766123760u64,
                          "message": "signal TERM -> worker ok；对端 10.60.226.43:19443 已恢复；包索引同步自 mirror.corp.example.internal；CI 令牌 ghp_16C7Vx1pL3mN4oPqRsT8 见备注；输出日志写入 /tmp（正文不随报告导出）"},
            "verify": null,
            "next_id": 8
        });
        DiagnosticSession::from_json(&v).expect("夹具可恢复")
    }

    fn section_of<'a>(report: &'a str, header: &str) -> &'a str {
        match report.split(header).nth(1) {
            Some(rest) => match rest.find("\n## ") {
                Some(end) => &rest[..end],
                None => rest,
            },
            None => "",
        }
    }

    #[test]
    fn report_redacts_all_sensitive_samples() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        for secret in [
            "alice",
            "s3cret",
            "hunter2",
            "9f8e7d6c5b4a",
            "db1.internal",
            "prod-db-01",
            "pi-01",
            "pi_01",
            "prod_db",
            "res_root_",
            "systemctl",
            "worker@",
            "libprof.so",
            "/home/alice",
            "cap-01",
            "10.60.226.43",
            "mirror.corp.example.internal",
            "ghp_16C7",
            // 执行回显缺省不导出：回显里的非敏感片段同样不应出现
            "signal TERM",
        ] {
            assert!(
                !report.contains(secret),
                "报告泄漏敏感样本 {secret:?}：\n{report}"
            );
        }
        // 白名单外的原始命令整体不进报告
        assert!(!report.contains("\"kind\""), "命令 JSON 不得进入报告");
        // 脱敏标注应出现
        assert!(report.contains("[已隐去]"), "应出现敏感值隐去标注");
        assert!(report.contains("[已隐去标识]"), "应出现主机标识隐去标注");
    }

    #[test]
    fn exec_echo_is_not_exported_by_default() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        // 缺省：成败与时间保留，回显本体不出现，并说明导出方式
        assert!(
            report.contains("  - 执行：成功（2025-12-19T05:56:00Z）：回显未导出（缺省"),
            "{report}"
        );
        assert!(
            report.contains("执行回显（execution.message）：未导出"),
            "{report}"
        );

        // 显式打开：回显导出，但同样过脱敏
        let opts = ReportOptions {
            include_exec_output: true,
        };
        let report = render_report_with(&sess, 1766124000, &opts);
        assert!(
            report.contains("signal TERM -> worker ok"),
            "显式导出应含回显：{report}"
        );
        assert!(
            report.contains("执行回显（execution.message）：已按要求导出"),
            "{report}"
        );
        assert!(
            report.contains("对端 [已隐去标识]:19443 已恢复"),
            "IP 应脱敏：{report}"
        );
        for secret in ["10.60.226.43", "mirror.corp", "ghp_16C7"] {
            assert!(
                !report.contains(secret),
                "导出的回显泄漏 {secret:?}：{report}"
            );
        }
    }

    #[test]
    fn blank_exec_message_is_reported_as_no_echo() {
        let sess = DiagnosticSession::from_json(&json!({
            "id": "diag-1766123400-4242-4", "phase": "done", "created_at": 1766123400u64,
            "evidences": [], "plans": [], "approved": null,
            "execution": {"ok": true, "at": 1766123500u64, "message": "  "},
            "verify": "复采正常", "next_id": 1
        }))
        .unwrap();
        for opts in [
            ReportOptions::default(),
            ReportOptions {
                include_exec_output: true,
            },
        ] {
            let report = render_report_with(&sess, 1766124000, &opts);
            assert!(
                report.contains("成功（2025-12-19T05:51:40Z）：（无回显）"),
                "{report}"
            );
        }
    }

    #[test]
    fn echoed_command_text_is_masked_everywhere() {
        let cmd = "curl -sS https://api.vendor.example.com/health -H 'Authorization: Bearer SHOULD-NOT-EXPORT'";
        let sess = DiagnosticSession::from_json(&json!({
            "id": "diag-1766123400-4242-5", "phase": "done", "created_at": 1766123400u64,
            "evidences": [], "next_id": 3,
            "plans": [
                {"id": 1, "hash": "0f1e2d3c4b5a6978", "description": "探测上游健康端点",
                 "risk": "L1", "command": {"kind": "exec", "cmd": cmd},
                 "rollback": "", "verify_metric": "net.rtt < 200", "evidence_ids": []},
                {"id": 2, "hash": "1122334455667788", "description": "临时降低分组配额",
                 "risk": "L2", "command": {"kind": "cg_set", "group": "batch", "pct": 60},
                 "rollback": "恢复 batch 分组 pct=100", "verify_metric": "", "evidence_ids": []}
            ],
            "approved": {"plan_hash": "0f1e2d3c4b5a6978", "at": 1766123700u64},
            "execution": {"ok": false, "at": 1766123760u64,
                          "message": format!("bash: line 1: {cmd}: command not found")},
            "verify": format!("已执行 {cmd} 失败，batch 分组保持原配额")
        }))
        .unwrap();
        let opts = ReportOptions {
            include_exec_output: true,
        };
        let report = render_report_with(&sess, 1766124000, &opts);
        for secret in ["SHOULD-NOT-EXPORT", "curl -sS", "api.vendor.example.com"] {
            assert!(!report.contains(secret), "泄漏 {secret:?}：{report}");
        }
        // 逐字回显的命令（回显里、验证说明里）整条隐去
        assert!(
            report.contains("bash: line 1: [已隐去]: command not found"),
            "{report}"
        );
        assert!(
            report.contains("已执行 [已隐去] 失败，batch 分组保持原配额"),
            "{report}"
        );
        // 非 exec 方案的参数不进种子：描述里的普通词不受影响
        assert!(report.contains("恢复 batch 分组 pct=100"), "{report}");
        // 缺省导出：验证说明里的命令同样不出现
        let report = render_report(&sess, 1766124000);
        assert!(!report.contains("curl -sS"), "{report}");
    }

    #[test]
    fn same_named_process_on_two_resources_stays_separate() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        assert!(report.contains("## 资源 r-01") && report.contains("## 资源 r-02"));
        let r01 = section_of(&report, "## 资源 r-01");
        let r02 = section_of(&report, "## 资源 r-02");
        // 同名进程 ffmpeg 分属两个资源，靠代号区分、互不混淆
        assert!(
            r01.contains("ffmpeg pid=1201"),
            "r-01 应含 pid=1201：\n{r01}"
        );
        assert!(!r01.contains("pid=4410"));
        assert!(
            r02.contains("ffmpeg pid=4410"),
            "r-02 应含 pid=4410：\n{r02}"
        );
        assert!(!r02.contains("pid=1201"));
        // 代号表两行俱全且不回显原始 resource_id
        let codes = section_of(&report, "## 资源代号");
        assert!(
            codes.contains("| r-01 | 3 |") && codes.contains("| r-02 | 3 |"),
            "{codes}"
        );
    }

    #[test]
    fn psi_unavailable_and_stale_keep_quality_without_zero() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        let r02 = section_of(&report, "## 资源 r-02");
        // PSI 不可用：保留质量与原因，读数位置为「—」，不写 0
        assert!(r02.contains("| ev_005 |"), "{r02}");
        assert!(r02.contains("不可用原因：内核未启用 PSI（CONFIG_PSI=n）"));
        assert!(r02.contains("—（无读数）"));
        assert!(!r02.contains("psi.mem.some | 0"), "缺测不得写成 0");
        // 过期证据：旧值保留但明确标注过期与原因
        let r01 = section_of(&report, "## 资源 r-01");
        assert!(r01.contains("| ev_002 |"), "{r01}");
        assert!(r01.contains("过期原因：采样缓存 40 秒未刷新（SSH 连接中断）"));
        assert!(r01.contains("读数为旧值，不作为当前状态依据"));
    }

    #[test]
    fn interrupted_session_marks_unfinished_and_keeps_hypotheses() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        // 中断会话（verifying，无验证说明）：验证与归档明确标未完成
        assert!(report.contains("- 未完成阶段：**验证、归档**"), "{report}");
        assert!(report.contains("复采验证：未完成"));
        // 假设保持假设：带置信度与依据，标注未经证实；不出现「已证实」字样
        assert!(report.contains("H1（置信度：high；依据 ev_001"), "{report}");
        assert!(
            report.contains("H2（置信度：medium；依据 ev_004"),
            "{report}"
        );
        assert!(report.contains("（未经证实）"));
        assert!(
            !report.contains("已证实"),
            "假设不得升级为已证实结论：\n{report}"
        );
        // 结论可回指证据编号与时间窗
        assert!(
            report.contains("- 证据时间窗：2025-12-19T05:51:00Z ～ 2025-12-19T05:54:20Z（UTC）"),
            "{report}"
        );
        assert!(
            report.contains("依据 ev_004，2025-12-19T05:54:00Z，窗口 5m"),
            "{report}"
        );
    }

    #[test]
    fn aborted_session_lists_remaining_milestones() {
        let v = json!({
            "id": "diag-1766123400-4242-2", "phase": "aborted", "created_at": 1766123400u64,
            "evidences": [
                {"id": 1, "ts": 1766123460u64, "source": "ps", "fact": "负载高",
                 "hypothesis": null, "confidence": "high",
                 "evidence_id": "ev_001", "resource_id": "res_local",
                 "kind": "misc.fact", "value": "负载高", "unit": null, "window": null,
                 "quality": "valid"}
            ],
            "plans": [
                {"id": 2, "hash": "1122334455667788", "description": "临时降低分组配额",
                 "risk": "L2", "command": {"kind": "cg_set", "group": "batch", "pct": 60},
                 "rollback": "恢复 pct=100", "verify_metric": "psi.cpu.some avg10 < 20",
                 "evidence_ids": ["ev_001"]}
            ],
            "approved": {"plan_hash": "1122334455667788", "at": 1766123480u64},
            "execution": {"ok": true, "at": 1766123500u64, "message": "ok"},
            "verify": null, "next_id": 3
        });
        let sess = DiagnosticSession::from_json(&v).unwrap();
        let report = render_report(&sess, 1766124000);
        assert!(report.contains("会话状态：aborted（已中止）"), "{report}");
        // 执行已有记录：未完成的只剩验证与归档，不把执行误标为未完成
        assert!(
            report.contains("会话已中止；未完成阶段：**验证、归档**"),
            "{report}"
        );
        // res_local 不进代号表（本地会话，无主机信息可泄）
        let codes = section_of(&report, "## 资源代号");
        assert!(codes.contains("| r-01 |"), "{codes}");
        assert!(!codes.contains("res_local"), "{codes}");
    }

    #[test]
    fn empty_session_renders_placeholders_without_reads() {
        let sess = DiagnosticSession::from_json(&json!({
            "id": "diag-1766123400-4242-3", "phase": "collecting", "created_at": 1766123400u64,
            "evidences": [], "plans": [], "next_id": 1
        }))
        .unwrap();
        let report = render_report(&sess, 1766124000);
        assert!(report.contains("（本会话无证据记录）"), "{report}");
        assert!(
            report.contains("证据时间窗：（无证据时间记录）"),
            "{report}"
        );
        assert!(report.contains("（无动作记录）"), "{report}");
        assert!(
            report.contains("未完成阶段：**采集、方案、审批、执行、验证、归档**"),
            "{report}"
        );
    }

    #[test]
    fn rendering_is_deterministic() {
        let sess = sensitive_fixture();
        let a = render_report(&sess, 1766124000);
        let b = render_report(&sess, 1766124000);
        assert_eq!(a, b);
    }

    /// 快照测试：示例报告与 docs/diag-report-example.md 逐字节一致，防止文档与实现漂移。
    /// 重新生成：`SM_REGEN_EXAMPLE=1 cargo test -p monitor-app example` 后提交新文档。
    #[test]
    fn example_report_matches_docs() {
        let sess = sensitive_fixture();
        let report = render_report(&sess, 1766124000);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/diag-report-example.md");
        if std::env::var_os("SM_REGEN_EXAMPLE").is_some() {
            std::fs::write(&path, &report).expect("docs/diag-report-example.md 可写");
        }
        let committed = std::fs::read_to_string(&path).expect("docs/diag-report-example.md 应存在");
        assert_eq!(
            report, committed,
            "示例报告与实现漂移；请重新生成 docs/diag-report-example.md"
        );
    }
}
