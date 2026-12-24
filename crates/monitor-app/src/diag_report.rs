//! 离线诊断复盘报告（#85）：从已持久化的诊断会话生成脱敏 Markdown。
//!
//! 设计边界（与仓库不变量对齐）：
//! - 纯函数：本模块无 IO、无网络、无系统副作用。会话由调用方只读加载
//!   （[`crate::diagnose::load_session_file`]），本模块不写会话存储、
//!   不触发任何采集或恢复执行。
//! - 白名单输出：报告模型只按白名单字段构造。自由文本（fact / hypothesis /
//!   reason / 方案描述 / 回滚 / 验证指标 / 执行回显 / 验证说明）经
//!   [`sanitize_text`] 脱敏后保留；原始命令（plans.command）、环境变量值、
//!   凭据、审批令牌、制品正文与 `artifact_ref` 整体不进报告。
//! - 资源代号：`resource_id`（可能内嵌 user@host）在报告内一律替换为稳定
//!   代号 `r-01`、`r-02`…（按证据首次出现顺序分配，同一资源全报告同一代号，
//!   同名进程分属不同资源时靠代号区分）；代号表不回显原始 resource_id。
//! - 不伪造数据：缺测一律写作「—」并保留 `quality` 与 `reason`；假设恒标注
//!   为推断（未经证实），不因置信度高升级为结论；未完成阶段显式列出。

use std::collections::HashSet;

use serde_json::Value;

use monitor_core::evidence::{self, Quality};

use crate::diagnose::{DiagnosticSession, Evidence, Phase};

/// 生成脱敏 Markdown 报告。
///
/// `generated_at_unix` 由调用方注入（确定性入口）：CLI 传当前时刻，
/// 测试/文档示例传固定时刻，保证同一会话存档渲染结果逐字节一致。
pub fn render_report(session: &DiagnosticSession, generated_at_unix: u64) -> String {
    // ---- 资源代号：按证据首次出现顺序分配（确定性）----
    let mut resource_ids: Vec<String> = Vec::new();
    for e in &session.evidences {
        if !resource_ids.contains(&e.resource_id) {
            resource_ids.push(e.resource_id.clone());
        }
    }
    let seeds = host_token_seeds(&resource_ids);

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
                sanitize_text(&e.fact, &seeds)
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
                value_cell(e.value.as_ref(), &seeds),
                unit,
                win,
                quality_cell,
                md_cell(&remark_cell(e, &seeds)),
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
                    sanitize_text(hyp, &seeds)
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
                sanitize_text(&p.description, &seeds)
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
                    sanitize_text(&p.verify_metric, &seeds)
                ));
            }
            if !p.rollback.trim().is_empty() {
                out.push_str(&format!(
                    "  - 回滚：{}\n",
                    sanitize_text(&p.rollback, &seeds)
                ));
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
                            sanitize_text(&ex.message, &seeds)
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
            sanitize_text(&ex.message, &seeds)
        ));
    }

    // ---- 验证结果 ----
    out.push_str("## 验证结果\n\n");
    match session.verify_note.as_deref() {
        Some(note) if !note.trim().is_empty() => {
            out.push_str(&format!("- 复采验证：{}\n", sanitize_text(note, &seeds)));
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
    out.push_str("- 原始命令与执行参数（plans.command）：未导出\n");
    out.push_str("- 自由文本中的凭据、令牌（含审批令牌）、环境变量值、用户目录路径：命中即以「[已隐去]」标注\n");
    out.push_str("- 真实主机/账号标识：resource_id 一律替换为本报告代号；自由文本中命中的标识以「[已隐去标识]」标注\n");
    out.push_str("- 产物正文与产物引用（artifact_ref）：未导出\n");
    out.push_str("- 缺测不补 0：无读数的位置一律为「—」并保留质量与原因\n");
    out.push_str("- 假设不因置信度升级为结论：是否证实只取决于验证记录\n");
    out
}

// ---------- 脱敏（白名单之外的自由文本经此函数后进报告） ----------

/// 秘密键（小写、按长度降序匹配，避免 `auth` 抢先命中 `authorization`）。
const SECRET_KEYS: [&str; 13] = [
    "authorization",
    "approval_token",
    "private_key",
    "access_key",
    "credential",
    "password",
    "api_key",
    "apikey",
    "passwd",
    "secret",
    "token",
    "auth",
    "pwd",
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
/// 2. 秘密键值：`password=…` / `token: …` / `approval_token=…` 等的值整体隐去；
///    无分隔符时仅当值 token 含数字才隐去（如 `token v1.9f8e…`），避免误伤叙述。
/// 3. 大写环境变量赋值：`LD_PRELOAD=/tmp/x.so` 值隐去；纯数字/百分比读数
///    （`CPU=95%`）保留，避免把指标读数当环境变量抹掉。
/// 4. `user[:pass]@host`：整段替换为「[已隐去标识]」。
/// 5. 用户目录路径：`/home/<user>/…`、`/Users/<user>/…` 的用户名段隐去
///    （系统路径 `/proc`、`/var/log` 等不含个人标识，保留）。
/// 6. 主机标识种子：与 resource_id 同源的主机/账号词（含 `pi-01`、`prod.db` 等
///    分隔变体）替换为「[已隐去标识]」。
pub fn sanitize_text(text: &str, host_tokens: &[String]) -> String {
    let s = mask_bearer(text);
    let s = mask_secret_values(&s);
    let s = mask_env_assignments(&s);
    let s = mask_at_identities(&s);
    let s = mask_home_paths(&s);
    mask_seeded_tokens(&s, host_tokens)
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

/// 读数单元格：缺测一律「—」，绝不补 0；字符串读数走脱敏。
fn value_cell(v: Option<&Value>, seeds: &[String]) -> String {
    match v {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if !s.trim().is_empty() => sanitize_text(s, seeds),
        _ => "—（无读数）".to_string(),
    }
}

/// 说明单元格：非 valid 质量必须带原因（契约保证；缺则如实标注）。
/// reason 同为自由文本，必须走脱敏。
fn remark_cell(e: &Evidence, seeds: &[String]) -> String {
    let reason = e.reason.as_deref().map(str::trim).filter(|r| !r.is_empty());
    let shown = reason.map(|r| sanitize_text(r, seeds));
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
                          "message": "signal TERM -> worker ok；输出日志写入 /tmp（正文不随报告导出）"},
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
