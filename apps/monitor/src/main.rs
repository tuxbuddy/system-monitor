// 入口 bin：TUI / GUI / MCP / mcp-approve / ebpf-doctor 模式选择。
// 数据层与前端在 workspace crates（monitor-core/linux/remote/app）。

#[cfg(feature = "gui")]
use monitor_app::app;
use monitor_app::{mcp, tui};
use monitor_core::mcppolicy;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "mcp" || a == "--mcp") {
        if let Err(e) = mcp::run() {
            eprintln!("MCP 启动失败：{e}");
            std::process::exit(1);
        }
        return;
    }
    if args.first().is_some_and(|a| a == "mcp-approve") {
        mcp_approve(&args[1..]);
        return;
    }
    if args.first().is_some_and(|a| a == "diag-report") {
        diag_report(&args[1..]);
        return;
    }
    if args.first().is_some_and(|a| a == "ebpf-runqlat") {
        ebpf_runqlat(&args[1..]);
        return;
    }
    if args.first().is_some_and(|a| a == "ebpf-probe") {
        ebpf_probe(&args[1..]);
        return;
    }
    let want_tui = args.iter().any(|a| a == "--tui" || a == "--headless" || a == "-t");
    // macOS 走 Cocoa（无 DISPLAY/WAYLAND_DISPLAY）；其余平台按环境变量判定。
    let has_display = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("DISPLAY").is_some()
        || cfg!(target_os = "macos");
    let tui = cfg!(not(feature = "gui")) || want_tui || !has_display;
    if tui {
        if let Err(e) = tui::run() {
            eprintln!("TUI 启动失败：{e}");
            std::process::exit(1);
        }
    } else {
        gui_main();
    }
}

fn print_help() {
    println!(
        "system-monitor {}\n\
         用法：system-monitor [--tui | mcp]\n\
         \n\
         --tui, --headless  终端界面（无图形环境时自动启用）\n\
         mcp, --mcp         以 MCP 服务运行（stdio，JSON-RPC；默认只读策略,\n\
                            可用 --mcp-policy=confirm|trusted 提升，L3 需审批凭证）\n\
         mcp-approve        签发 MCP L3 动作的一次性审批凭证（带外审批）\n\
         diag-report        从已持久化的诊断会话离线生成脱敏 Markdown 复盘报告\n\
                            （只读：[--session <id> | --list] [--out <file>]\n\
                            [--dir <diag目录>] [--include-exec-output]）\n\
         ebpf-runqlat       按需运行 sched.runqlat eBPF 探针 [--secs N]（需 --features ebpf\n\
                            构建；输出单行 JSON：state=ok|unsupported|error）\n\
         ebpf-probe         按 kind 运行 BPF 探针 --kind <k> [--secs N]（kind 取自共享\n\
                            事件契约表；sched.offcpu 走探针本地记录通道；需 --features ebpf\n\
                            构建）\n\
         -h, --help         显示本帮助\n\
         \n\
         图形版需要桌面会话（Wayland/X11）；本编译{}图形界面。\n\
         MCP 工具：hosts_list / host_use / system_overview / system_load /\n\
         process_list / process_details / process_signal / process_nice /\n\
         scheduler_groups / scheduler_status / scheduler_set_limit /\n\
         scheduler_group_action / host_capabilities / psi_status /\n\
         network_connections / filesystems / probe_* / ebpf_doctor / policy_status /\n\
         diag_start / diag_add_evidence / diag_submit_plan / diag_approve /\n\
         diag_execute / diag_verify / diag_status / diag_abort\n\
         另提供 prompts（诊断工作流）；运行 mcp 后可用 tools/list 查看实时清单",
        env!("CARGO_PKG_VERSION"),
        if cfg!(feature = "gui") { "包含" } else { "未包含" }
    );
}

/// 按需运行 sched.runqlat eBPF 探针（#53/#61 的固定 kind 入口）。
///
/// 用法：system-monitor ebpf-runqlat [--secs N]（N 为限时窗口秒数，受 SM_EBPF_MAX_SECS 约束）
fn ebpf_runqlat(argv: &[String]) {
    let mut secs: u32 = 5;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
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
                    "用法：system-monitor ebpf-runqlat [--secs N]\n\
                     N 为限时窗口秒数（受 SM_EBPF_MAX_SECS 预算约束）；输出单行 JSON"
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
    match monitor_linux::ebpfprog::run_runqlat(secs) {
        Ok(r) => println!("{}", r.to_json()),
        Err(e) if e.is_unsupported() => {
            println!("{}", serde_json::json!({"state": "unsupported", "reason": e.reason()}));
        }
        Err(e) => {
            println!("{}", serde_json::json!({"state": "error", "reason": e.reason()}));
            std::process::exit(1);
        }
    }
}

/// 按 kind 运行探针：system-monitor ebpf-probe --kind <k> [--secs N]
///
/// kind 取自共享事件契约表（sched.runqlat / blockio.latency / blockio.error /
/// memory.oom …）与探针注册表；`sched.offcpu` 是例外——它产出探针本地记录
/// （`channel: probe-local`，bpf-event/v1 尚无 offcpu kind）。unsupported 是
/// 合法结论（退出码 0），内部失败退出码 1。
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
                     blockio.error / memory.oom）；sched.offcpu 走探针本地记录通道\n\
                     （histogram + wait_ns/wait_count + stacks，无 bpf-event）；\n\
                     输出单行 JSON"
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

/// 签发 MCP L3 动作的一次性审批凭证（带外：由人在本机执行，token 转交给 AI 会话）。
/// 用法：system-monitor mcp-approve --tool process_signal --args '{"pid":123,"signal":"KILL"}' --ttl 60
fn mcp_approve(argv: &[String]) {
    let mut tool = String::new();
    let mut raw_args = String::new();
    let mut ttl: u64 = 60;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--tool" if i + 1 < argv.len() => {
                i += 1;
                tool = argv[i].clone();
            }
            "--args" if i + 1 < argv.len() => {
                i += 1;
                raw_args = argv[i].clone();
            }
            "--ttl" if i + 1 < argv.len() => {
                i += 1;
                ttl = argv[i].parse().unwrap_or(60);
            }
            other => {
                eprintln!("未知参数：{other}");
                print_approve_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }
    if tool.is_empty() {
        print_approve_usage();
        std::process::exit(2);
    }
    let args: serde_json::Value = if raw_args.trim().is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_str(&raw_args) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("--args 不是合法 JSON：{e}");
                std::process::exit(2);
            }
        }
    };
    match mcppolicy::issue_approval(&tool, &args, ttl) {
        Ok(ap) => {
            println!("approval_token: {}", ap.token);
            println!("tool:  {tool}");
            println!("args:  {}", ap.params);
            let exp = ap.expires_at;
            println!("有效期至 unix {exp}（{ttl} 秒）；一次性使用，绑定以上参数。");
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

fn print_approve_usage() {
    eprintln!(
        "用法：system-monitor mcp-approve --tool <工具名> --args '<参数JSON>' --ttl <秒>\n\
         示例：system-monitor mcp-approve --tool process_signal --args '{{\"pid\":123,\"signal\":\"KILL\"}}' --ttl 60"
    );
}

/// 从已持久化的诊断会话离线生成脱敏 Markdown 复盘报告（#85）。
///
/// 纯只读：读取会话 JSON、渲染到 stdout 或 `--out` 文件（0600 原子写）；
/// 不写会话存储、不触发采集、不恢复执行、不联网。
/// 执行回显缺省不导出（被批准命令在主机上的真实输出，内容不可控）；
/// `--include-exec-output` 导出脱敏后的回显。
/// 用法：system-monitor diag-report (--session <id> | --list) [--out <file>] [--dir <diag目录>] [--include-exec-output]
fn diag_report(argv: &[String]) {
    let mut session = String::new();
    let mut out = String::new();
    let mut dir = String::new();
    let mut list = false;
    let mut include_exec_output = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--session" if i + 1 < argv.len() => {
                i += 1;
                session = argv[i].clone();
            }
            "--out" if i + 1 < argv.len() => {
                i += 1;
                out = argv[i].clone();
            }
            "--dir" if i + 1 < argv.len() => {
                i += 1;
                dir = argv[i].clone();
            }
            "--list" => list = true,
            "--include-exec-output" => include_exec_output = true,
            "-h" | "--help" => {
                println!(
                    "用法：system-monitor diag-report (--session <id> | --list) [--out <file>] [--dir <目录>] [--include-exec-output]\n\
                     从本地诊断会话存档（默认 ~/.local/share/system-monitor/diag/，可用 --dir 覆盖）\n\
                     生成脱敏 Markdown 复盘报告；省略 --out 时写到 stdout。\n\
                     只读：不修改会话、不发起采集、不联网。\n\
                     执行回显缺省不导出；--include-exec-output 导出脱敏后的回显（仍可能含主机相关内容，外发前请复核）。"
                );
                return;
            }
            other => {
                eprintln!("未知参数：{other}");
                print_diag_report_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let dir_path = if dir.is_empty() {
        match mcppolicy::data_dir() {
            Some(d) => d.join("diag"),
            None => {
                eprintln!("无法确定数据目录（HOME 未设置）；请用 --dir 指定会话存档目录");
                std::process::exit(1);
            }
        }
    } else {
        std::path::PathBuf::from(dir)
    };
    if list {
        let store = monitor_app::diagnose::SessionStore::load_from(dir_path);
        let sums = store.summaries(usize::MAX);
        if sums.is_empty() {
            println!("（该目录没有会话存档）");
            return;
        }
        println!("会话 id\t阶段\t证据\t方案\t创建（UTC）");
        for s in sums {
            let created = s["created_at"].as_u64().unwrap_or(0);
            println!(
                "{}\t{}\t{}\t{}\t{}",
                s["session"].as_str().unwrap_or("?"),
                s["phase"].as_str().unwrap_or("?"),
                s["evidences"].as_u64().unwrap_or(0),
                s["plans"].as_u64().unwrap_or(0),
                monitor_core::evidence::rfc3339_utc(created),
            );
        }
        return;
    }
    if session.is_empty() {
        print_diag_report_usage();
        std::process::exit(2);
    }
    let Some(sess) = monitor_app::diagnose::load_session_file(&dir_path, &session) else {
        eprintln!("会话 {session} 不存在或无法读取（目录 {}）", dir_path.display());
        std::process::exit(1);
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let md = monitor_app::diag_report::render_report_with(
        &sess,
        now,
        &monitor_app::diag_report::ReportOptions {
            include_exec_output,
        },
    );
    if out.is_empty() {
        print!("{md}");
    } else {
        let path = std::path::PathBuf::from(&out);
        // 报告源自含敏感信息的会话存档：与会话文件同级的 0600 私密权限原子写
        match monitor_core::fsutil::atomic_write(&path, md.as_bytes(), monitor_core::fsutil::MODE_PRIVATE) {
            Ok(()) => println!("报告已写入 {}（权限 0600；会话存档未被修改）", path.display()),
            Err(e) => {
                eprintln!("写入失败：{e}");
                std::process::exit(1);
            }
        }
    }
}

fn print_diag_report_usage() {
    eprintln!(
        "用法：system-monitor diag-report (--session <id> | --list) [--out <file>] [--dir <目录>] [--include-exec-output]\n\
         示例：system-monitor diag-report --list\n\
         \x20      system-monitor diag-report --session diag-1730000000-123-1 --out report.md"
    );
}

#[cfg(feature = "gui")]
fn gui_main() {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 880.0])
            .with_min_inner_size([1000.0, 640.0])
            .with_title("系统监视器"),
        ..Default::default()
    };
    if let Err(e) = eframe::run_native(
        "system-monitor",
        options,
        Box::new(|cc| Ok(Box::new(app::CpuManagerApp::new(cc)))),
    ) {
        eprintln!("图形界面启动失败：{e}");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "gui"))]
fn gui_main() {}
