//! 受管 Agent CLI（#38）：真实 mTLS 传输的两个角色。
//!
//! 用法：
//!   monitor-agent serve --listen <addr> --cert <pem> --key <pem> --ca <pem> [--crl <pem>] [--peer <指纹>]
//!   monitor-agent connect --addr <host:port> --cert <pem> --key <pem> --ca <pem> [--server-name <name>] [--pin <指纹>]
//!       --task collect_overview|read-process|nice [--pid <pid>] [--value <nice>] [--repeat <n>]
//!
//! 任务类型是封闭集合（collect_overview / read_process / nice），不接受任意 shell。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use monitor_agent::agent::{AgentCore, LocalExecutor, LocalPolicy};
use monitor_agent::mtls::{MtlsAgentServer, MtlsClient, TlsFiles};
use monitor_agent::types::{ConstrainedKind, Task};
use serde_json::{json, Value};

fn usage() -> ! {
    eprintln!(
        "用法：\n  monitor-agent serve --listen <addr> --cert <pem> --key <pem> --ca <pem> [--crl <pem>] [--peer <指纹>] [--strict-peer]\n  monitor-agent connect --addr <host:port> --cert <pem> --key <pem> --ca <pem> [--server-name <name>] [--pin <指纹>] --task collect_overview|read-process|nice [--pid <pid>] [--value <nice>] [--repeat <n>]"
    );
    std::process::exit(2)
}

/// 极简参数解析：--key value 与布尔开关。
struct Opts {
    map: HashMap<String, String>,
    flags: Vec<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Self {
        let mut map = HashMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let Some(name) = a.strip_prefix("--") else {
                i += 1;
                continue;
            };
            if let Some((k, v)) = name.split_once('=') {
                map.insert(k.to_string(), v.to_string());
                i += 1;
                continue;
            }
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(name.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                flags.push(name.to_string());
                i += 1;
            }
        }
        Self { map, flags }
    }

    fn get(&self, k: &str) -> Option<String> {
        self.map.get(k).cloned()
    }

    fn req(&self, k: &str) -> String {
        match self.map.get(k) {
            Some(v) => v.clone(),
            None => {
                eprintln!("缺少参数 --{k}");
                usage()
            }
        }
    }

    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

/// 本机执行器：只读采集读 /proc，受限控制只允许 nice 上调。
struct ProcExecutor;

fn meminfo_kb(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

impl LocalExecutor for ProcExecutor {
    fn collect_overview(&self) -> Result<Value, String> {
        let loadavg = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        Ok(json!({
            "host": hostname(),
            "loadavg": loadavg.trim(),
            "mem_total_kb": meminfo_kb(&meminfo, "MemTotal:"),
            "mem_available_kb": meminfo_kb(&meminfo, "MemAvailable:"),
        }))
    }

    fn read_process(&self, pid: i32) -> Result<Value, String> {
        if pid <= 1 {
            return Err("拒绝读取 PID ≤ 1".to_string());
        }
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_err(|e| format!("读取 /proc/{pid}/stat 失败：{e}"))?;
        let comm = stat
            .split('(')
            .nth(1)
            .and_then(|s| s.split(')').next())
            .unwrap_or("")
            .to_string();
        Ok(json!({"pid": pid, "comm": comm}))
    }

    fn nice_lower(&self, pid: i32, value: i32) -> Result<Value, String> {
        if pid <= 1 {
            return Err("拒绝操作 init".to_string());
        }
        if !(0..=19).contains(&value) {
            return Err(format!("nice 值越界：{value}"));
        }
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, value) };
        if rc != 0 {
            return Err(format!("setpriority 失败：{}", std::io::Error::last_os_error()));
        }
        Ok(json!({"pid": pid, "nice": value}))
    }
}

fn cmd_serve(opts: &Opts) -> Result<(), String> {
    let files = TlsFiles::load(Path::new(&opts.req("cert")), Path::new(&opts.req("key")), Path::new(&opts.req("ca")))?;
    let crl = opts.get("crl").map(PathBuf::from);
    let fingerprint = opts.get("fingerprint").unwrap_or_else(|| "agent".to_string());
    let mut server = MtlsAgentServer::bind(
        &opts.req("listen"),
        &files,
        crl,
        !opts.has("strict-peer"),
        AgentCore::new(&fingerprint, LocalPolicy::default()),
    )?;
    if let Some(peer) = opts.get("peer") {
        server.trust_peer(&peer);
    }
    println!("monitor-agent serve: 监听 {}", server.local_addr()?);
    loop {
        match server.accept_session(&ProcExecutor) {
            Ok(s) => println!("session: peer={} tasks={} duplicates={}", s.peer_fingerprint, s.tasks, s.duplicates),
            Err(e) => eprintln!("session rejected: {e}"),
        }
    }
}

fn parse_task(opts: &Opts) -> Result<Task, String> {
    match opts.get("task").unwrap_or_else(|| "collect_overview".to_string()).as_str() {
        "collect_overview" => Ok(Task::CollectOverview),
        "read-process" => {
            let pid = opts.get("pid").ok_or("read-process 需要 --pid")?.parse::<i32>().map_err(|_| "--pid 非法")?;
            Ok(Task::ReadProcess { pid })
        }
        "nice" => {
            let pid = opts.get("pid").ok_or("nice 需要 --pid")?.parse::<i32>().map_err(|_| "--pid 非法")?;
            let value = opts.get("value").ok_or("nice 需要 --value")?.parse::<i32>().map_err(|_| "--value 非法")?;
            Ok(Task::ConstrainedControl { kind: ConstrainedKind::NiceLowerPriority { value }, pid })
        }
        other => Err(format!("未知任务类型：{other}")),
    }
}

fn cmd_connect(opts: &Opts) -> Result<(), String> {
    let files = TlsFiles::load(Path::new(&opts.req("cert")), Path::new(&opts.req("key")), Path::new(&opts.req("ca")))?;
    let server_name = opts.get("server-name").unwrap_or_else(|| "agent".to_string());
    let mut client = MtlsClient::new(&opts.req("addr"), &server_name, &files, opts.get("pin"))?;
    client.connect()?;
    println!(
        "monitor-agent connect: 已连接 Agent（证书指纹 {}）",
        client.peer_fingerprint.clone().unwrap_or_else(|| "unknown".to_string())
    );
    let task = parse_task(opts)?;
    let repeat = opts.get("repeat").unwrap_or_else(|| "1".to_string()).parse::<usize>().unwrap_or(1);
    for _ in 0..repeat.max(1) {
        let id = client.next_task_id();
        let r = client.send_task(id, &task)?;
        println!("{}", json!({"task_id": id, "ok": r.ok, "payload": r.payload}));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(sub) = args.first().cloned() else {
        usage()
    };
    let opts = Opts::parse(&args[1..]);
    let result = match sub.as_str() {
        "serve" => cmd_serve(&opts),
        "connect" => cmd_connect(&opts),
        _ => usage(),
    };
    if let Err(e) = result {
        eprintln!("错误：{e}");
        std::process::exit(1);
    }
}
