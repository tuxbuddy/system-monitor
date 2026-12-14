//! 容器 / Pod 关联观测（#42）：从 cgroupfs 解析容器身份、资源占用与 Pod 归属。
//!
//! 采集面（本地 cgroup v2，不依赖运行时 SDK）：
//! - **身份**：运行时（docker / containerd / crio / podman）、容器 id、容器名（可得时）、
//!   cgroup 路径、Kubernetes Pod UID 与 QoS；
//! - **资源**：CPU 时间、内存、PIDs、IO 字节，以及配额（cpu.max / memory.max / pids.max）；
//! - **命名空间**：mnt / pid / net / uts / ipc / cgroup / user 的 inode，以及是否与宿主共享；
//! - **启动时间**：由容器内最早进程的 starttime 推算。
//!
//! 不伪造能力（仓库既有不变量）：镜像名、容器名、Pod 命名空间需要运行时元数据
//! （docker inspect / CRI），本仓默认拿不到 ⇒ 明确标 `quality=unsupported` + 原因，
//! **不返回占位值，也不把「拿不到」当成「没有」**。
//!
//! 边界：本模块只做「cgroup 路径 → 容器 / Pod」的关联；Pod UID → 命名空间/名称、
//! 镜像与 CRI 元数据注入属控制面职责（manage-agent#15 关注 eBPF 侧元数据注入）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use monitor_core::evidence::{self, EvidenceRecord, Quality};
use serde_json::{json, Value};

/// cgroup v2 根目录。
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// 容器运行时。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Runtime {
    /// Docker（cgroupfs 或 systemd driver）。
    Docker,
    /// containerd（含 CRI containerd）。
    Containerd,
    /// CRI-O。
    Crio,
    /// Podman（libpod）。
    Podman,
    /// 未能判定。
    #[default]
    Unknown,
}

impl Runtime {
    /// 运行时标识（进 resource_id 与证据值）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Containerd => "containerd",
            Self::Crio => "crio",
            Self::Podman => "podman",
            Self::Unknown => "unknown",
        }
    }
}

/// 从 cgroup 路径解析出的容器身份（纯函数，可单测）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContainerIdentity {
    /// 运行时。
    pub runtime: Runtime,
    /// 容器 id（64 位十六进制；systemd driver 下部分运行时给的是名字）。
    pub container_id: Option<String>,
    /// 容器名（cgroup 路径里带名字时可得；否则需运行时元数据）。
    pub container_name: Option<String>,
    /// Kubernetes Pod UID。
    pub pod_uid: Option<String>,
    /// Kubernetes Pod QoS（besteffort / burstable / guaranteed）。
    pub pod_qos: Option<String>,
    /// 是否位于 Kubernetes 的 kubepods 层级。
    pub kubernetes: bool,
}

impl ContainerIdentity {
    /// 容器级 resource_id（派生口径：`res_<运行时>_<id 前 12 位或名字>`）。
    ///
    /// 控制面 Resource Contract（manage-service#6）落地后应直接下发规范 ID。
    pub fn resource_id(&self) -> String {
        let token = self
            .container_id
            .as_deref()
            .map(|id| id.chars().take(12).collect::<String>())
            .or_else(|| self.container_name.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let mut out = format!("res_{}_", self.runtime.as_str());
        for c in token.chars() {
            if c.is_ascii_alphanumeric() {
                out.push(c.to_ascii_lowercase());
            } else {
                out.push('_');
            }
        }
        out
    }
}

/// 判断 token 是否像容器 id（长十六进制）。
fn looks_like_id(token: &str) -> bool {
    token.len() >= 32 && token.chars().all(|c| c.is_ascii_hexdigit())
}

/// 解析 cgroup 叶子段（如 `docker-<id>.scope` / `cri-containerd-<id>.scope` / `64hex`）。
fn parse_leaf(leaf: &str) -> Option<(Runtime, Option<String>, Option<String>)> {
    let base = leaf.strip_suffix(".scope").unwrap_or(leaf);
    let prefixes: &[(&str, Runtime)] = &[
        ("cri-containerd-", Runtime::Containerd),
        ("containerd-", Runtime::Containerd),
        ("crio-", Runtime::Crio),
        ("libpod-", Runtime::Podman),
        ("docker-", Runtime::Docker),
    ];
    for (prefix, rt) in prefixes {
        if let Some(rest) = base.strip_prefix(prefix) {
            let rest = rest.trim_end_matches(".scope");
            if rest.is_empty() {
                return None;
            }
            // 十六进制 ⇒ id；否则按名字处理（systemd driver 的行为随运行时而异）。
            if looks_like_id(rest) {
                return Some((*rt, Some(rest.to_string()), None));
            }
            return Some((*rt, None, Some(rest.to_string())));
        }
    }
    if looks_like_id(base) {
        return Some((Runtime::Docker, Some(base.to_string()), None));
    }
    None
}

/// 解析 cgroup 相对路径 → 容器身份。
///
/// 支持的形态（cgroup v2）：
/// - `/docker/<64hex>`（docker cgroupfs driver）
/// - `/system.slice/docker-<id|name>.scope`（docker systemd driver）
/// - `/system.slice/libpod-<id>.scope`（podman）
/// - `/kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid>.slice/cri-containerd-<id>.scope`
/// - `/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-<qos>.slice/kubelet-kubepods-<qos>-pod<uid>.slice/cri-containerd-<id>.scope`
///   （kubelet 跑在 systemd slice 里的包裹形态：kind / kubeadm systemd 驱动实测，#56）
/// - `/kubepods/<qos>/pod<uid>/<id>`（kubelet cgroupfs driver）
///
/// systemd 驱动会把 Pod UUID 的 `-` 转义成 `_`，解析时还原为规范 UUID 形态。
pub fn parse_cgroup_path(path: &str) -> Option<ContainerIdentity> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    // kubepods 层级定位：根下直挂（kubepods[.slice]）或 kubelet.slice 包裹形态
    // （kubelet-kubepods.slice）。按层级内容找，不假设固定段位。
    let kp = segs.iter().position(|s| {
        let t = s.trim_end_matches(".slice");
        t == "kubepods" || t.ends_with("-kubepods")
    });
    if let Some(kp) = kp {
        let mut id = ContainerIdentity { runtime: Runtime::Unknown, kubernetes: true, ..Default::default() };
        // 向下找 pod 段（可能没有 QoS 层：guaranteed 直挂形态）
        let pod_idx = segs.iter().enumerate().skip(kp + 1).find_map(|(i, s)| {
            let t = s.trim_end_matches(".slice");
            (t.starts_with("pod") || t.contains("-pod")).then_some(i)
        });
        // QoS = pod 段的前一段（排除 pod 段自身与 kubepods 本层）
        if let Some(pi) = pod_idx
            && pi > kp + 1
        {
            let q = segs[pi - 1].trim_end_matches(".slice");
            if !q.starts_with("pod") && !q.contains("-pod") {
                id.pod_qos = Some(q.rsplit('-').next().unwrap_or(q).to_string());
            }
        }
        if let Some(pi) = pod_idx {
            let p = segs[pi].trim_end_matches(".slice");
            let uid = p
                .strip_prefix("pod")
                .map(str::to_string)
                .or_else(|| p.find("-pod").map(|idx| p[idx + 4..].to_string()));
            if let Some(uid) = uid {
                id.pod_uid = Some(uid.replace('_', "-"));
            }
        }
        if let Some(leaf) = segs.last()
            && let Some((rt, cid, cname)) = parse_leaf(leaf)
        {
            id.runtime = rt;
            id.container_id = cid;
            id.container_name = cname;
        }
        return Some(id);
    }
    let leaf = segs.last()?;
    let (rt, cid, cname) = parse_leaf(leaf)?;
    Some(ContainerIdentity { runtime: rt, container_id: cid, container_name: cname, ..Default::default() })
}

/// PSI 单行（avg10/avg60/avg300/total）。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PressureLine {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total: u64,
}

/// 解析 cgroup v2 的 `<name>.pressure`（some/full 两段）。
pub fn parse_pressure(text: &str) -> (Option<PressureLine>, Option<PressureLine>) {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let kind = it.next().unwrap_or("");
        let mut vals = PressureLine::default();
        for kv in it {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k {
                "avg10" => vals.avg10 = v.parse().unwrap_or(0.0),
                "avg60" => vals.avg60 = v.parse().unwrap_or(0.0),
                "avg300" => vals.avg300 = v.parse().unwrap_or(0.0),
                "total" => vals.total = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        match kind {
            "some" => some = Some(vals),
            "full" => full = Some(vals),
            _ => {}
        }
    }
    (some, full)
}

/// cgroup id = cgroup 目录的 kernfs inode 号（内核 cgroup id 即此 inode），
/// 与 BPF `bpf_get_current_cgroup_id()` 对齐 ⇒ 可把内核事件归因到容器。
pub fn cgroup_id_of(dir: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).ok().map(|m| m.ino())
}

/// 容器的一次采集结果。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContainerInfo {
    /// 身份（来自 cgroup 路径）。
    pub identity: ContainerIdentity,
    /// cgroup 相对路径。
    pub cgroup_path: String,
    /// 容器内进程数。
    pub pids: Option<u64>,
    /// 累计 CPU 时间（微秒）。
    pub cpu_usage_usec: Option<u64>,
    /// cpu.max 原文（"max" 或 "quota period"）。
    pub cpu_max: Option<String>,
    /// CPU 配额周期数（cpu.stat nr_periods）：容器被限速的周期数。
    pub cpu_nr_periods: Option<u64>,
    /// 被节流（限速）次数（cpu.stat nr_throttled）。
    pub cpu_nr_throttled: Option<u64>,
    /// 节流累计时长（微秒，cpu.stat throttled_usec）。
    pub cpu_throttled_usec: Option<u64>,
    /// cgroup id（= cgroup 目录的 kernfs inode 号）：与 BPF
    /// `bpf_get_current_cgroup_id()` 对齐，用于把内核事件归因到容器。
    pub cgroup_id: Option<u64>,
    /// 当前内存占用（字节）。
    pub memory_current: Option<u64>,
    /// memory.max 原文。
    pub memory_max: Option<String>,
    /// memory.high 原文（软限；"max" 表示不限）。
    pub memory_high: Option<String>,
    /// memory.pressure 的 some（PSI）。
    pub memory_pressure_some: Option<PressureLine>,
    /// memory.pressure 的 full（PSI；内存回收吃满时 > 0）。
    pub memory_pressure_full: Option<PressureLine>,
    /// pids.max 原文（"max" 或上限数字；与 cpu.max / memory.max 同构）。
    pub pids_max: Option<String>,
    /// 累计读字节（io.stat）。
    pub io_read_bytes: Option<u64>,
    /// 累计写字节（io.stat）。
    pub io_write_bytes: Option<u64>,
    /// 容器网络命名空间累计收字节（/proc/<pid>/net/dev 全接口求和；读不到 ⇒ None）。
    pub net_rx_bytes: Option<u64>,
    /// 容器网络命名空间累计发字节（同上）。
    pub net_tx_bytes: Option<u64>,
    /// 容器 netns 视角的代表进程（读 /proc/<pid>/net/* 用；内部字段，不进 JSON）。
    pub netns_pid: Option<i32>,
    /// 启动时间（RFC3339 UTC）。
    pub start_time: Option<String>,
    /// 命名空间 inode → 是否与宿主共享。
    pub namespaces: BTreeMap<String, (u64, bool)>,
    /// 镜像名（需运行时元数据；默认拿不到）。
    pub image: Option<String>,
}

impl ContainerInfo {
    /// 容器级 resource_id。
    pub fn resource_id(&self) -> String {
        self.identity.resource_id()
    }

    /// 摘要 JSON（MCP 工具输出）。
    pub fn to_json(&self) -> Value {
        json!({
            "resource_id": self.resource_id(),
            "runtime": self.identity.runtime.as_str(),
            "container_id": self.identity.container_id,
            "container_name": self.identity.container_name,
            "pod_uid": self.identity.pod_uid,
            "pod_qos": self.identity.pod_qos,
            "kubernetes": self.identity.kubernetes,
            "cgroup_path": self.cgroup_path,
            "pids": self.pids,
            "cpu_usage_usec": self.cpu_usage_usec,
            "cpu_max": self.cpu_max,
            "cpu_nr_periods": self.cpu_nr_periods,
            "cpu_nr_throttled": self.cpu_nr_throttled,
            "cpu_throttled_usec": self.cpu_throttled_usec,
            "cgroup_id": self.cgroup_id,
            "memory_current": self.memory_current,
            "memory_max": self.memory_max,
            "memory_high": self.memory_high,
            "memory_pressure_some": self.memory_pressure_some.map(|p| json!({
                "avg10": p.avg10, "avg60": p.avg60, "avg300": p.avg300, "total": p.total,
            })),
            "memory_pressure_full": self.memory_pressure_full.map(|p| json!({
                "avg10": p.avg10, "avg60": p.avg60, "avg300": p.avg300, "total": p.total,
            })),
            "pids_max": self.pids_max,
            "io_read_bytes": self.io_read_bytes,
            "io_write_bytes": self.io_write_bytes,
            "net_rx_bytes": self.net_rx_bytes,
            "net_tx_bytes": self.net_tx_bytes,
            "start_time": self.start_time,
            "namespaces": self.namespaces.iter()
                .map(|(k, (ino, shared))| json!({"ns": k, "inode": ino, "shared_with_host": shared}))
                .collect::<Vec<_>>(),
            "image": self.image,
        })
    }

    /// 容器证据（按 Evidence Contract；拿不到的字段标 unsupported + 原因）。
    pub fn evidence(&self, seq: &mut u64, source: &str) -> Vec<EvidenceRecord> {
        let rid = self.resource_id();
        let mut out = Vec::new();
        let mut push = |kind: &str, value: Option<Value>, unit: &str, window: &str, reason: Option<String>| {
            let mut rec = EvidenceRecord::new(&evidence::evidence_id(*seq), &rid, source, kind);
            *seq += 1;
            match value {
                Some(v) => {
                    rec.value = Some(v);
                    rec.unit = Some(unit.to_string());
                    rec.window = Some(window.to_string());
                    rec.quality = Quality::Valid;
                }
                None => {
                    rec.quality = Quality::Unsupported;
                    rec.reason = Some(reason.unwrap_or_else(|| format!("{kind} 不可用")));
                }
            }
            out.push(rec);
        };

        // ---- 容器级瓶颈证据（issue #72）----
        push(
            "container.cpu.throttled",
            self.cpu_nr_throttled.map(|v| json!(v)),
            "count",
            "instant",
            Some("cpu.stat 无 nr_throttled：该 cgroup 未提供 CPU 配额节流计数".to_string()),
        );
        push(
            "container.cpu.throttled_usec",
            self.cpu_throttled_usec.map(|v| json!(v)),
            "microseconds",
            "instant",
            Some("cpu.stat 无 throttled_usec：读不到节流累计时长".to_string()),
        );
        push(
            "container.memory.high",
            self.memory_high.as_ref().map(|v| json!(v)),
            "text",
            "instant",
            Some("读不到 memory.high：该 cgroup 未提供内存软限".to_string()),
        );
        push(
            "container.memory.pressure.some",
            self.memory_pressure_some.map(|p| json!(p.avg10)),
            "percent",
            "avg10",
            Some("读不到 memory.pressure：该 cgroup 未提供 PSI 压力".to_string()),
        );
        push(
            "container.memory.pressure.full",
            self.memory_pressure_full.map(|p| json!(p.avg10)),
            "percent",
            "avg10",
            Some("读不到 memory.pressure：该 cgroup 未提供 PSI 压力".to_string()),
        );
        push(
            "container.cgroup_id",
            self.cgroup_id.map(|v| json!(v.to_string())),
            "text",
            "instant",
            Some("读不到 cgroup 目录 inode：无法与内核事件对齐".to_string()),
        );

        push("container.identity.runtime", Some(json!(self.identity.runtime.as_str())), "text", "instant", None);
        push(
            "container.identity.id",
            self.identity.container_id.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("cgroup 路径里不含容器 id（systemd driver 场景可能只给名字）".to_string()),
        );
        push(
            "container.identity.name",
            self.identity.container_name.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("cgroup 路径里不含容器名：需要运行时元数据（docker inspect / CRI）".to_string()),
        );
        push(
            "container.identity.pod_uid",
            self.identity.pod_uid.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("不在 Kubernetes 的 kubepods 层级：未关联到 Pod".to_string()),
        );
        push(
            "container.identity.pod_qos",
            self.identity.pod_qos.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("不在 Kubernetes 的 kubepods 层级：未关联到 Pod".to_string()),
        );
        push(
            "container.pids",
            self.pids.map(|v| json!(v)),
            "count",
            "instant",
            Some("读不到 cgroup.procs".to_string()),
        );
        push(
            "container.cpu.usage",
            self.cpu_usage_usec.map(|v| json!(v)),
            "microseconds",
            "cumulative",
            Some("读不到 cpu.stat 的 usage_usec".to_string()),
        );
        push(
            "container.memory.usage",
            self.memory_current.map(|v| json!(v)),
            "bytes",
            "instant",
            Some("读不到 memory.current（cgroup 未启用 memory 控制器）".to_string()),
        );
        push(
            "container.io.read_bytes",
            self.io_read_bytes.map(|v| json!(v)),
            "bytes",
            "cumulative",
            Some("读不到 io.stat 的 rbytes".to_string()),
        );
        push(
            "container.io.write_bytes",
            self.io_write_bytes.map(|v| json!(v)),
            "bytes",
            "cumulative",
            Some("读不到 io.stat 的 wbytes".to_string()),
        );
        push(
            "container.net.rx_bytes",
            self.net_rx_bytes.map(|v| json!(v)),
            "bytes",
            "cumulative",
            Some("读不到容器网络命名空间的 /proc/<pid>/net/dev（容器无进程 / hidepid / 权限不足）".to_string()),
        );
        push(
            "container.net.tx_bytes",
            self.net_tx_bytes.map(|v| json!(v)),
            "bytes",
            "cumulative",
            Some("读不到容器网络命名空间的 /proc/<pid>/net/dev（容器无进程 / hidepid / 权限不足）".to_string()),
        );
        push(
            "container.limits.cpu",
            self.cpu_max.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("读不到 cpu.max".to_string()),
        );
        push(
            "container.limits.memory",
            self.memory_max.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("读不到 memory.max（cgroup 未启用 memory 控制器）".to_string()),
        );
        push(
            "container.limits.pids",
            self.pids_max.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("读不到 pids.max".to_string()),
        );
        push(
            "container.start_time",
            self.start_time.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("容器内进程已退出或读不到 /proc/<pid>/stat 的 starttime".to_string()),
        );
        push(
            "container.image",
            self.image.clone().map(|v| json!(v)),
            "text",
            "instant",
            Some("cgroupfs 不含镜像信息：需要运行时元数据（docker inspect / CRI）".to_string()),
        );
        for (ns, (inode, shared)) in &self.namespaces {
            push(
                &format!("container.namespace.{ns}"),
                Some(json!(format!("{inode}:{}", if *shared { "shared" } else { "isolated" }))),
                "text",
                "instant",
                None,
            );
        }
        if self.namespaces.is_empty() {
            // 读不到 ≠ 不存在：明确说明原因，避免被读成「容器没有命名空间」。
            push(
                "container.namespace",
                None,
                "text",
                "instant",
                Some("读不到容器进程的命名空间 inode：需同 user namespace 权限或 CAP_SYS_PTRACE".to_string()),
            );
        }
        out
    }
}

/// 读 u64 文件（trim 后解析）。
fn read_u64(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// 读 `key value` 形式（cpu.stat 等）。
fn read_kv(path: &Path) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let mut it = line.split_whitespace();
            if let (Some(k), Some(v)) = (it.next(), it.next())
                && let Ok(n) = v.parse::<u64>()
            {
                out.insert(k.to_string(), n);
            }
        }
    }
    out
}

/// 读 `key=value` 形式（io.stat）。
fn read_kv_eq(path: &Path) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            for kv in line.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=')
                    && let Ok(n) = v.parse::<u64>()
                {
                    out.insert(k.to_string(), n);
                }
            }
        }
    }
    out
}

/// 读 cgroup 里的进程号列表。
fn read_procs(dir: &Path) -> Vec<i32> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string(dir.join("cgroup.procs")) {
        for line in text.lines() {
            if let Ok(pid) = line.trim().parse::<i32>() {
                out.push(pid);
            }
        }
    }
    out
}

/// 解析 /proc/<pid>/net/dev 文本：全接口累计 (rx_bytes, tx_bytes) 求和。
/// 首两行是表头；每行 `iface: rx... | tx...`，rx 取第 1 个数、tx 取第 9 个数（'|' 后第 1 个）。
fn parse_net_dev(text: &str) -> Option<(u64, u64)> {
    let mut rx: u64 = 0;
    let mut tx: u64 = 0;
    let mut seen = false;
    for line in text.lines().skip(2) {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let nums: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if nums.len() < 9 {
            continue;
        }
        rx = rx.saturating_add(nums[0]);
        tx = tx.saturating_add(nums[8]);
        seen = true;
    }
    seen.then_some((rx, tx))
}

/// 读容器网络命名空间的累计收发字节：取 cgroup 第一个进程的 /proc/<pid>/net/dev
/// （该路径按进程所在 netns 视角呈现，等价于容器网络命名空间的接口计数）。
/// 读不到 ⇒ None（证据层标 unsupported + reason，不伪造 0）。
fn read_net_dev(pid: i32) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/net/dev")).ok()?;
    parse_net_dev(&text)
}

/// 解析 /proc/<pid>/net/snmp 文本：返回 (Tcp RetransSegs, Ip InDiscards+OutDiscards)。
/// snmp 是「段名: 表头行 / 段名: 数值行」成对出现；缺 Tcp 段 ⇒ None（不伪造）。
/// 为什么用 snmp 而不是 BPF per-cgroup（#81 实测）：重传在 softirq 上下文触发，
/// `current` 是被中断的 idle 线程（comm=swapper/0、cgroup=root），cgroup_id 不可归因；
/// netstat/snmp 是**按 netns**维护的，天然就是容器维度。
pub fn parse_net_snmp(text: &str) -> Option<(u64, u64)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut retrans: Option<u64> = None;
    let mut discards: Option<u64> = None;
    let mut i = 0;
    while i + 1 < lines.len() {
        let Some((sec, rest)) = lines[i].split_once(':') else {
            i += 1;
            continue;
        };
        let keys: Vec<&str> = rest.split_whitespace().collect();
        let is_header = keys.first().is_some_and(|k| k.chars().next().is_some_and(|c| !c.is_ascii_digit()));
        if !is_header {
            i += 1;
            continue;
        }
        let vals: Vec<&str> = lines[i + 1]
            .split_once(':')
            .map(|(_, v)| v.split_whitespace().collect())
            .unwrap_or_default();
        if keys.len() == vals.len() {
            let get = |name: &str| -> Option<u64> {
                let idx = keys.iter().position(|k| *k == name)?;
                vals.get(idx)?.parse().ok()
            };
            if sec == "Tcp" {
                retrans = get("RetransSegs");
            } else if sec == "Ip" {
                discards = Some(get("InDiscards").unwrap_or(0) + get("OutDiscards").unwrap_or(0));
            }
        }
        i += 2;
    }
    Some((retrans?, discards.unwrap_or(0)))
}

/// 读某进程所在 netns 的累计 (RetransSegs, IP 丢弃)。
fn read_net_retrans(pid: i32) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/net/snmp")).ok()?;
    parse_net_snmp(&text)
}

/// 网络归因窗口的容器维度（#81）：resource_id → (RetransSegs 差值, IP 丢弃差值)。
pub type NetDeltaMap = std::collections::HashMap<String, (u64, u64)>;

/// 全系统同窗口网络总量（#81 分母）：宿主 netns + 各**独立** netns 容器的差值之和。
///
/// 宿主 netns 的 snmp **不含**容器独立 netns 的计数，直接拿宿主当分母会恒为 0；
/// 与宿主共享 netns 的容器（hostNetwork 类）与宿主读到的是同一份计数，必须去重。
pub fn system_net_total(host: (u64, u64), deltas: &[(bool, (u64, u64))]) -> (u64, u64) {
    let mut total = host;
    for (shared_netns, d) in deltas {
        if !shared_netns {
            total.0 = total.0.saturating_add(d.0);
            total.1 = total.1.saturating_add(d.1);
        }
    }
    total
}

/// 网络归因窗口（#81）：T0 采样各容器与宿主的 (RetransSegs, IP 丢弃) 累计 →
/// sleep `secs` → T1 采样，返回**差值**。
///
/// 返回 (resource_id → 容器差值, **全系统同窗口总量**, 读不到时的原因)。
/// 总量 = 宿主 netns + 独立 netns 容器（共享 netns 去重），见 `system_net_total`——
/// 宿主 netns 的 snmp 不含容器独立 netns 计数，拿宿主当分母会恒为 0（#81 实测）。
/// 容器在任一时刻读不到 ⇒ 该容器缺席（上层按 insufficient 处理，不伪造 0）。
pub fn net_retrans_window(secs: u32) -> (NetDeltaMap, Option<(u64, u64)>, Option<String>) {
    use std::collections::HashMap;
    let containers = detect();
    let mut t0: HashMap<String, (u64, u64)> = HashMap::new();
    for c in &containers {
        if let Some(v) = c.netns_pid.and_then(read_net_retrans) {
            t0.insert(c.identity.resource_id(), v);
        }
    }
    let host0 = read_net_retrans(std::process::id() as i32);
    std::thread::sleep(std::time::Duration::from_secs(u64::from(secs.max(1))));
    let mut t1: HashMap<String, (u64, u64)> = HashMap::new();
    for c in &containers {
        if let Some(v) = c.netns_pid.and_then(read_net_retrans) {
            t1.insert(c.identity.resource_id(), v);
        }
    }
    let host1 = read_net_retrans(std::process::id() as i32);
    let mut out: HashMap<String, (u64, u64)> = HashMap::new();
    for (rid, a) in t0 {
        if let Some(b) = t1.get(&rid) {
            out.insert(rid, (b.0.saturating_sub(a.0), b.1.saturating_sub(a.1)));
        }
    }
    let host = match (host0, host1) {
        (Some(a), Some(b)) => Some((b.0.saturating_sub(a.0), b.1.saturating_sub(a.1))),
        _ => None,
    };
    let reason = host
        .is_none()
        .then(|| "读不到宿主 netns 的 /proc/net/snmp（Tcp 段缺失）".to_string());
    // 分母 = 全系统总量（宿主 netns + 独立 netns 容器；共享 netns 去重）
    let total = host.map(|h| {
        let shared: Vec<(bool, (u64, u64))> = containers
            .iter()
            .filter_map(|c| {
                let d = out.get(&c.identity.resource_id())?;
                let shared = c
                    .namespaces
                    .get("net")
                    .map(|(_, s)| *s)
                    .unwrap_or(false);
                Some((shared, *d))
            })
            .collect();
        system_net_total(h, &shared)
    });
    (out, total, reason)
}

/// 命名空间 inode。
fn ns_inode(pid: i32, ns: &str) -> Option<u64> {
    let link = std::fs::read_link(format!("/proc/{pid}/ns/{ns}")).ok()?;
    let text = link.to_string_lossy().to_string();
    let inner = text.trim_start_matches("ns:[").trim_end_matches(']');
    inner.parse().ok()
}

/// 宿主的命名空间 inode（用于判定是否共享）。
fn host_namespaces() -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for ns in ["mnt", "pid", "net", "uts", "ipc", "cgroup", "user"] {
        if let Some(ino) = ns_inode(std::process::id() as i32, ns) {
            out.insert(ns.to_string(), ino);
        }
    }
    out
}

/// 内核启动时间（Unix 秒）。
fn boot_time_secs() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// 每秒时钟滴答数（USER_HZ）。
fn clock_ticks() -> u64 {
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

/// 进程的 starttime（自开机起的滴答数）。
fn proc_starttime(pid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let snap = crate::procstats::parse_proc_stat(&text)?;
    if snap.starttime == 0 { None } else { Some(snap.starttime) }
}

/// 采集单个容器 cgroup 目录。
fn collect_container(root: &Path, rel: &str, identity: ContainerIdentity) -> ContainerInfo {
    let dir = root.join(rel);
    let procs = read_procs(&dir);
    let cpu_stat = read_kv(&dir.join("cpu.stat"));
    let io_stat = read_kv_eq(&dir.join("io.stat"));
    let host_ns = host_namespaces();

    let mut namespaces = BTreeMap::new();
    if let Some(pid) = procs.first() {
        for ns in ["mnt", "pid", "net", "uts", "ipc", "cgroup", "user"] {
            if let Some(ino) = ns_inode(*pid, ns) {
                let shared = host_ns.get(ns).is_some_and(|h| *h == ino);
                namespaces.insert(ns.to_string(), (ino, shared));
            }
        }
    }

    let start_time = procs
        .iter()
        .filter_map(|p| proc_starttime(*p))
        .min()
        .and_then(|ticks| boot_time_secs().map(|bt| evidence::rfc3339_utc(bt + ticks / clock_ticks())));

    // 容器网络命名空间的累计收发字节（#81：容器级网络指标）
    let netns_pid = procs.first().copied();
    let net = netns_pid.and_then(read_net_dev);

    // 内存压力（cgroup v2 的 memory.pressure；缺失 ⇒ None，证据层标 unsupported）
    let (mp_some, mp_full) = std::fs::read_to_string(dir.join("memory.pressure"))
        .map(|t| parse_pressure(&t))
        .unwrap_or((None, None));

    ContainerInfo {
        identity,
        cgroup_path: rel.to_string(),
        pids: Some(procs.len() as u64),
        cpu_usage_usec: cpu_stat.get("usage_usec").copied(),
        cpu_max: std::fs::read_to_string(dir.join("cpu.max")).ok().map(|s| s.trim().to_string()),
        // CPU 配额节流（issue #72：原先只取 usage_usec，把节流字段丢了）
        cpu_nr_periods: cpu_stat.get("nr_periods").copied(),
        cpu_nr_throttled: cpu_stat.get("nr_throttled").copied(),
        cpu_throttled_usec: cpu_stat.get("throttled_usec").copied(),
        cgroup_id: cgroup_id_of(&dir),
        memory_current: read_u64(&dir.join("memory.current")),
        memory_max: std::fs::read_to_string(dir.join("memory.max")).ok().map(|s| s.trim().to_string()),
        memory_high: std::fs::read_to_string(dir.join("memory.high")).ok().map(|s| s.trim().to_string()),
        memory_pressure_some: mp_some,
        memory_pressure_full: mp_full,
        pids_max: std::fs::read_to_string(dir.join("pids.max")).ok().map(|s| s.trim().to_string()),
        io_read_bytes: io_stat.get("rbytes").copied(),
        io_write_bytes: io_stat.get("wbytes").copied(),
        net_rx_bytes: net.map(|(r, _)| r),
        net_tx_bytes: net.map(|(_, t)| t),
        netns_pid,
        start_time,
        namespaces,
        image: None,
    }
}

/// 是否值得继续往下递归的目录名（只在容器相关子树里深挖，避免全量遍历）。
///
/// under_root 为真表示已经进入容器相关子树：此时继续下钻，但跳过用户会话
/// 与 systemd 单元（它们不是容器）。
fn should_descend(name: &str, under_root: bool) -> bool {
    if !under_root {
        return matches!(
            name,
            // kubelet.slice：kubelet 跑在 systemd slice 里时，kubepods 层级挂在
            // kubelet.slice/kubelet-kubepods.slice 下（kind / kubeadm systemd 驱动，#56）
            "docker" | "moby" | "kubepods" | "kubepods.slice" | "kubelet.slice" | "system.slice" | "machine.slice" | "containers" | "lxc"
        );
    }
    // 用户会话与 systemd 单元不是容器，跳过。
    if name.starts_with("user-") || name.starts_with("session-") || name.starts_with("systemd-") {
        return false;
    }
    true
}

/// 枚举 cgroup 根下的容器（限定在容器相关子树，深度受限）。
pub fn detect_at(root: &Path) -> Vec<ContainerInfo> {
    let mut out: Vec<ContainerInfo> = Vec::new();
    let mut stack: Vec<(PathBuf, String, bool, usize)> = vec![(root.to_path_buf(), String::new(), false, 0)];
    while let Some((dir, rel, under_root, depth)) = stack.pop() {
        if depth > 6 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let child_rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            if let Some(identity) = parse_cgroup_path(&child_rel)
                && (identity.container_id.is_some() || identity.container_name.is_some())
            {
                out.push(collect_container(root, &child_rel, identity));
                continue;
            }
            // 只在容器相关子树里继续下钻：顶层进白名单目录，进入子树后跳过
            // 用户会话与 systemd 单元（它们不是容器）。
            let descend = if under_root {
                should_descend(&name, true)
            } else {
                should_descend(&name, false)
            };
            if descend {
                stack.push((entry.path(), child_rel, under_root || descend, depth + 1));
            }
        }
    }
    out.sort_by(|a, b| a.cgroup_path.cmp(&b.cgroup_path));
    out
}

/// 枚举本机容器。
pub fn detect() -> Vec<ContainerInfo> {
    detect_at(Path::new(CGROUP_ROOT))
}

/// 当前是否处于 cgroup 命名空间（看不到宿主其它容器）。
pub fn in_cgroup_namespace() -> bool {
    std::fs::read_to_string("/proc/self/cgroup")
        .map(|t| t.lines().all(|l| l.trim_end().ends_with("::/") || l.trim_end().ends_with("::")))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_net_dev_sums_all_interfaces() {
        let text = "Inter-|   Receive                                                |  Transmit\n"
            .to_string()
            + " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            + "    lo: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n"
            + "  eth0: 1000 3 0 0 0 0 0 0 500 4 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(&text), Some((1100, 700)), "全接口求和：rx=100+1000, tx=200+500");
        // 表头缺失/畸形行：不 panic，按实际解析
        assert_eq!(parse_net_dev("no colon here\nstill nope\n"), None);
        assert_eq!(parse_net_dev(""), None);
        // 只有表头没有数据行 ⇒ None（不伪造 0）
        let header_only = "a\nb\n";
        assert_eq!(parse_net_dev(header_only), None);
    }

    #[test]
    fn parse_net_snmp_extracts_retrans_and_discards() {
        // 真实格式（成对的「段名: 表头 / 段名: 数值」行）
        let text = "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards\n\
Ip: 1 64 100 0 0 0 0 3 99 100 5\n\
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts\n\
Tcp: 1 200 120000 -1 10 20 1 3 4 1000 900 42 0 5\n";
        assert_eq!(
            parse_net_snmp(text),
            Some((42, 8)),
            "RetransSegs=42，InDiscards+OutDiscards=3+5=8"
        );
        // 缺 Tcp 段 ⇒ None（不伪造）
        let no_tcp = "Ip: Forwarding InDiscards OutDiscards\nIp: 1 0 0\n";
        assert_eq!(parse_net_snmp(no_tcp), None);
        // 畸形/空文本 ⇒ None
        assert_eq!(parse_net_snmp(""), None);
        assert_eq!(parse_net_snmp("garbage"), None);
    }

    #[test]
    fn system_net_total_sums_independent_netns_only() {
        // 宿主 netns (10, 1)；独立 netns 容器 (50, 0) 与 (5, 5)；共享 netns 容器 (99, 99) 去重
        let total = system_net_total(
            (10, 1),
            &[(false, (50, 0)), (false, (5, 5)), (true, (99, 99))],
        );
        assert_eq!(total, (65, 6), "共享 netns 不重复计（宿主已含）");
        // 空容器集合 ⇒ 就是宿主
        assert_eq!(system_net_total((3, 4), &[]), (3, 4));
    }

    #[test]
    fn docker_cgroupfs_path() {
        let id = "6ee6e90999ade93a95a9590580c991029f0015dc61ddeea0f127f35c4e1c6be2";
        let ident = parse_cgroup_path(&format!("/docker/{id}")).expect("应识别 docker");
        assert_eq!(ident.runtime, Runtime::Docker);
        assert_eq!(ident.container_id.as_deref(), Some(id));
        assert!(!ident.kubernetes);
    }

    #[test]
    fn docker_systemd_scope_path() {
        let ident = parse_cgroup_path("/system.slice/docker-abc123.scope").expect("应识别 docker scope");
        assert_eq!(ident.runtime, Runtime::Docker);
        assert_eq!(ident.container_name.as_deref(), Some("abc123"));
        assert!(ident.container_id.is_none());
    }

    #[test]
    fn kubepods_systemd_path_has_pod_uid_and_containerd() {
        let uid = "1a2b3c4d-1111-2222-3333-444455556666";
        let path = format!("/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{uid}.slice/cri-containerd-abc.scope");
        let ident = parse_cgroup_path(&path).expect("应识别 kubepods");
        assert!(ident.kubernetes);
        assert_eq!(ident.pod_uid.as_deref(), Some(uid));
        assert_eq!(ident.pod_qos.as_deref(), Some("besteffort"));
        assert_eq!(ident.runtime, Runtime::Containerd);
    }

    #[test]
    fn kubepods_cgroupfs_path() {
        let uid = "1a2b3c4d-1111-2222-3333-444455556666";
        let path = format!("/kubepods/burstable/pod{uid}/abcdef0123456789");
        let ident = parse_cgroup_path(&path).expect("应识别 kubepods cgroupfs");
        assert!(ident.kubernetes);
        assert_eq!(ident.pod_uid.as_deref(), Some(uid));
        assert_eq!(ident.pod_qos.as_deref(), Some("burstable"));
    }

    /// #56：kind / kubeadm systemd 驱动的 kubelet.slice 包裹形态，
    /// 且 systemd 把 UUID 的 `-` 转义成了 `_`（须还原为规范形态）。
    #[test]
    fn kubelet_slice_wrapped_kubepods_layout() {
        let uid = "32663c2c-2a86-4fa9-ae36-283c08d29a50";
        let path = "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod32663c2c_2a86_4fa9_ae36_283c08d29a50.slice/cri-containerd-18bcf6ea4604e900a5fe2e3549b8ccd1a34da4e6a6b45d3afd1d1dec02ccc535.scope";
        let ident = parse_cgroup_path(path).expect("应识别 kubelet 包裹形态");
        assert!(ident.kubernetes);
        assert_eq!(ident.pod_uid.as_deref(), Some(uid), "下划线须还原为规范 UUID");
        assert_eq!(ident.pod_qos.as_deref(), Some("besteffort"));
        assert_eq!(ident.runtime, Runtime::Containerd);
        assert!(ident.container_id.is_some());

        // 中间层目录不误判为容器
        let mid = parse_cgroup_path("/kubelet.slice/kubelet-kubepods.slice").unwrap();
        assert!(mid.kubernetes);
        assert!(mid.container_id.is_none() && mid.container_name.is_none());
    }

    /// #56：扫描器整树集成——根白名单含 kubelet.slice，深度内能发现 Pod 容器。
    #[test]
    fn detect_at_finds_kubelet_slice_pods() {
        let root = std::env::temp_dir().join(format!("sm-cgroup-{}", std::process::id()));
        let pod_dir = root.join(
            "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod1a2b3c4d_1111_2222_3333_444455556666.slice",
        );
        let leaf = pod_dir.join("cri-containerd-abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789.scope");
        std::fs::create_dir_all(&leaf).expect("建假 cgroup 树");
        let found = detect_at(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(found.len(), 1, "应恰发现一个容器：{:?}", found);
        let c = &found[0];
        assert_eq!(
            c.identity.pod_uid.as_deref(),
            Some("1a2b3c4d-1111-2222-3333-444455556666")
        );
        assert_eq!(c.identity.pod_qos.as_deref(), Some("burstable"));
        assert!(c.identity.kubernetes);
        assert_eq!(c.identity.runtime, Runtime::Containerd);
    }

    #[test]
    fn crio_and_podman_paths() {
        let crio = parse_cgroup_path("/kubepods.slice/kubepods-guaranteed.slice/kubepods-guaranteed-podX.slice/crio-9.scope").unwrap();
        assert_eq!(crio.runtime, Runtime::Crio);
        let podman = parse_cgroup_path("/system.slice/libpod-abc.scope").unwrap();
        assert_eq!(podman.runtime, Runtime::Podman);
    }

    #[test]
    fn non_container_paths_are_rejected() {
        assert!(parse_cgroup_path("/").is_none());
        assert!(parse_cgroup_path("/user.slice/user-1000.slice").is_none());
        assert!(parse_cgroup_path("/system.slice/systemd-journald.service").is_none());
    }

    #[test]
    fn resource_id_is_container_scoped() {
        let ident = parse_cgroup_path("/docker/6ee6e90999ade93a95a9590580c991029f0015dc61ddeea0f127f35c4e1c6be2").unwrap();
        assert_eq!(ident.resource_id(), "res_docker_6ee6e90999ad");
    }

    #[test]
    fn evidence_marks_unknown_fields_unsupported() {
        let ident = parse_cgroup_path("/docker/6ee6e90999ade93a95a9590580c991029f0015dc61ddeea0f127f35c4e1c6be2").unwrap();
        let info = ContainerInfo { identity: ident, cgroup_path: "/docker/6ee6".into(), ..Default::default() };
        let mut seq = 1u64;
        let evs = info.evidence(&mut seq, "system-monitor");
        let image = evs.iter().find(|e| e.kind == "container.image").expect("应有 image 证据");
        assert_eq!(image.quality, Quality::Unsupported);
        assert!(image.reason.is_some(), "拿不到镜像必须带原因");
        assert!(image.value.is_none(), "unsupported 不得带读数");
        let pod = evs.iter().find(|e| e.kind == "container.identity.pod_uid").unwrap();
        assert_eq!(pod.quality, Quality::Unsupported);
        // 命名空间读不到时必须标 unsupported + 原因（不能读成「没有命名空间」）
        let ns = evs.iter().find(|e| e.kind == "container.namespace").expect("应有命名空间维度证据");
        assert_eq!(ns.quality, Quality::Unsupported);
        assert!(ns.reason.is_some(), "命名空间维度必须带原因");
        assert!(ns.value.is_none());
        // 每个证据都必须通过契约校验。
        for e in &evs {
            e.validate().expect("证据必须符合契约");
        }
    }
}
