#!/usr/bin/env python3
"""容器内 MCP stdio 端到端验证：证据契约（#39）。

用法：verify-evidence-contract.py [system-monitor 二进制路径]

检查项：
  1. 诊断证据带齐契约字段（evidence_id/resource_id/kind/observed_at/value/unit/window/quality/reason/artifact_ref）；
  2. quality 非 valid 且缺 reason ⇒ 工具拒绝（不伪造能力）；
  3. unsupported 证据带原因且不带读数；
  4. 证据按 resource_id 聚合，多主机不串味；
  5. 方案可绑定 evidence_id，未知编号被拒；
  6. eBPF 能力按特性位探测并产出 capability.ebpf.* 证据（#43）；
  7. 内核观测 kind（sched.runqlat 等）符合证据契约（#43）；
  8. 容器 / Pod 观测符合证据契约；看不到容器时必须说明原因（#42）。
     设 SM_EXPECT_CONTAINERS=1 可要求必须看到容器（宿主 cgroup 视图下运行）。
  9. 探针租约读取端（#50）：free / held 拒挂（quality=unsupported + 原因）/
     未冲突符号不误拦 / expired 放行 / invalid fail closed / stale 放行。
 10. ebpf feature（#53）：容器内无 tracefs ⇒ ebpf-runqlat 必须报
     state=unsupported + 原因（不伪造能力），退出码 0（unsupported 是合法结论）。
 11. MCP 面（#61）：readonly 下 ebpf_runqlat 被策略拒绝（L2，与 probe_attach 同级）；
     trusted 下返回 state=unsupported + reason（能力位门禁，不伪造读数）。
 12. 探针家族（#61/P1）：已实现 kind 枚举、未知 kind 拒绝、unsupported 口径、
     延迟类（histogram）与计数类（counts）两种承载形状，以及 sched.offcpu 的
     探针本地记录通道（channel=probe-local，无 bpf-event，#74）。
"""

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone

BIN = sys.argv[1] if len(sys.argv) > 1 else "system-monitor"
FAILURES = []


def rpc(proc, rid, name, args, expect_error=False):
    req = {"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": args}}
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("MCP 进程提前退出")
        msg = json.loads(line)
        if msg.get("id") != rid:
            continue
        if "error" in msg:
            raise SystemExit(f"JSON-RPC 错误: {msg['error']}")
        res = msg["result"]
        raw = res["content"][0]["text"] if res.get("content") else "{}"
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw}
        if res.get("isError") and not expect_error:
            raise SystemExit(f"工具 {name} 失败: {payload}")
        return payload, res.get("isError", False)


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        FAILURES.append(name)


def main():
    home = tempfile.mkdtemp(prefix="sm-mcp-home-")
    env = dict(os.environ, SM_HOME=home)
    proc = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
    try:
        sid, _ = rpc(proc, 1, "diag_start", {})
        check("diag_start 返回会话 id", bool(sid.get("session")), str(sid))

        ev, _ = rpc(proc, 2, "diag_add_evidence", {
            "session": sid["session"], "source": "system-monitor", "fact": "cpu throttling 35.2%",
            "kind": "cpu.throttling", "value": 35.2, "unit": "percent", "window": "5m",
        })
        required = ["evidence_id", "resource_id", "source", "kind", "observed_at", "value", "unit", "window", "quality", "reason", "artifact_ref"]
        missing = [k for k in required if k not in ev.get("evidence", {})]
        check("证据含全部契约字段", not missing, f"缺 {missing}")
        check("evidence_id 形如 ev_001", ev.get("evidence_id", "").startswith("ev_"), str(ev.get("evidence_id")))
        check("quality=valid", ev.get("quality") == "valid", str(ev.get("quality")))
        check("resource_id 绑定资源", ev.get("resource_id", "").startswith("res_"), str(ev.get("resource_id")))
        check("observed_at 为 RFC3339 UTC", str(ev.get("evidence", {}).get("observed_at", "")).endswith("Z"), str(ev.get("evidence", {}).get("observed_at")))

        bad, is_err = rpc(proc, 3, "diag_add_evidence", {
            "session": sid["session"], "fact": "PSI 读不到", "kind": "psi.cpu.some", "quality": "unsupported",
        }, expect_error=True)
        check("unsupported 缺 reason 被拒", is_err and "reason" in json.dumps(bad, ensure_ascii=False), json.dumps(bad, ensure_ascii=False))

        uns, _ = rpc(proc, 4, "diag_add_evidence", {
            "session": sid["session"], "fact": "PSI 读不到", "kind": "psi.cpu.some",
            "quality": "unsupported", "reason": "内核未启用 PSI",
        })
        check("unsupported 带原因被接受", uns.get("quality") == "unsupported", str(uns))
        check("unsupported 不带读数", uns.get("evidence", {}).get("value") is None, json.dumps(uns.get("evidence"), ensure_ascii=False))

        # 第二台主机：证据必须归因到自己的 resource_id
        rpc(proc, 5, "diag_add_evidence", {
            "session": sid["session"], "fact": "远端 psi", "kind": "psi.cpu.some", "host": "root@pi-01",
        })
        listed, _ = rpc(proc, 6, "diag_evidence_list", {"session": sid["session"]})
        check("证据列表 schema 正确", listed.get("schema") == "evidence-contract/v1", str(listed.get("schema")))
        by = listed.get("by_resource", [])
        check("按 resource_id 聚合出两个资源", len(by) == 2, json.dumps(by, ensure_ascii=False))
        check("远端资源单独归因", any(x.get("resource_id") == "res_root_pi_01" for x in by), json.dumps(by, ensure_ascii=False))
        check("本机资源单独归因", any(x.get("resource_id") == "res_local" for x in by), json.dumps(by, ensure_ascii=False))

        # 能力面同样按契约产出证据（不支持的能力必须带原因）
        caps, _ = rpc(proc, 9, "host_capabilities", {})
        cev = caps.get("evidence", [])
        check("host_capabilities 产出契约证据", len(cev) > 0, str(caps)[:160])
        check("能力证据 quality 合法",
              all(e.get("quality") in ("valid", "unsupported") for e in cev), str(cev)[:160])
        no_reason = [e for e in cev
                     if e.get("quality") == "unsupported" and not str(e.get("reason") or "").strip()]
        check("不支持的能力必须带原因", not no_reason, str(no_reason)[:160])
        check("能力证据绑定 resource_id",
              all(str(e.get("resource_id", "")).startswith("res_") for e in cev), str(cev)[:160])
        check("能力证据 kind 为 capability.*",
              all(str(e.get("kind", "")).startswith("capability.") for e in cev), str(cev)[:160])

        # eBPF 能力面（#43）：逐特性位探测 + 证据契约 + 共享 kind 表
        ebpf, _ = rpc(proc, 10, "ebpf_doctor", {})
        feats = ebpf.get("features", [])
        check("ebpf_doctor 逐特性位探测", len(feats) >= 5, str(feats)[:160])
        check("特性位带 required 标记", all("required" in f for f in feats), str(feats)[:160])
        check("特性位都带探测依据", all(str(f.get("detail", "")).strip() for f in feats), str(feats)[:160])
        eev = ebpf.get("evidence", [])
        check("ebpf_doctor 产出契约证据", len(eev) > 0, str(ebpf)[:160])
        check("特性证据 kind 为 capability.ebpf.*",
              all(str(e.get("kind", "")).startswith("capability.ebpf.") for e in eev), str(eev)[:160])
        eev_no_reason = [e for e in eev
                         if e.get("quality") == "unsupported" and not str(e.get("reason") or "").strip()]
        check("不支持的特性必须带原因", not eev_no_reason, str(eev_no_reason)[:160])
        kinds = {k.get("kind") for k in ebpf.get("event_kinds", {}).get("kinds", [])}
        check("共享事件 kind 表齐备",
              {"sched.runqlat", "blockio.latency", "net.tcp_retrans", "memory.oom"} <= kinds,
              str(sorted(kinds)))

        # ---- 探针租约读取端（#50 / manage-agent#20）----
        # 独立进程：租约层在策略层之后（readonly 会先拒 L2），需要 trusted 才能到达；
        # 租约路径由脚本掌控，逐个状态路径验证 fail closed 与如实标注。
        lease_path = os.path.join(home, "probe.lease")
        env2 = dict(os.environ, SM_HOME=home, SM_MCP_POLICY="trusted", SM_PROBE_LEASE=lease_path)
        proc2 = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True, env=env2)

        def wlease(obj):
            with open(lease_path, "w") as f:
                json.dump(obj, f)

        def rfc3339(offset):
            return (datetime.now(timezone.utc) + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            doc, _ = rpc(proc2, 40, "ebpf_doctor", {})
            pl = doc.get("probe_lease", {})
            check("无租约文件时 probe_lease=free", pl.get("state") == "free", str(pl)[:200])

            wlease({"owner": "manage-agent/ebpf-sensor", "pid": os.getpid(),
                    "probes": ["vfs_read"], "expires_at": rfc3339(3600)})
            doc, _ = rpc(proc2, 41, "ebpf_doctor", {})
            pl = doc.get("probe_lease", {})
            check("有效租约 probe_lease=held 且带占用者",
                  pl.get("state") == "held" and pl.get("owner") == "manage-agent/ebpf-sensor",
                  str(pl)[:200])

            att, is_err = rpc(proc2, 42, "probe_attach",
                              {"kind": "kprobe", "symbol": "vfs_read"}, expect_error=True)
            txt = json.dumps(att, ensure_ascii=False)
            check("租约占用时 probe_attach 明确 unsupported + 原因",
                  is_err and "quality=unsupported" in txt and "manage-agent/ebpf-sensor" in txt,
                  txt[:300])

            att, is_err = rpc(proc2, 43, "probe_attach",
                              {"kind": "kprobe", "symbol": "do_sys_open"}, expect_error=True)
            txt = json.dumps(att, ensure_ascii=False)
            check("未冲突符号不被租约误拦", is_err and "probe.lease" not in txt, txt[:300])

            wlease({"owner": "manage-agent/ebpf-sensor", "pid": os.getpid(),
                    "probes": ["vfs_read"], "expires_at": rfc3339(-60)})
            doc, _ = rpc(proc2, 44, "ebpf_doctor", {})
            check("过期租约标 expired",
                  doc.get("probe_lease", {}).get("state") == "expired",
                  str(doc.get("probe_lease"))[:200])
            att, is_err = rpc(proc2, 45, "probe_attach",
                              {"kind": "kprobe", "symbol": "vfs_read"}, expect_error=True)
            txt = json.dumps(att, ensure_ascii=False)
            check("过期租约不再拦截挂载", is_err and "probe.lease" not in txt, txt[:300])

            with open(lease_path, "w") as f:
                f.write("{not json")
            doc, _ = rpc(proc2, 46, "ebpf_doctor", {})
            check("损坏租约标 invalid",
                  doc.get("probe_lease", {}).get("state") == "invalid",
                  str(doc.get("probe_lease"))[:200])
            att, is_err = rpc(proc2, 47, "probe_attach",
                              {"kind": "kprobe", "symbol": "vfs_read"}, expect_error=True)
            txt = json.dumps(att, ensure_ascii=False)
            check("损坏租约 fail closed 拦截",
                  is_err and "quality=unsupported" in txt and "fail closed" in txt, txt[:300])

            dead = subprocess.Popen(["true"])
            dead.wait()
            wlease({"owner": "manage-agent/ebpf-sensor", "pid": dead.pid,
                    "probes": ["vfs_read"], "expires_at": rfc3339(3600)})
            doc, _ = rpc(proc2, 48, "ebpf_doctor", {})
            check("持有者退出后租约判为 stale",
                  doc.get("probe_lease", {}).get("state") == "stale",
                  str(doc.get("probe_lease"))[:200])
            att, is_err = rpc(proc2, 49, "probe_attach",
                              {"kind": "kprobe", "symbol": "vfs_read"}, expect_error=True)
            txt = json.dumps(att, ensure_ascii=False)
            check("失效租约不再拦截挂载", is_err and "probe.lease" not in txt, txt[:300])

            # ---- MCP 面（#61）：trusted 下 ebpf_runqlat 走能力位门禁 ----
            er, er_err = rpc(proc2, 50, "ebpf_runqlat", {"secs": 1})
            check("MCP ebpf_runqlat（trusted）返回 state=unsupported + reason",
                  (not er_err) and er.get("state") == "unsupported"
                  and bool(str(er.get("reason") or "").strip()),
                  json.dumps(er, ensure_ascii=False)[:300])

            # ---- 容器级瓶颈归因（#72）：trusted 下结论面 ----
            # 无容器 cgroup 视图 ⇒ unsupported+reason；有容器 ⇒ ok + 每容器归因 + 证据链。
            bn, bn_err = rpc(proc2, 52, "container_bottleneck", {"secs": 1})
            check("MCP container_bottleneck（trusted）给出合法结论而非错误",
                  (not bn_err) and bn.get("state") in ("ok", "unsupported"),
                  json.dumps(bn, ensure_ascii=False)[:300])
            if bn.get("state") == "ok":
                items = bn.get("containers")
                check("归因返回容器条目且与 count 一致",
                      isinstance(items, list) and len(items) == bn.get("count"),
                      json.dumps(bn, ensure_ascii=False)[:300])
                bad_att = [it for it in (items or [])
                           if not str((it.get("attribution") or {}).get("kind") or "")
                           or not str((it.get("attribution") or {}).get("label") or "")
                           or not str((it.get("attribution") or {}).get("basis") or "")]
                check("每个容器归因都带 kind/label/basis（判据不省略）",
                      not bad_att, json.dumps(bad_att, ensure_ascii=False)[:300])
                bad_q = [it for it in (items or [])
                         if (it.get("attribution") or {}).get("quality") not in ("valid", "unsupported")]
                check("归因 quality 只有 valid/unsupported 两态",
                      not bad_q, json.dumps(bad_q, ensure_ascii=False)[:300])
                evs = bn.get("evidence")
                check("归因结论带证据链且每容器至少一条",
                      isinstance(evs, list) and len(evs) >= len(items or []),
                      json.dumps(evs, ensure_ascii=False)[:300])
                check("证据链字段齐（evidence_id/resource_id/kind）",
                      all(str(e.get("evidence_id") or "") and str(e.get("resource_id") or "")
                          and str(e.get("kind") or "") for e in (evs or [])),
                      json.dumps(evs, ensure_ascii=False)[:300])
                no_reason4 = [e for e in (evs or [])
                              if e.get("quality") != "valid" and not str(e.get("reason") or "").strip()]
                check("非 valid 的归因证据必须带原因", not no_reason4,
                      json.dumps(no_reason4, ensure_ascii=False)[:300])
                check("带 IO 时延窗口说明（io_window）",
                      isinstance(bn.get("io_window"), dict),
                      json.dumps(bn.get("io_window"), ensure_ascii=False)[:200])
                check("带网络计数窗口说明（net_window）",
                      isinstance(bn.get("net_window"), dict)
                      and bn.get("net_window", {}).get("state") in ("ok", "unsupported"),
                      json.dumps(bn.get("net_window"), ensure_ascii=False)[:200])
                check("归因条目带容器网络累计字节字段（#81）",
                      all("net_rx_bytes" in it and "net_tx_bytes" in it for it in (items or [])),
                      json.dumps(items, ensure_ascii=False)[:200])
            else:
                check("容器不可见时 container_bottleneck 必带 reason",
                      bool(str(bn.get("reason") or "").strip()),
                      json.dumps(bn, ensure_ascii=False)[:300])
                if os.environ.get("SM_EXPECT_CONTAINERS") == "1":
                    check("宿主视图下 container_bottleneck 应为 ok", False,
                          json.dumps(bn, ensure_ascii=False)[:300])
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc2.kill()

        # ---- ebpf feature e2e（#53）：无能力位 → unsupported + 原因 ----
        # 容器内没有挂载 tracefs：能力位门禁必须拦下并说明原因；
        # unsupported 是合法结论（退出码 0），不触碰内核、不伪造读数。
        r = subprocess.run([BIN, "ebpf-runqlat", "--secs", "1"],
                           capture_output=True, text=True, timeout=120)
        out_lines = [l for l in r.stdout.splitlines() if l.strip()]
        erun = json.loads(out_lines[-1]) if out_lines else {}
        check("ebpf-runqlat 输出可解析 JSON", bool(erun), (r.stdout + r.stderr)[:300])
        check("无能力位时 state=unsupported",
              erun.get("state") == "unsupported", str(erun)[:300])
        check("unsupported 必带 reason",
              bool(str(erun.get("reason") or "").strip()), str(erun)[:300])
        check("unsupported 退出码为 0（合法结论而非崩溃）",
              r.returncode == 0, f"rc={r.returncode} {(r.stdout + r.stderr)[:200]}")

        # ---- MCP 面（#61）：readonly 下 L2 策略拒绝（挂载真实 tracepoint）----
        denied, is_denied = rpc(proc, 51, "ebpf_runqlat", {"secs": 1}, expect_error=True)
        dtxt = json.dumps(denied, ensure_ascii=False)
        check("readonly 下 ebpf_runqlat 被策略拒绝（L2，与 probe_attach 同级）",
              is_denied and "policy_denied" in dtxt and "L2" in dtxt, dtxt[:300])

        # ---- 容器级瓶颈归因（#72）：readonly 下 L2 策略拒绝（要跑 IO 时延窗口）----
        bnd, bnd_err = rpc(proc, 53, "container_bottleneck", {}, expect_error=True)
        bntxt = json.dumps(bnd, ensure_ascii=False)
        check("readonly 下 container_bottleneck 被策略拒绝（L2）",
              bnd_err and "policy_denied" in bntxt and "L2" in bntxt, bntxt[:300])

        # ---- 探针家族（#61/P1）：kind 枚举 + 未知 kind 拒绝 + 产出形状 ----
        known = ["sched.runqlat", "sched.wakeup_latency", "vfs.read", "vfs.write",
                 "vfs.open", "vfs.fsync", "memory.direct_reclaim", "memory.major_fault",
                 "blockio.latency", "blockio.error", "memory.oom",
                 "net.tcp_retrans", "net.skb_drop", "sched.migrations",
                 "irq.hardirq", "irq.softirq", "sched.offcpu"]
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
            elif k == "sched.offcpu":
                # #74 通道口径：offcpu 走探针本地记录（bpf-event/v1 尚无 offcpu kind，
                # 与 manage-agent 的 offcpu 输出边界一致），不得伪造契约事件。
                check("sched.offcpu 走探针本地记录通道（无 bpf-event）",
                      payload.get("channel") == "probe-local" and "event" not in payload,
                      str(payload)[:200])
                check("sched.offcpu 产出等待类（键名在契约表内）",
                      isinstance(payload.get("wait_ns"), dict)
                      and set(payload.get("wait_ns", {})) <= {
                          "unclassified", "interruptible", "uninterruptible",
                          "killable", "frozen", "stopped", "other"},
                      str(payload.get("wait_ns"))[:200])
                check("sched.offcpu 产出直方图与阻塞栈质量标注",
                      isinstance(payload.get("histogram", {}).get("buckets"), list)
                      and payload.get("stack_quality") in ("valid", "unsupported")
                      and isinstance(payload.get("stacks"), list),
                      str(payload)[:200])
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

        # 容器 / Pod 观测（#42）：形状 + 证据契约 + 命名空间视图的诚实说明
        cont, _ = rpc(proc, 30, "container_list", {})
        cts = cont.get("containers")
        check("container_list 返回容器数组", isinstance(cts, list), str(cont)[:160])
        cev2 = cont.get("evidence", [])
        check("container_list 返回证据数组", isinstance(cev2, list), str(cont)[:160])
        if cts:
            check("容器证据 kind 为 container.*",
                  all(str(e.get("kind", "")).startswith("container.") for e in cev2), str(cev2)[:200])
            check("容器证据绑定容器级 resource_id",
                  all(str(e.get("resource_id", "")).startswith("res_") for e in cev2), str(cev2)[:200])
            no_reason3 = [e for e in cev2
                          if e.get("quality") == "unsupported" and not str(e.get("reason") or "").strip()]
            check("拿不到的容器字段必须带原因", not no_reason3, str(no_reason3)[:200])
            check("非 valid 的容器证据不带读数",
                  all(e.get("value") is None for e in cev2 if e.get("quality") != "valid"), str(cev2)[:200])
            check("容器带 cgroup 路径", all(str(c.get("cgroup_path") or "") for c in cts), str(cts)[:200])
            # #81：网络累计字节字段必在（读不到是 None + 证据 unsupported，不是缺字段）
            check("容器带网络累计字节字段（#81，值可为 null）",
                  all("net_rx_bytes" in c and "net_tx_bytes" in c for c in cts), str(cts)[:200])
            for c in cts:
                rid = c.get("resource_id")
                ns_evs = [e for e in cev2
                          if e.get("resource_id") == rid and str(e.get("kind", "")).startswith("container.namespace")]
                has_valid = any(e.get("quality") == "valid" for e in ns_evs)
                has_reason = any(e.get("quality") != "valid" and str(e.get("reason") or "").strip() for e in ns_evs)
                check(f"容器 {rid} 的命名空间维度要么有读数要么带原因", has_valid or has_reason, str(ns_evs)[:200])
        else:
            check("看不到容器时必须说明原因", bool(str(cont.get("note") or "").strip()), str(cont)[:200])
            if os.environ.get("SM_EXPECT_CONTAINERS") == "1":
                check("宿主视图下应能看到容器", False, "SM_EXPECT_CONTAINERS=1 但容器数为 0")

        # 内核观测 kind 进入证据契约（#43）
        for i, (kind, unit, value) in enumerate([
            ("sched.runqlat", "nanoseconds", 1234),
            ("blockio.latency", "microseconds", 850),
            ("net.tcp_retrans", "count", 3),
            ("memory.oom", "count", 1),
        ]):
            got, _ = rpc(proc, 20 + i, "diag_add_evidence", {
                "session": sid["session"], "fact": f"{kind} 读数", "kind": kind,
                "value": value, "unit": unit,
            })
            check(f"内核观测 kind {kind} 符合契约",
                  got.get("kind") == kind and got.get("quality") == "valid",
                  json.dumps(got, ensure_ascii=False))

        plan, _ = rpc(proc, 7, "diag_submit_plan", {
            "session": sid["session"], "description": "限流 media",
            "command": {"kind": "cg_set", "group": "media", "pct": 50},
            "rollback": "恢复 max", "verify_metric": "psi<20", "evidence_ids": ["ev_001"],
        })
        check("方案绑定 evidence_id", plan.get("evidence_ids") == ["ev_001"], json.dumps(plan.get("evidence_ids")))

        bad_plan, is_err2 = rpc(proc, 8, "diag_submit_plan", {
            "session": sid["session"], "description": "x", "command": {"kind": "nice", "pid": 7, "nice": 10},
            "evidence_ids": ["ev_999"],
        }, expect_error=True)
        check("未知 evidence_id 被拒", is_err2 and "ev_999" in json.dumps(bad_plan, ensure_ascii=False), json.dumps(bad_plan, ensure_ascii=False))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    if FAILURES:
        print(f"\n验证失败 {len(FAILURES)} 项: {FAILURES}")
        sys.exit(1)
    print("\n证据契约端到端验证全部通过")


if __name__ == "__main__":
    main()
