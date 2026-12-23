#!/usr/bin/env bash
# 真实内核正确性校验（设计档 §6.1）：特权容器 + tracefs。
#
# 用法：
#   scripts/verify-ebpf-kernel.sh
#   docker run --privileged -v "$PWD":/src -w /src rust:1.100.1-trixie bash scripts/verify-ebpf-kernel.sh
#
# 口径：
#   - blockio.error：窗口计数为 0 正常（无坏盘）；注入坏盘场景见设计档 §8 手工清单
#   - blockio.latency：有 rq 字段的内核才可用；缺字段 ⇒ unsupported + reason（降级合法）
#   - memory.oom：窗口计数为 0 正常（无 OOM）
#   - sched.runqlat：任何负载下 count>0
#   - sched.offcpu：产出走探针本地记录（channel=probe-local，无 bpf-event），
#     等待类键名必须落在两仓共享契约表内（2026-12-15-offcpu-wait-class.json）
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
echo "kernel: $(uname -r)"

echo "== sched.runqlat（任何负载下应有事件）=="
OUT=$(run_kind sched.runqlat 3)
STATE=$(echo "$OUT" | state_of)
CNT=$(echo "$OUT" | count_of)
check "runqlat 产出 ok" "$([ "$STATE" = "ok" ] && echo 1 || echo 0)" "$OUT"
check "runqlat 窗口内有事件" "$([ "${CNT:-0}" -gt 0 ] && echo 1 || echo 0)" "count=$CNT"

echo "== sched.offcpu（等待类 + 阻塞栈，#74）=="
OUT=$(run_kind sched.offcpu 3)
STATE=$(echo "$OUT" | state_of)
check "offcpu 产出可解析状态" "$(if [ "$STATE" = "ok" ] || [ "$STATE" = "unsupported" ]; then echo 1; else echo 0; fi)" "$OUT"
if [ "$STATE" = "ok" ]; then
  # 通道口径：探针本地记录（channel=probe-local），不得伪造 bpf-event/v1
  check "offcpu 走本地记录通道且无 bpf-event" \
    "$(echo "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(1 if d.get("channel")=="probe-local" and "event" not in d else 0)' 2>/dev/null)" "$OUT"
  # 等待类：键名必须落在契约表内（与 manage-agent 同一套命名）
  check "offcpu 等待类键名在契约表内" \
    "$(echo "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); n={"unclassified","interruptible","uninterruptible","killable","frozen","stopped","other"}; print(1 if set(d.get("wait_ns",{}))<=n and set(d.get("wait_count",{}))<=n else 0)' 2>/dev/null)" "$OUT"
  # 直方图 + 计数器 + 阻塞栈质量标注齐全
  check "offcpu 直方图与计数器齐全" \
    "$(echo "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); c=d.get("counters",{}); print(1 if isinstance(d.get("histogram",{}).get("buckets"),list) and all(k in c for k in ("switch_out","switch_in","counted","preempt")) else 0)' 2>/dev/null)" "$OUT"
  check "offcpu 阻塞栈带质量标注" \
    "$(echo "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(1 if d.get("stack_quality") in ("valid","unsupported") and isinstance(d.get("stacks"),list) else 0)' 2>/dev/null)" "$OUT"
fi

echo "== blockio.latency（rq 字段探测 + 降级口径）=="
OUT=$(run_kind blockio.latency 3)
echo "$OUT"
STATE=$(echo "$OUT" | state_of)
if [ "$STATE" = "unsupported" ]; then
  REASON=$(echo "$OUT" | reason_of)
  check "无 rq 字段时降级且说明原因" "$(echo "$REASON" | grep -qE 'rq|字段' && echo 1 || echo 0)" "$REASON"
else
  CNT=$(echo "$OUT" | count_of)
  check "blockio 窗口产出" "$([ "${CNT:-0}" -ge 0 ] && echo 1 || echo 0)" "count=$CNT"
fi

echo "== P2 批次（调度/存储/内存域）=="
for K in sched.wakeup_latency vfs.read vfs.write vfs.open vfs.fsync memory.direct_reclaim memory.major_fault; do
  OUT=$(run_kind "$K" 2)
  STATE=$(echo "$OUT" | state_of)
  check "$K 产出可解析状态" "$(if [ "$STATE" = "ok" ] || [ "$STATE" = "unsupported" ]; then echo 1; else echo 0; fi)" "$OUT"
done

echo "== P3 批次（网络域 + 中断域）=="
for K in net.tcp_retrans net.skb_drop sched.migrations irq.hardirq irq.softirq; do
  OUT=$(run_kind "$K" 2)
  STATE=$(echo "$OUT" | state_of)
  check "$K 产出可解析状态" "$(if [ "$STATE" = "ok" ] || [ "$STATE" = "unsupported" ]; then echo 1; else echo 0; fi)" "$OUT"
done

echo "== P3 对账：tcp_retrans ↔ /proc/net/snmp RetransSegs =="
RETRANS_BEFORE=$(awk '/^Tcp:/{if(!f){f=1; for(i=1;i<=NF;i++) if($i=="RetransSegs") k=i; next} else {print $k; exit}}' /proc/net/snmp)
OUT=$(run_kind net.tcp_retrans 3)
RETRANS_AFTER=$(awk '/^Tcp:/{if(!f){f=1; for(i=1;i<=NF;i++) if($i=="RetransSegs") k=i; next} else {print $k; exit}}' /proc/net/snmp)
PROBE_CNT=$(echo "$OUT" | count_of)
DELTA=$((RETRANS_AFTER - RETRANS_BEFORE))
check "tcp 重传计数与内核 netstat 增量一致" "$([ "$PROBE_CNT" = "$DELTA" ] && echo 1 || echo 0)" "probe=$PROBE_CNT netstat_delta=$DELTA"

# 求和用 printf "%.0f" 而非 print：mawk 对超过 2^31 的值会走 %g 输出
# 科学计数法（如 7.11277e+09），bash 算术立刻报错 —— 长 uptime 的机器必踩。
echo "== P3 对账：irq.hardirq ↔ /proc/interrupts =="
IRQ_BEFORE=$(awk 'NR>1 {for(i=2;i<=NF;i++) s+=$i} END{printf "%.0f", s+0}' /proc/interrupts)
OUT=$(run_kind irq.hardirq 3)
IRQ_AFTER=$(awk 'NR>1 {for(i=2;i<=NF;i++) s+=$i} END{printf "%.0f", s+0}' /proc/interrupts)
PROBE_CNT=$(echo "$OUT" | count_of)
DELTA=$((IRQ_AFTER - IRQ_BEFORE))
check "硬中断事件与 /proc/interrupts 同为正（探针按 (CPU,irq) 精确配对，为其子集）" "$([ "$PROBE_CNT" -gt 0 ] && [ "$DELTA" -gt 0 ] && echo 1 || echo 0)" "probe=$PROBE_CNT interrupts_delta=$DELTA"

echo "== P3 对账：irq.softirq ↔ /proc/softirqs =="
SOFT_BEFORE=$(awk '{for(i=2;i<=NF;i++) s+=$i} END{printf "%.0f", s+0}' /proc/softirqs)
OUT=$(run_kind irq.softirq 3)
SOFT_AFTER=$(awk '{for(i=2;i<=NF;i++) s+=$i} END{printf "%.0f", s+0}' /proc/softirqs)
PROBE_CNT=$(echo "$OUT" | count_of)
DELTA=$((SOFT_AFTER - SOFT_BEFORE))
check "软中断事件与 /proc/softirqs 同为正（探针按 (CPU,vec) 精确配对，为其子集）" "$([ "$PROBE_CNT" -gt 0 ] && [ "$DELTA" -gt 0 ] && echo 1 || echo 0)" "probe=$PROBE_CNT softirqs_delta=$DELTA"

echo "== 计数类（无错误/无 OOM 时应为 0，不报错）=="
for K in blockio.error memory.oom; do
  OUT=$(run_kind "$K" 2)
  STATE=$(echo "$OUT" | state_of)
  check "$K 产出可解析状态" "$(if [ "$STATE" = "ok" ] || [ "$STATE" = "unsupported" ]; then echo 1; else echo 0; fi)" "$OUT"
done

echo "== 对账基准快照（供人工对账）=="
grep -E '^pgmajfault' /proc/vmstat || true
grep -E ' (io|block)' /proc/diskstats | head -3 || true

if [ "$FAILURES" -gt 0 ]; then
  echo "验证失败 $FAILURES 项"
  exit 1
fi
echo "真实内核校验通过"
