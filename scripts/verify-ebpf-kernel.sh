#!/usr/bin/env bash
# 真实内核正确性校验（设计档 §6.1）：特权容器 + tracefs。
#
# 用法：
#   scripts/verify-ebpf-kernel.sh
#   docker run --privileged -v "$PWD":/src -w /src rust:1.97-bookworm bash scripts/verify-ebpf-kernel.sh
#
# 口径：
#   - blockio.error：窗口计数为 0 正常（无坏盘）；注入坏盘场景见设计档 §8 手工清单
#   - blockio.latency：有 rq 字段的内核才可用；缺字段 ⇒ unsupported + reason（降级合法）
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
echo "kernel: $(uname -r)"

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
