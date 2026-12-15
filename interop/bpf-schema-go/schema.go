// Package bpfschema 是 BPF 事件契约 v1 的 Go 参考实现（#43）。
//
// 它与 Rust 侧 crates/monitor-core/src/probeschema.rs 保持同一套判定：
// 同一份黄金向量（docs/superpowers/specs/2026-12-12-bpf-event-vectors.json）
// 必须在两侧给出相同的通过/拒绝结论与相同的错误码。
//
// 用途：manage-agent 的 ebpf-sensor 落地时可直接复用本包的字段规则与向量，
// 避免两侧各写一套解析器后悄悄漂移。
package bpfschema

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// SchemaID 是线格式版本标识（两侧必须一致）。
const SchemaID = "bpf-event/v1"

// EventKind 描述一类事件的 kind 与单位。
type EventKind struct {
	Kind        string `json:"kind"`
	Unit        string `json:"unit"`
	Description string `json:"description"`
}

// EventKinds 是共享的 kind 命名表（顺序与 Rust 侧一致）。
var EventKinds = []EventKind{
	{Kind: "sched.runqlat", Unit: "nanoseconds", Description: "运行队列等待延迟"},
	{Kind: "blockio.latency", Unit: "microseconds", Description: "块 I/O 延迟"},
	{Kind: "blockio.error", Unit: "count", Description: "块 I/O 错误"},
	{Kind: "net.tcp_retrans", Unit: "count", Description: "TCP 重传次数"},
	{Kind: "memory.oom", Unit: "count", Description: "OOM 事件次数"},
	{Kind: "vfs.read", Unit: "microseconds", Description: "VFS 读延迟"},
	{Kind: "vfs.write", Unit: "microseconds", Description: "VFS 写延迟"},
	{Kind: "vfs.open", Unit: "microseconds", Description: "文件打开延迟"},
	{Kind: "vfs.fsync", Unit: "microseconds", Description: "fsync/fdatasync 延迟"},
	{Kind: "memory.major_fault", Unit: "count", Description: "Major Page Fault 次数"},
	{Kind: "memory.direct_reclaim", Unit: "microseconds", Description: "直接内存回收(Direct Reclaim)耗时"},
	{Kind: "net.skb_drop", Unit: "count", Description: "内核协议栈丢包(kfree_skb)次数"},
	{Kind: "irq.hardirq", Unit: "microseconds", Description: "硬中断耗时"},
	{Kind: "irq.softirq", Unit: "microseconds", Description: "软中断耗时"},
	{Kind: "sched.wakeup_latency", Unit: "nanoseconds", Description: "进程唤醒延迟"},
	{Kind: "sched.migrations", Unit: "count", Description: "CPU 迁移次数"},
	{Kind: "disk.smart", Unit: "count", Description: "磁盘 SMART 劣化计数"},
	{Kind: "memory.edac", Unit: "count", Description: "EDAC 内存纠错计数"},
	{Kind: "cpu.throttling", Unit: "percent", Description: "CPU 节流占比（nr_throttled/nr_periods）"},
	{Kind: "blockio.q2g", Unit: "microseconds", Description: "块 I/O 延迟 Q2G（进队列→获得请求）"},
	{Kind: "blockio.q2d", Unit: "microseconds", Description: "块 I/O 延迟 Q2D（进队列→下发驱动）"},
	{Kind: "blockio.d2c", Unit: "microseconds", Description: "块 I/O 延迟 D2C（下发→完成）"},
	{Kind: "blockio.io_size", Unit: "bytes", Description: "块 I/O 大小分布"},
	{Kind: "kernel.hung_task", Unit: "count", Description: "内核 hungtask（任务阻塞超时）事件次数"},
	{Kind: "kernel.softlockup", Unit: "count", Description: "内核 softlockup（软死锁）事件次数"},
	{Kind: "profile.oncpu", Unit: "count", Description: "On-CPU 采样样本数（火焰图制品）"},
}

// Error 携带稳定错误码（跨语言一致性判定用，勿随意改动）。
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string {
	return e.Code + ": " + e.Msg
}

func newError(code, msg string) *Error {
	return &Error{Code: code, Msg: msg}
}

// KindOf 查 kind 对应的定义。
func KindOf(kind string) (EventKind, bool) {
	for _, k := range EventKinds {
		if k.Kind == kind {
			return k, true
		}
	}
	return EventKind{}, false
}

// ValidateEvent 校验一条 BPF 事件；错误码与 Rust 侧一一对应。
func ValidateEvent(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return newError("not_object", "事件必须是合法 JSON")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return newError("not_object", "事件必须是 JSON 对象")
	}
	return ValidateEventMap(obj)
}

// ValidateEventMap 校验已解析的事件对象（构造器与校验器共用同一条规则）。
func ValidateEventMap(obj map[string]any) error {
	schema, ok := obj["schema"].(string)
	if !ok {
		return newError("missing_schema", "事件缺少 schema 字段")
	}
	if schema != SchemaID {
		return newError("schema_mismatch", "schema 版本必须是 "+SchemaID)
	}
	kind, ok := obj["kind"].(string)
	if !ok {
		return newError("missing_kind", "事件缺少 kind 字段")
	}
	ek, ok := KindOf(kind)
	if !ok {
		return newError("unknown_kind", "kind 不在共享命名表内")
	}
	observedAt, ok := obj["observed_at"].(string)
	if !ok {
		return newError("missing_observed_at", "事件缺少 observed_at 字段")
	}
	if !validRFC3339UTC(observedAt) {
		return newError("bad_observed_at", "observed_at 需为 RFC3339 UTC")
	}
	value, ok := obj["value"]
	if !ok {
		return newError("missing_value", "事件缺少 value 字段")
	}
	if !isNumber(value) {
		return newError("value_not_number", "value 必须是数值")
	}
	unit, ok := obj["unit"].(string)
	if !ok {
		return newError("missing_unit", "事件缺少 unit 字段")
	}
	if unit != ek.Unit {
		return newError("unit_mismatch", "unit 与 kind 的单位不一致")
	}
	if rawLabels, ok := obj["labels"]; ok {
		labels, isMap := rawLabels.(map[string]any)
		if !isMap {
			return newError("bad_labels", "labels 必须是对象")
		}
		for k, val := range labels {
			if strings.TrimSpace(k) == "" {
				return newError("bad_labels", "labels 的键不能为空")
			}
			switch val.(type) {
			case string, bool:
			default:
				if !isNumber(val) {
					return newError("bad_labels", "labels 的值只能是字符串/数值/布尔")
				}
			}
		}
	}
	if rawArtifact, ok := obj["artifact_ref"]; ok && rawArtifact != nil {
		if _, isStr := rawArtifact.(string); !isStr {
			return newError("bad_artifact_ref", "artifact_ref 只能是字符串或 null")
		}
	}
	return nil
}

// ValidateHistogram 校验直方图（桶定义共享）；错误码与 Rust 侧一一对应。
func ValidateHistogram(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return newError("histogram_not_object", "直方图必须是合法 JSON")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return newError("histogram_not_object", "直方图必须是 JSON 对象")
	}
	return ValidateHistogramMap(obj)
}

// ValidateHistogramMap 校验已解析的直方图对象。
func ValidateHistogramMap(obj map[string]any) error {
	rawBuckets, ok := obj["buckets"]
	if !ok {
		return newError("histogram_missing_buckets", "直方图缺少 buckets 数组")
	}
	buckets, ok := rawBuckets.([]any)
	if !ok {
		return newError("histogram_missing_buckets", "直方图缺少 buckets 数组")
	}
	if len(buckets) == 0 {
		return newError("histogram_empty_buckets", "直方图 buckets 不能为空")
	}
	var lastLE float64
	var lastCount uint64
	for i, b := range buckets {
		bucket, isMap := b.(map[string]any)
		if !isMap {
			return newError("histogram_bad_bucket", "桶必须是对象")
		}
		leNum, ok := bucket["le"].(json.Number)
		if !ok {
			return newError("histogram_bad_bucket", "桶缺少数值 le")
		}
		le, err := leNum.Float64()
		if err != nil {
			return newError("histogram_bad_bucket", "桶缺少数值 le")
		}
		countNum, ok := bucket["count"].(json.Number)
		if !ok {
			return newError("histogram_bad_bucket", "桶缺少非负整数 count")
		}
		// Rust 侧走 as_u64()（无符号 64 位），这里必须同样按 uint64 解析：
		// 按 int64 解析会把超过 i64::MAX 的累计计数误判成非法桶。
		count, err := strconv.ParseUint(countNum.String(), 10, 64)
		if err != nil {
			return newError("histogram_bad_bucket", "桶缺少非负整数 count")
		}
		if i > 0 {
			if le <= lastLE {
				return newError("histogram_le_not_ascending", "桶上界 le 必须严格升序")
			}
			if count < lastCount {
				return newError("histogram_count_decreasing", "累计计数不能回退")
			}
		}
		lastLE = le
		lastCount = count
	}
	return nil
}

// isNumber 判定是否为数值（json.Number 与 Go 原生数值都算）。
func isNumber(v any) bool {
	switch n := v.(type) {
	case json.Number:
		return true
	case float64, float32, int, int32, int64, uint, uint32, uint64:
		_ = n
		return true
	default:
		return false
	}
}

// RepresentativeQuantile 是直方图批次写入 value 的代表分位。
const RepresentativeQuantile = "p99"

// HistogramSummary 是直方图的分位数摘要（桶上界近似，保守不夸大）。
type HistogramSummary struct {
	Buckets    int
	TotalCount uint64
	P50        float64
	P99        float64
}

// HistogramSummaryOf 计算已解析直方图的分位数摘要。
func HistogramSummaryOf(obj map[string]any) (HistogramSummary, error) {
	if err := ValidateHistogramMap(obj); err != nil {
		return HistogramSummary{}, err
	}
	buckets, _ := obj["buckets"].([]any)
	total := uint64(0)
	if len(buckets) > 0 {
		if last, ok := buckets[len(buckets)-1].(map[string]any); ok {
			if n, ok := last["count"].(json.Number); ok {
				if v, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
					total = v
				}
			}
		}
	}
	quantile := func(q float64) float64 {
		if total == 0 {
			return 0
		}
		target := uint64(math.Ceil(float64(total) * q))
		for _, b := range buckets {
			bucket, ok := b.(map[string]any)
			if !ok {
				continue
			}
			le := 0.0
			if n, ok := bucket["le"].(json.Number); ok {
				le, _ = n.Float64()
			}
			count := uint64(0)
			if n, ok := bucket["count"].(json.Number); ok {
				if v, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
					count = v
				}
			}
			if count >= target {
				return le
			}
		}
		if last, ok := buckets[len(buckets)-1].(map[string]any); ok {
			if n, ok := last["le"].(json.Number); ok {
				le, _ := n.Float64()
				return le
			}
		}
		return 0
	}
	return HistogramSummary{
		Buckets:    len(buckets),
		TotalCount: total,
		P50:        quantile(0.5),
		P99:        quantile(0.99),
	}, nil
}

// HistogramBatchEvent 按共享结论构造直方图批次事件：
// value = 代表分位（p99，桶上界近似），完整直方图走 artifact_ref。
//
// 这是 manage-agent#19 第 3 条的书面结论：不把 buckets 内联进 value，
// 因为 Evidence Contract 规定 quality=valid 必须带 value。
func HistogramBatchEvent(raw []byte, kind, observedAt, artifactRef string) (map[string]any, error) {
	ek, ok := KindOf(kind)
	if !ok {
		return nil, newError("unknown_kind", "kind 不在共享命名表内")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, newError("histogram_not_object", "直方图必须是合法 JSON")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, newError("histogram_not_object", "直方图必须是 JSON 对象")
	}
	summary, err := HistogramSummaryOf(obj)
	if err != nil {
		return nil, err
	}
	event := map[string]any{
		"schema":      SchemaID,
		"kind":        ek.Kind,
		"observed_at": observedAt,
		"value":       summary.P99,
		"unit":        ek.Unit,
	}
	if artifactRef != "" {
		event["artifact_ref"] = artifactRef
	}
	if err := ValidateEventMap(event); err != nil {
		return nil, err
	}
	return event, nil
}

// validRFC3339UTC 只接受 YYYY-MM-DDTHH:MM:SSZ（与 Rust 侧同口径）。
func validRFC3339UTC(s string) bool {
	if len(s) != 20 {
		return false
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return false
	}
	num := func(part string) (int, bool) {
		for _, c := range part {
			if c < '0' || c > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	year, ok1 := num(s[0:4])
	month, ok2 := num(s[5:7])
	day, ok3 := num(s[8:10])
	hour, ok4 := num(s[11:13])
	minute, ok5 := num(s[14:16])
	second, ok6 := num(s[17:19])
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return false
	}
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	if hour > 23 || minute > 59 || second > 60 {
		return false
	}
	// Rust 侧 parse_rfc3339_utc 会把时间戳换算成纪元秒并拒绝负值
	// （早于 1970 的时刻在证据契约里没有纪元秒表示），这里必须同口径拒绝。
	if daysFromCivil(year, month, day)*86400+
		int64(hour)*3600+int64(minute)*60+int64(second) < 0 {
		return false
	}
	return true
}

// daysFromCivil 计算公历日期距 1970-01-01 的天数（Howard Hinnant 算法）。
//
// 与 Rust 侧 evidence.rs 的 days_from_civil 同实现：它决定 observed_at 的
// 纪元秒下界，两侧必须完全一致，否则同一份事件在一边通过、另一边被拒。
func daysFromCivil(y, m, d int) int64 {
	if m <= 2 {
		y--
	}
	var era int64
	if y >= 0 {
		era = int64(y / 400)
	} else {
		era = int64((y - 399) / 400)
	}
	yoe := int64(y) - era*400
	var mp int64
	if m > 2 {
		mp = int64(m - 3)
	} else {
		mp = int64(m + 9)
	}
	doy := (153*mp+2)/5 + int64(d) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}
