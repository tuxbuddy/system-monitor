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
	{Kind: "net.tcp_retrans", Unit: "count", Description: "TCP 重传次数"},
	{Kind: "memory.oom", Unit: "count", Description: "OOM 事件次数"},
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
	if _, ok := value.(json.Number); !ok {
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
			case string, json.Number, bool:
			default:
				return newError("bad_labels", "labels 的值只能是字符串/数值/布尔")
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
	var lastCount int64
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
		count, err := strconv.ParseInt(countNum.String(), 10, 64)
		if err != nil || count < 0 {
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
	_ = year
	return true
}
