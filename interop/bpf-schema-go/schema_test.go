package bpfschema

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type eventCase struct {
	Name      string          `json:"name"`
	Expect    string          `json:"expect"`
	ErrorCode string          `json:"error_code"`
	Event     json.RawMessage `json:"event"`
}

type histogramCase struct {
	Name      string          `json:"name"`
	Expect    string          `json:"expect"`
	ErrorCode string          `json:"error_code"`
	Histogram json.RawMessage `json:"histogram"`
}

type vectors struct {
	Kinds          []EventKind     `json:"kinds"`
	EventCases     []eventCase     `json:"event_cases"`
	HistogramCases []histogramCase `json:"histogram_cases"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	path := filepath.Join("..", "..", "docs", "superpowers", "specs", "2026-12-12-bpf-event-vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取向量文件 %s 失败：%v", path, err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("向量文件不是合法 JSON：%v", err)
	}
	return v
}

func TestKindTableMatchesSharedVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Kinds) != len(EventKinds) {
		t.Fatalf("kind 数量不一致：向量 %d，代码 %d", len(v.Kinds), len(EventKinds))
	}
	for i, k := range EventKinds {
		if v.Kinds[i].Kind != k.Kind || v.Kinds[i].Unit != k.Unit {
			t.Fatalf("第 %d 个 kind 不一致：向量 %+v，代码 %+v", i, v.Kinds[i], k)
		}
	}
}

func TestEventCasesFollowContract(t *testing.T) {
	v := loadVectors(t)
	if len(v.EventCases) == 0 {
		t.Fatal("事件用例不能为空")
	}
	for _, c := range v.EventCases {
		err := ValidateEvent(c.Event)
		switch c.Expect {
		case "valid":
			if err != nil {
				t.Fatalf("%s 应通过校验，实际失败：%v", c.Name, err)
			}
		case "invalid":
			if err == nil {
				t.Fatalf("%s 应被拒绝，实际通过", c.Name)
			}
			e, ok := err.(*Error)
			if !ok {
				t.Fatalf("%s 错误类型不对：%T", c.Name, err)
			}
			if e.Code != c.ErrorCode {
				t.Fatalf("%s 错误码不一致：期望 %s，实际 %s", c.Name, c.ErrorCode, e.Code)
			}
		default:
			t.Fatalf("%s 的 expect 取值非法：%s", c.Name, c.Expect)
		}
	}
}

func TestHistogramCasesFollowContract(t *testing.T) {
	v := loadVectors(t)
	if len(v.HistogramCases) == 0 {
		t.Fatal("直方图用例不能为空")
	}
	for _, c := range v.HistogramCases {
		err := ValidateHistogram(c.Histogram)
		switch c.Expect {
		case "valid":
			if err != nil {
				t.Fatalf("%s 应通过校验，实际失败：%v", c.Name, err)
			}
		case "invalid":
			if err == nil {
				t.Fatalf("%s 应被拒绝，实际通过", c.Name)
			}
			e, ok := err.(*Error)
			if !ok {
				t.Fatalf("%s 错误类型不对：%T", c.Name, err)
			}
			if e.Code != c.ErrorCode {
				t.Fatalf("%s 错误码不一致：期望 %s，实际 %s", c.Name, c.ErrorCode, e.Code)
			}
		default:
			t.Fatalf("%s 的 expect 取值非法：%s", c.Name, c.Expect)
		}
	}
}
