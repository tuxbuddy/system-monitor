package bpfschema

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// 等待类契约（system-monitor#74）：与 Rust 侧 crates/monitor-core/src/waitclass.rs
// 跑同一份 cases，且与 manage-agent offcpu 的 waitClassNames 同口径。
// 契约文件一改，两侧测试同时变红 ⇒ 两仓分级口径不会悄悄漂移。

type waitClass struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type waitClassCase struct {
	Name      string  `json:"name"`
	PrevState int64   `json:"prev_state"`
	Counted   *bool   `json:"counted"`
	ClassID   *uint32 `json:"class_id"`
}

type waitClassNameCase struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

type waitClassContract struct {
	Schema    string              `json:"schema"`
	Mirror    map[string]string   `json:"mirror"`
	Classes   []waitClass         `json:"classes"`
	Cases     []waitClassCase     `json:"cases"`
	NameCases []waitClassNameCase `json:"name_cases"`
}

func loadWaitClassContract(t *testing.T) waitClassContract {
	t.Helper()
	path := filepath.Join("..", "..", "docs", "superpowers", "specs", "2026-12-15-offcpu-wait-class.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取等待类契约 %s 失败：%v", path, err)
	}
	var c waitClassContract
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("等待类契约不是合法 JSON：%v", err)
	}
	return c
}

func TestWaitClassContractMatchesImplementation(t *testing.T) {
	c := loadWaitClassContract(t)
	if c.Schema != "offcpu-wait-class/v1" {
		t.Fatalf("schema 不一致：%q", c.Schema)
	}
	if len(c.Classes) != WaitClassCount {
		t.Fatalf("等待类数量漂移：契约 %d，实现 %d", len(c.Classes), WaitClassCount)
	}
	for i, cls := range c.Classes {
		if cls.ID != i {
			t.Errorf("第 %d 个类 id 不一致：%d", i, cls.ID)
		}
		if cls.Name != WaitClassNames[i] {
			t.Errorf("第 %d 个类名称不一致：契约 %q，实现 %q", i, cls.Name, WaitClassNames[i])
		}
	}
	// 与 manage-agent 的镜像声明必须在（两仓口径对照的锚点）。
	if c.Mirror["repo"] != "tuxbuddy/manage-agent" {
		t.Errorf("契约缺少 manage-agent 镜像声明：%v", c.Mirror)
	}
}

func TestWaitClassCasesMatchImplementation(t *testing.T) {
	c := loadWaitClassContract(t)
	if len(c.Cases) == 0 {
		t.Fatal("cases 不能为空")
	}
	for _, tc := range c.Cases {
		id, counted := OffcpuWaitClass(tc.PrevState)
		if tc.Counted != nil && *tc.Counted == false {
			if counted {
				t.Errorf("%s：prev_state=%d 应判为被抢占不计入", tc.Name, tc.PrevState)
			}
			continue
		}
		if !counted {
			t.Errorf("%s：prev_state=%d 应计入 off-cpu", tc.Name, tc.PrevState)
			continue
		}
		if tc.ClassID == nil {
			t.Errorf("%s：计入的 case 必须带 class_id", tc.Name)
			continue
		}
		if id != *tc.ClassID {
			t.Errorf("%s：prev_state=%d 分级不一致：实现 %d，契约 %d", tc.Name, tc.PrevState, id, *tc.ClassID)
		}
		if WaitClassName(id) != WaitClassName(*tc.ClassID) {
			t.Errorf("%s：名称口径不一致", tc.Name)
		}
	}
}

func TestWaitClassNameFallbackMatchesContract(t *testing.T) {
	c := loadWaitClassContract(t)
	if len(c.NameCases) == 0 {
		t.Fatal("name_cases 不能为空")
	}
	for _, nc := range c.NameCases {
		if got := WaitClassName(nc.ID); got != nc.Name {
			t.Errorf("id=%d 名称不一致：实现 %q，契约 %q", nc.ID, got, nc.Name)
		}
	}
}
