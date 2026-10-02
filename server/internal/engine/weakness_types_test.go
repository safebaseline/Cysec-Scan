package engine

import "testing"

// 任务级弱点检测子项解析：空/全选/非法兜底全开（兼容旧任务与合成任务）
func TestWeaknessTypesOf(t *testing.T) {
	all := map[string]bool{"darklink": true, "brokenlink": true, "sensword": true, "wih": true}
	cases := []struct {
		in   string
		want map[string]bool
	}{
		{"", all},
		{"   ", all},
		{"darklink,brokenlink,sensword,wih", all},
		{"darklink", map[string]bool{"darklink": true}},
		{"sensword,wih", map[string]bool{"sensword": true, "wih": true}},
		{" wih , sensword ", map[string]bool{"sensword": true, "wih": true}},
		{"bogus", all},         // 非法值兜底全开
		{"darklink,bogus", map[string]bool{"darklink": true}}, // 部分合法保留合法项
	}
	for _, c := range cases {
		got := weaknessTypesOf(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("in=%q got=%v want=%v", c.in, got, c.want)
		}
		for k := range c.want {
			if !got[k] {
				t.Fatalf("in=%q 缺少 %s: %v", c.in, k, got)
			}
		}
	}
}

// 子项中文标签顺序固定
func TestWeaknessTypesLabel(t *testing.T) {
	if got := weaknessTypesLabel(map[string]bool{"wih": true, "darklink": true}); got != "暗链、敏感信息" {
		t.Fatalf("label=%q", got)
	}
	if got := weaknessTypesLabel(map[string]bool{"darklink": true, "brokenlink": true, "sensword": true, "wih": true}); got != "暗链、坏链、敏感字、敏感信息" {
		t.Fatalf("label=%q", got)
	}
}
