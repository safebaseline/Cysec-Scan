package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"cysec/internal/config"
	"cysec/internal/store"
	"cysec/internal/weakness"
)

// TestRawSettingsDarkRoundTrip 设置读写回归（dark_keywords 遗留字段退役后语义）：
// 1) 保存时 dark_keywords 强制与手动词库同步——旧"入参为空保留历史暗链词"逻辑曾使
//    出厂遗留词（" AV "）永久滞留且界面无入口删除（TrimSpace 后变裸词致大面积误报）；
// 2) 二次保存仅手动词时 dark 一并覆盖，历史暗链词不滞留；
// 3) 引擎生效视图：暗链 = 手动词库 ∪ 订阅 ForDark 文件词表（无订阅时=手动）；
// 4) 出厂默认词库不含 AV 类短裸词。
func TestRawSettingsDarkRoundTrip(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := New(db, &config.Config{})

	if err := e.SetWeaknessSettings(weakness.Settings{Enabled: true, MaxPages: 3, MaxLinks: 4,
		DarkKeywords: []string{"DARKY"}, SensitiveWords: []string{"SENSX"}}); err != nil {
		t.Fatal(err)
	}
	raw := e.CurrentWeaknessSettings()
	if len(raw.DarkKeywords) != 1 || raw.DarkKeywords[0] != "SENSX" {
		t.Fatalf("CurrentWeaknessSettings dark = %v, want [SENSX]（dark 与手动词库同步）", raw.DarkKeywords)
	}
	if len(raw.SensitiveWords) != 1 || raw.SensitiveWords[0] != "SENSX" {
		t.Fatalf("CurrentWeaknessSettings sens = %v, want [SENSX]", raw.SensitiveWords)
	}

	if err := e.SetWeaknessSettings(weakness.Settings{Enabled: true, SensitiveWords: []string{"SENSZ"}}); err != nil {
		t.Fatal(err)
	}
	raw2 := e.CurrentWeaknessSettings()
	if len(raw2.DarkKeywords) != 1 || raw2.DarkKeywords[0] != "SENSZ" {
		t.Fatalf("二次保存后 dark = %v, want [SENSZ]（历史暗链词不滞留）", raw2.DarkKeywords)
	}

	eff := e.weaknessSettings()
	if b, _ := json.Marshal(eff.DarkKeywords); string(b) != `["SENSZ"]` {
		t.Fatalf("生效暗链词表 = %s, want [SENSZ]", b)
	}
	if b, _ := json.Marshal(eff.SensitiveWords); string(b) != `["SENSZ"]` {
		t.Fatalf("生效敏感字词表 = %s, want [SENSZ]（无订阅时仅手动）", b)
	}
	for _, w := range weakness.DefaultSettings().DarkKeywords {
		if strings.Contains(strings.ToLower(w), "av") {
			t.Fatalf("出厂默认暗链词含 AV 类裸词：%q", w)
		}
	}
}
