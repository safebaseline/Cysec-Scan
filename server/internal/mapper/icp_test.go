package mapper

import "testing"

// TestICPMatchCompany 备案主体与公司名一致性：强匹配（默认，全等）与宽松包含两种模式
func TestICPMatchCompany(t *testing.T) {
	org := []string{"上海交通大学医学院"}
	cases := []struct {
		icpName string
		orgs    []string
		loose   bool
		want    bool
	}{
		// ── 强匹配（loose=false，默认）──
		{"上海交通大学医学院", org, false, true},                    // 精确一致
		{"  上海交通大学医学院  ", org, false, true},                   // 空白归一后一致
		{"上海交通大学医学院附属瑞金医院", org, false, false},   // 附属机构独立法人：不一致
		{"上海交通大学", org, false, false},                           // 上级单位（交大本部）≠ 医学院
		{"交大医学院", org, false, false},                             // 简称不做模糊匹配
		{"北京百度网讯科技有限公司", org, false, false},              // 完全无关
		// ── 宽松包含（loose=true）──
		{"上海交通大学医学院附属瑞金医院", org, true, true},             // 主体包含公司名（附属机构）
		{"上海交通大学医学院附属新华医院", org, true, true},             // 同上（多附属主体）
		{"上海交通大学", org, true, true},                               // 公司名包含主体（上级单位也放行，宽松口径）
		{"北京百度网讯科技有限公司", org, true, false},                  // 无包含关系仍拒绝
	}
	for _, c := range cases {
		if got := ICPMatchCompany(c.icpName, c.orgs, c.loose); got != c.want {
			t.Fatalf("ICPMatchCompany(%q, loose=%v)=%v want %v", c.icpName, c.loose, got, c.want)
		}
	}
	// 无公司名（理论不出现）与空主体
	if ICPMatchCompany("上海交通大学医学院", nil, true) {
		t.Fatal("无公司名目标应返回不一致")
	}
	if ICPMatchCompany("", org, false) {
		t.Fatal("空主体应返回不一致")
	}
}

// TestCompanyOfRow 0.zone site 行的主体单位提取
func TestCompanyOfRow(t *testing.T) {
	row := map[string]any{
		"company": []any{"上海交通大学医学院", "上海交通大学医学院附属瑞金医院"},
		"beian":   "沪ICP备05052044号-1",
	}
	got := companyOfRow(row)
	if len(got) != 2 || got[0] != "上海交通大学医学院" || got[1] != "上海交通大学医学院附属瑞金医院" {
		t.Fatalf("company 提取异常: %v", got)
	}
	if got := companyOfRow(map[string]any{"beian": "沪ICP备1号"}); len(got) != 0 {
		t.Fatalf("beian 不是主体名称，不应提取: %v", got)
	}
	if got := companyOfRow(map[string]any{}); len(got) != 0 {
		t.Fatalf("空行应返回空: %v", got)
	}
}
