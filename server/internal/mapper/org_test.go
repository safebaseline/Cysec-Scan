package mapper

import (
	"fmt"
	"testing"
)

// 公司组织查询表达式：各引擎语法正确、公司名带空格/引号被安全包裹
func TestOrgExprs(t *testing.T) {
	cases := []struct {
		prov string
		org  string
		want string // 首个（主）表达式
	}{
		{"fofa", "杭州科技职业技术学院", `title="杭州科技职业技术学院"`},
		{"quake", "Alibaba Cloud", `title:"Alibaba Cloud"`},
		// sanitizeOrgQuery 会剔除引号/反斜杠并修剪首尾空白（防值注入破坏引擎语法）
		{"shodan", " Tencent Ltd", `org:"Tencent Ltd"`},
		{"fofa", `破"坏` + `\`, `title="破坏"`},
		{"quake", `Q"x`, `title:"Qx"`},
		{"zerozone", `W'x"y`, "site.web_title=Wxy"},
		{"zerozone", "某某公司", "site.web_title=某某公司"},
	}
	for _, c := range cases {
		builds, ok := orgExprs[c.prov]
		if !ok || len(builds) == 0 {
			t.Fatalf("%s 应支持组织维度查询", c.prov)
		}
		if got := builds[0](c.org); got != c.want {
			t.Errorf("%s org expr = %q want %q", c.prov, got, c.want)
		}
	}
	// FOFA 第二个表达式兜底保留 org=
	if got := orgExprs["fofa"][1]("测试公司"); got != `org="测试公司"` {
		t.Errorf("fofa 兜底表达式 = %q", got)
	}
	if _, ok := orgExprs["zoomeye"]; ok {
		t.Fatal("ZoomEye 组织维度不可靠，不应注册")
	}
}

// mockOrgProvider 组织查询测试替身：返回固定记录
type mockOrgProvider struct {
	name string
	expr string
	recs []Record
	err  error
}

func (m *mockOrgProvider) Name() string { return m.name }
func (m *mockOrgProvider) Ready(Config) bool { return true }
func (m *mockOrgProvider) Query(Config, string, bool) ([]Record, error) { return nil, nil }
func (m *mockOrgProvider) QueryByExpr(c Config, expr string) ([]Record, error) {
	m.expr = expr
	return m.recs, m.err
}

// QueryAllOrg 分发：只向注册了组织表达式的引擎发起查询，错误归集、Provider 标注
func TestQueryAllOrgDispatch(t *testing.T) {
	fofa := &mockOrgProvider{name: "fofa", recs: []Record{{IP: "1.2.3.4", Port: 80}}}
	quake := &mockOrgProvider{name: "quake", err: fmt.Errorf("quota exceeded")}
	zoom := &mockOrgProvider{name: "zoomeye", recs: []Record{{IP: "9.9.9.9"}}}
	old := Providers()
	Register(fofa)
	Register(quake)
	Register(zoom)
	defer func() { // 恢复注册表
		for _, p := range old {
			Register(p)
		}
	}()
	recs, errs := QueryAllOrgWith(Config{Enabled: true}, "测试公司")
	if len(recs) != 1 || recs[0].IP != "1.2.3.4" || recs[0].Provider != "fofa" {
		t.Fatalf("recs = %+v", recs)
	}
	if errs["quake"] != "quota exceeded" {
		t.Fatalf("errs = %v", errs)
	}
	if zoom.expr != "" {
		t.Fatal("未注册组织表达式的引擎不应被查询")
	}
	if fofa.expr != `title="测试公司"` { // 首个（主）表达式
		t.Fatalf("fofa expr = %q", fofa.expr)
	}
	// 空公司名直接返回空
	if recs2, _ := QueryAllOrgWith(Config{Enabled: true}, "  "); recs2 != nil {
		t.Fatal("空公司名应返回 nil")
	}
}
