package store

import (
	"fmt"
	"testing"

	"cysec/internal/model"
)

func TestFPAssetIgnored(t *testing.T) {
	entries := []string{"blocked.gov.cn", "192.0.2.0/24", "http://bad.example.com", "1.2.3.4"}
	cases := []struct {
		kind, val string
		want      bool
	}{
		{"domain", "gdb.blocked.gov.cn", true}, // 域名根后缀
		{"domain", "a.b.blocked.gov.cn", true}, // 多级
		{"domain", "blocked.gov.cn", true},     // 相等
		{"domain", "allow.edu.cn", false},
		{"domain", "fakeblocked.gov.cn", false}, // 伪后缀
		{"ip", "192.0.2.77", true},              // CIDR
		{"ip", "192.0.2.0", true},
		{"ip", "192.0.1.1", false},
		{"ip", "1.2.3.4", true}, // 精确 IP
		{"ip", "1.2.3.5", false},
		{"web", "http://bad.example.com/x", true}, // URL 前缀
		{"web", "http://bad.example.com", true},   // 相等
		{"web", "http://bad.example.com.evil.cn", false},
		{"domain", "", false}, // 空值
	}
	for _, c := range cases {
		if got := FPAssetIgnored(entries, c.kind, c.val); got != c.want {
			t.Errorf("%s %q: got %v want %v", c.kind, c.val, got, c.want)
		}
	}
	if FPAssetIgnored(nil, "domain", "anything") {
		t.Fatal("empty entries should allow all")
	}
}

func TestFPServerIgnored(t *testing.T) {
	entries := []string{"nginx", "Sangforensics"}
	cases := []struct {
		server string
		want   bool
	}{
		{"nginx", true},               // 相等
		{"nginx/1.22.0", true},        // 版本子串
		{"Nginx", true},               // 大小写不敏感
		{"sangforCAS", false},         // 非命中
		{"Sangforensics-5020R", true}, // 大小写不敏感子串
		{"Apache", false},             // 其他类型
		{"", false},                   // 空 Server 不命中
		{"  nginx/1.18  ", true},      // 首尾空白容忍
	}
	for _, c := range cases {
		if got := FPServerIgnored(entries, c.server); got != c.want {
			t.Errorf("server %q: got %v want %v", c.server, got, c.want)
		}
	}
	if FPServerIgnored(nil, "nginx") {
		t.Fatal("empty entries should allow all")
	}
	if FPServerIgnored(entries, "   ") {
		t.Fatal("blank server should not match")
	}
}

func TestFPTechIgnored(t *testing.T) {
	entries := []string{"安恒云 WAF", "jQuery"}
	cases := []struct {
		tech string
		want bool
	}{
		{"安恒云 WAF", true},          // 相等
		{"Nginx,jQuery", true},        // 多指纹逗号分隔子串
		{"jquery", true},              // 大小写不敏感
		{"安恒云 WAF,Bootstrap", true}, // 前置命中
		{"Bootstrap", false},          // 未命中
		{"", false},                   // 空技术栈不命中
		{"  Nginx  ", false},          // 非空白容忍语义外的普通串
	}
	for _, c := range cases {
		if got := FPTechIgnored(entries, c.tech); got != c.want {
			t.Errorf("tech %q: got %v want %v", c.tech, got, c.want)
		}
	}
	if FPTechIgnored(nil, "Nginx") {
		t.Fatal("empty entries should allow all")
	}
	if FPTechIgnored(entries, "   ") {
		t.Fatal("blank tech should not match")
	}
}

// 大批量存量清理：1400+ 条命中（复现线上故障规模）必须全删——
// 单条 IN 语句占位符超出 SQLite 变量上限曾致整批静默失败，表现为"过滤规则失效"
func TestCleanupFPServersLargeBatch(t *testing.T) {
	db, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const total = 1400
	for i := 0; i < total; i++ {
		srv := "Sangine"
		if i%2 == 0 {
			srv = "nginx/1.2.3"
		}
		if _, _, err := db.UpsertWeb(model.AssetWeb{ProjectID: 1, URL: fmt.Sprintf("http://192.0.2.%d:%d", i%250, 8000+i), IP: "192.0.2.1",
			Port: 8000 + i, Server: srv, Source: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	webs, err := db.CleanupFPServers(1, []string{"Sangine"})
	if err != nil {
		t.Fatalf("清理失败: %v", err)
	}
	if webs != 700 {
		t.Fatalf("应删除 700 条, got %d", webs)
	}
	var left int
	left, _ = db.Count("asset_web", 1, "server=?", []any{"Sangine"})
	if left != 0 {
		t.Fatalf("Sangine 应全部删除, 残留 %d", left)
	}
	left, _ = db.Count("asset_web", 1, "", nil)
	if left != 700 {
		t.Fatalf("nginx 应保留 700, got %d", left)
	}
}
