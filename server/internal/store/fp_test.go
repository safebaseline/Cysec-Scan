package store

import "testing"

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
		{"nginx", true},                  // 相等
		{"nginx/1.22.0", true},           // 版本子串
		{"Nginx", true},                  // 大小写不敏感
		{"sangforCAS", false},            // 非命中
		{"Sangforensics-5020R", true},    // 大小写不敏感子串
		{"Apache", false},                // 其他类型
		{"", false},                      // 空 Server 不命中
		{"  nginx/1.18  ", true},         // 首尾空白容忍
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
		{"安恒云 WAF", true},             // 相等
		{"Nginx,jQuery", true},           // 多指纹逗号分隔子串
		{"jquery", true},                 // 大小写不敏感
		{"安恒云 WAF,Bootstrap", true},    // 前置命中
		{"Bootstrap", false},             // 未命中
		{"", false},                      // 空技术栈不命中
		{"  Nginx  ", false},             // 非空白容忍语义外的普通串
	}
	for _, c := range cases {
		if got := FPTechIgnored(entries, c.tech); got != c.want {
			t.Errorf("tech %q: got %v want %v", c.tech, got, c.want)
		}
	}
	if FPTechIgnored(nil, "Nginx") {
		t.Fatal("empty entries should allow all")
	}
}
