package store

import (
	"path/filepath"
	"testing"

	"cysec/internal/model"
)

func TestInAssetScope(t *testing.T) {
	entries := []string{"allowed.edu.cn", "192.0.2.0/24", "1.2.3.4"}
	cases := []struct {
		kind, val string
		want      bool
	}{
		{"ip", "1.2.3.4", true},           // 精确 IP
		{"ip", "1.2.3.5", false},          // 未收录
		{"ip", "192.0.2.77", true},        // CIDR
		{"ip", "192.0.3.1", false},        // 网段外
		{"domain", "allowed.edu.cn", true},        // 相等
		{"domain", "www.allowed.edu.cn", true},    // 子域
		{"domain", "a.b.allowed.edu.cn", true},    // 多级子域
		{"domain", "fakeallowed.edu.cn", false},   // 伪后缀
		{"domain", "other.gov.cn", false},         // 范围外
		{"web", "https://www.allowed.edu.cn:8443/x", true}, // host 子域命中
		{"web", "http://1.2.3.4/admin", true},              // host 为收录 IP
		{"web", "http://192.0.2.9:8080", true},             // host 在网段内
		{"web", "http://out.example.com/", false},          // host 范围外
		{"web", "http://5.6.7.8/", false},                  // IP 范围外
		{"url", "http://www.allowed.edu.cn/a?b=1", true},
		{"domain", "", true}, // 空值放行（交由其他维度判定）
	}
	for _, c := range cases {
		if got := InAssetScope(entries, c.kind, c.val); got != c.want {
			t.Errorf("%s %q: got %v want %v", c.kind, c.val, got, c.want)
		}
	}
	if !InAssetScope(nil, "domain", "anything.cn") || !InAssetScope(nil, "ip", "9.9.9.9") {
		t.Fatal("empty entries should allow all")
	}
	// 维度独立：只配域名条目时 IP 维度不限制（任务域名解析出的 IP 不被误拦）；
	// 只配 IP/CIDR 条目时域名维度不限制
	domainOnly := []string{"allowed.edu.cn"}
	if !InAssetScope(domainOnly, "ip", "9.9.9.9") {
		t.Fatal("仅域名条目时 IP 维度应放行")
	}
	if InAssetScope(domainOnly, "domain", "out.example.com") {
		t.Fatal("仅域名条目时范围外域名应拦截")
	}
	ipOnly := []string{"192.0.2.0/24"}
	if !InAssetScope(ipOnly, "domain", "anything.cn") {
		t.Fatal("仅 IP 条目时域名维度应放行")
	}
	if InAssetScope(ipOnly, "ip", "9.9.9.9") {
		t.Fatal("仅 IP 条目时范围外 IP 应拦截")
	}
}

// 集成：配置范围后，范围外存量资产被清理（IP 含端口、Web 含 URL 与指纹），范围内保留
func TestCleanupOutOfScopeAssets(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pid := int64(1)
	seed := func(ip, domain, webURL string) {
		st.UpsertIP(model.AssetIP{ProjectID: pid, IP: ip, Source: "test"})
		if domain != "" {
			st.UpsertDomain(model.AssetDomain{ProjectID: pid, Domain: domain, IP: ip, Source: "test"})
		}
		if webURL != "" {
			st.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: webURL, IP: ip, Port: 80, Source: "test"})
			st.UpsertURL(model.AssetURL{ProjectID: pid, URL: webURL, Source: "test"})
		}
		st.UpsertPort(model.AssetPort{ProjectID: pid, IP: ip, Port: 80, Protocol: "tcp", State: "open", Source: "test"})
	}
	seed("192.0.2.10", "a.allowed.edu.cn", "http://a.allowed.edu.cn") // 范围内
	seed("9.9.9.9", "out.example.com", "http://out.example.com")      // 范围外
	seed("8.8.4.4", "", "http://8.8.4.4")                             // 范围外纯 IP Web

	ips, domains, webs, urls, err := st.CleanupOutOfScopeAssets(pid, []string{"192.0.2.0/24", "allowed.edu.cn"})
	if err != nil {
		t.Fatal(err)
	}
	if ips != 2 || domains != 1 || webs != 2 || urls != 2 {
		t.Fatalf("cleaned ips=%d domains=%d webs=%d urls=%d, want 2/1/2/2", ips, domains, webs, urls)
	}
	if n, _ := st.Count("asset_ips", pid, "", nil); n != 1 {
		t.Fatalf("剩余 IP %d 条 want 1", n)
	}
	if n, _ := st.Count("asset_ports", pid, "", nil); n != 1 {
		t.Fatalf("剩余端口 %d 条 want 1（范围外 IP 的端口级联删除）", n)
	}
	// 清空配置：不清理任何存量
	ips, domains, webs, urls, err = st.CleanupOutOfScopeAssets(pid, nil)
	if err != nil || ips+domains+webs+urls != 0 {
		t.Fatalf("空配置应跳过清理: got %d/%d/%d/%d err=%v", ips, domains, webs, urls, err)
	}
}

// 集成：范围配置读写往返
func TestScopeAssetsSetting(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if items := st.GetScopeAssets(7); len(items) != 0 {
		t.Fatalf("未配置应返回空: %v", items)
	}
	want := []string{"192.0.2.0/24", "allowed.edu.cn"}
	if err := st.SetScopeAssets(7, want); err != nil {
		t.Fatal(err)
	}
	got := st.GetScopeAssets(7)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("roundtrip got %v want %v", got, want)
	}
}
