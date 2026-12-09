package mapper

import (
	"path/filepath"
	"testing"

	"cysec/internal/store"
)

// TestImportSharedIPGate 多租户共享 IP 门禁：同 IP 绑定 ≥5 个不同主体主域的测绘记录
// 整 IP 丢弃（无基准根任务连域名/Web 一并丢弃）；单主体多子域不受影响
func TestImportSharedIPGate(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	mk := func(ip, domain string) Record {
		return Record{Provider: "quake", IP: ip, Domain: domain, Port: 80, URL: "http://" + domain, Service: "http"}
	}
	// 6 个不同主体主域挂在同一 IP（≥5 触发多租户判定）
	recs := []Record{
		mk("203.0.113.10", "imap.a.com"),
		mk("203.0.113.10", "imap.b.org"),
		mk("203.0.113.10", "mail.c.net"),
		mk("203.0.113.10", "smtp.d.cn"),
		mk("203.0.113.10", "web.e.cn"),
		mk("203.0.113.10", "api.f.cn"),
		// 对照：单主体多子域的正常服务器
		mk("203.0.113.20", "www.shsmu.edu.cn"),
		mk("203.0.113.20", "mail.shsmu.edu.cn"),
	}
	Import(db, 1, 1, recs, nil, nil, nil, nil, nil) // 无基准根（公司名任务口径）

	rows, _ := db.QueryPage("asset_domains", 1, "", nil, "domain", 100, 0)
	got := map[string]bool{}
	for _, r := range rows {
		got[r["domain"].(string)] = true
	}
	for _, d := range []string{"imap.a.com", "imap.b.org", "mail.c.net", "smtp.d.cn", "web.e.cn", "api.f.cn"} {
		if got[d] {
			t.Errorf("共享 IP 的租户域名不应入库: %s", d)
		}
	}
	if !got["www.shsmu.edu.cn"] || !got["mail.shsmu.edu.cn"] {
		t.Fatalf("单主体多子域应正常入库: %v", got)
	}

	ips, _ := db.QueryPage("asset_ips", 1, "", nil, "ip", 100, 0)
	for _, r := range ips {
		if r["ip"].(string) == "203.0.113.10" {
			t.Error("共享 IP 不应入库")
		}
	}
	if len(ips) != 1 {
		t.Fatalf("应仅入库 1 个正常 IP，实际 %d", len(ips))
	}
}
