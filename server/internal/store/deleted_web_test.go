package store

import (
	"testing"

	"cysec/internal/model"
)

// 项目级删除拉黑（全类型）：删除后的资产不再被对应 Upsert 重新入库；恢复采集后可再次入库。
// IP 拉黑会级联拦截其端口与 Web（与删除 IP 级联清端口同口径）。
func TestDeletedAssetBlacklist(t *testing.T) {
	s, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	const pid int64 = 1
	w := model.AssetWeb{ProjectID: pid, URL: "https://www.example.cn/", IP: "203.0.113.10", Title: "示例站", Source: "task"}

	// --- Web：入库 → 级联删除 → 拉黑 → 不再入库 → 恢复 → 回库 ---
	if _, isNew, err := s.UpsertWeb(w); err != nil || !isNew {
		t.Fatalf("Web 首次入库: isNew=%v err=%v", isNew, err)
	}
	var webID int64
	s.queryRowDB(`SELECT id FROM asset_web WHERE project_id=? AND url=?`, pid, w.URL).Scan(&webID)
	if _, err := s.DeleteWebCascade(pid, webID); err != nil {
		t.Fatalf("删除 Web: %v", err)
	}
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "web", Asset: w.URL, Detail: w.Title}}); n != 1 {
		t.Fatalf("拉黑记录: %d != 1", n)
	}
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "web", Asset: w.URL}}); n != 0 {
		t.Fatalf("重复拉黑应忽略: %d != 0", n)
	}
	if !s.IsAssetDeleted(pid, "web", w.URL) {
		t.Fatal("IsAssetDeleted(web) 应为 true")
	}
	if s.IsAssetDeleted(2, "web", w.URL) {
		t.Fatal("拉黑应为项目级")
	}
	if id, isNew, err := s.UpsertWeb(w); err != nil || isNew || id != 0 {
		t.Fatalf("拉黑后 Web 入库应跳过: id=%d isNew=%v err=%v", id, isNew, err)
	}

	// --- IP：拉黑后 IP/端口不再入库（含批量端口路径） ---
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "ip", Asset: "192.0.2.9"}}); n != 1 {
		t.Fatalf("IP 拉黑: %d", n)
	}
	if isNew, err := s.UpsertIP(model.AssetIP{ProjectID: pid, IP: "192.0.2.9"}); err != nil || isNew {
		t.Fatalf("拉黑后 IP 入库应跳过: isNew=%v err=%v", isNew, err)
	}
	if isNew, err := s.UpsertPort(model.AssetPort{ProjectID: pid, IP: "192.0.2.9", Port: 8080, Protocol: "tcp"}); err != nil || isNew {
		t.Fatalf("IP 拉黑应级联拦截端口: isNew=%v err=%v", isNew, err)
	}
	flags, err := s.UpsertPortsBatch([]model.AssetPort{
		{ProjectID: pid, IP: "192.0.2.9", Port: 22, Protocol: "tcp"},
		{ProjectID: pid, IP: "192.0.2.8", Port: 22, Protocol: "tcp"},
	})
	if err != nil || flags[0] != false || flags[1] != true {
		t.Fatalf("批量端口拉黑拦截: flags=%v err=%v", flags, err)
	}

	// --- 端口单键拉黑 ---
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "port", Asset: PortKey("192.0.2.8", 22, "tcp")}}); n != 1 {
		t.Fatalf("端口拉黑: %d", n)
	}
	s.Exec(`DELETE FROM asset_ports WHERE project_id=? AND ip=?`, pid, "192.0.2.8")
	if isNew, err := s.UpsertPort(model.AssetPort{ProjectID: pid, IP: "192.0.2.8", Port: 22, Protocol: "tcp"}); err != nil || isNew {
		t.Fatalf("拉黑端口入库应跳过: isNew=%v err=%v", isNew, err)
	}

	// --- 域名 / URL ---
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "domain", Asset: "gone.example.cn"}}); n != 1 {
		t.Fatalf("域名拉黑: %d", n)
	}
	if isNew, err := s.UpsertDomain(model.AssetDomain{ProjectID: pid, Domain: "gone.example.cn"}); err != nil || isNew {
		t.Fatalf("拉黑域名入库应跳过: isNew=%v err=%v", isNew, err)
	}
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "url", Asset: "https://gone.example.cn/a"}}); n != 1 {
		t.Fatalf("URL 拉黑: %d", n)
	}
	if isNew, err := s.UpsertURL(model.AssetURL{ProjectID: pid, URL: "https://gone.example.cn/a"}); err != nil || isNew {
		t.Fatalf("拉黑 URL 入库应跳过: isNew=%v err=%v", isNew, err)
	}

	// --- 列表 / 恢复 / 清空 ---
	items, total, err := s.ListDeletedAssets(pid, 20, 0)
	if err != nil || total != 5 {
		t.Fatalf("列表: total=%d err=%v（期望 5：web/ip/port/domain/url）", total, err)
	}
	var webRecID int64
	for _, it := range items {
		if t, _ := it["asset_type"].(string); t == "web" {
			switch v := it["id"].(type) {
			case int64:
				webRecID = v
			case int:
				webRecID = int64(v)
			}
		}
	}
	if ok, err := s.RestoreDeletedAsset(pid, webRecID); err != nil || !ok {
		t.Fatalf("恢复 Web: ok=%v err=%v", ok, err)
	}
	if _, isNew, err := s.UpsertWeb(w); err != nil || !isNew {
		t.Fatalf("恢复后 Web 入库: isNew=%v err=%v", isNew, err)
	}
	if n, err := s.ClearDeletedAssets(pid); err != nil || n != 4 {
		t.Fatalf("清空: n=%d err=%v（期望剩余 4）", n, err)
	}
	if isNew, err := s.UpsertIP(model.AssetIP{ProjectID: pid, IP: "192.0.2.9"}); err != nil || !isNew {
		t.Fatalf("清空后 IP 入库: isNew=%v err=%v", isNew, err)
	}
}

// 端口拉黑键解析：ip:port/proto（proto 可省略默认 tcp），非法输入拒绝
func TestParsePortKey(t *testing.T) {
	if ip, p, proto, ok := ParsePortKey("192.0.2.1:22/tcp"); !ok || ip != "192.0.2.1" || p != 22 || proto != "tcp" {
		t.Fatalf("标准键: %v %v %v %v", ip, p, proto, ok)
	}
	if _, p, _, ok := ParsePortKey("192.0.2.1:8443"); !ok || p != 8443 {
		t.Fatalf("省略协议默认 tcp: %v %v", p, ok)
	}
	for _, bad := range []string{"192.0.2.1", "abc:22/tcp", "192.0.2.1:0/tcp", "192.0.2.1:99999/tcp", "192.0.2.1:22/", ":22/tcp"} {
		if _, _, _, ok := ParsePortKey(bad); ok {
			t.Fatalf("应拒绝: %s", bad)
		}
	}
}

// 旧版 deleted_webs（仅 Web）记录在启动迁移时并入统一 deleted_assets
func TestMigrateLegacyDeletedWebs(t *testing.T) {
	s, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	const pid int64 = 7
	if _, err := s.Exec(`INSERT INTO deleted_webs(project_id,url,title,deleted_at) VALUES(?,?,?,datetime('now'))`,
		pid, "https://legacy.example.cn/", "旧记录"); err != nil {
		t.Fatalf("造旧记录: %v", err)
	}
	s.migrateLegacyDeletedWebs()
	s.migrateLegacyDeletedWebs() // 幂等
	if !s.IsAssetDeleted(pid, "web", "https://legacy.example.cn/") {
		t.Fatal("旧记录未并入统一拉黑表")
	}
	var total int
	s.queryRowDB(`SELECT COUNT(*) FROM deleted_assets WHERE project_id=?`, pid).Scan(&total)
	if total != 1 {
		t.Fatalf("迁移条数: %d != 1", total)
	}
}
