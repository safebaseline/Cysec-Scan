package store

import (
	"testing"

	"cysec/internal/model"
)

// URL 根斜杠归一：仅补 scheme://host 形态的根斜杠，其余原样
func TestCanonicalURL(t *testing.T) {
	cases := map[string]string{
		"https://ga.shsmu.edu.cn":      "https://ga.shsmu.edu.cn/",   // 用户场景
		"http://example.cn:8080":       "http://example.cn:8080/",    // 带端口
		"https://a.cn/":                "https://a.cn/",              // 已有斜杠
		"https://a.cn/path/x":          "https://a.cn/path/x",        // 带路径
		"https://a.cn/?q=1":            "https://a.cn/?q=1",          // 带查询
		"https://a.cn#frag":            "https://a.cn#frag",          // 带锚点
		"a.cn":                         "a.cn",                       // 非绝对 URL
		"":                             "",                           // 空串
		"  https://a.cn  ":             "https://a.cn/",              // 首尾空白
	}
	for in, want := range cases {
		if got := CanonicalURL(in); got != want {
			t.Errorf("CanonicalURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// 同站两种写法只入一条：无斜杠先进、有斜杠后进 / 反序均收敛为同一行
func TestUpsertWebSlashDedup(t *testing.T) {
	s, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const pid int64 = 1

	id1, isNew, err := s.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://dup.example.cn", Title: "无斜杠"})
	if err != nil || !isNew {
		t.Fatalf("首次: isNew=%v err=%v", isNew, err)
	}
	id2, isNew, err := s.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://dup.example.cn/", Title: "有斜杠"})
	if err != nil || isNew || id2 != id1 {
		t.Fatalf("重复写法应命中同一行: id1=%d id2=%d isNew=%v err=%v", id1, id2, isNew, err)
	}
	// 反序场景
	id3, _, _ := s.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://rev.example.cn/"})
	id4, isNew, _ := s.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://rev.example.cn"})
	if isNew || id4 != id3 {
		t.Fatalf("反序应命中同一行: id3=%d id4=%d isNew=%v", id3, id4, isNew)
	}
	// URL 资产同口径
	s.UpsertURL(model.AssetURL{ProjectID: pid, URL: "https://dup.example.cn"})
	if isNew, _ := s.UpsertURL(model.AssetURL{ProjectID: pid, URL: "https://dup.example.cn/"}); isNew {
		t.Fatal("URL 资产两种写法应去重")
	}
	// 拉黑任一写法都拦得住
	if n := s.AddDeletedAssets(pid, []model.DeletedAsset{{ProjectID: pid, AssetType: "web", Asset: "https://blk.example.cn"}}); n != 1 {
		t.Fatal("拉黑入库失败")
	}
	if id, isNew, _ := s.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://blk.example.cn/"}); isNew || id != 0 {
		t.Fatal("拉黑无斜杠写法应拦住有斜杠入库")
	}
}

// 存量合并：预置双写法行（绕过归一直接写库复现历史数据），迁移后收敛一行且 web_id 改指
func TestMigrateCanonicalSlashURLs(t *testing.T) {
	s, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const pid int64 = 1
	// 预置：规范行(id=A) + 无斜杠重复行(id=B)，URL 子表挂在 B 上
	s.Exec(`INSERT INTO asset_web(project_id,url,title,source,first_seen) VALUES(?,?,?,?,'2026-01-01 00:00:00')`, pid, "https://ga.example.edu.cn/", "规范行", "task")
	s.Exec(`INSERT INTO asset_web(project_id,url,title,source,first_seen) VALUES(?,?,?,?,'2026-01-01 00:00:01')`, pid, "https://ga.example.edu.cn", "重复行", "task")
	var keepID, dupID int64
	s.queryRowDB(`SELECT id FROM asset_web WHERE url=?`, "https://ga.example.edu.cn/").Scan(&keepID)
	s.queryRowDB(`SELECT id FROM asset_web WHERE url=?`, "https://ga.example.edu.cn").Scan(&dupID)
	s.Exec(`INSERT INTO asset_urls(project_id,web_id,url,first_seen) VALUES(?,?,?,'2026-01-01 00:00:00')`, pid, dupID, "https://ga.example.edu.cn")
	// 指纹双写法
	s.UpsertFingerprint(model.AssetFingerprint{ProjectID: pid, WebURL: "https://ga.example.edu.cn/", Category: "框架", Name: "Nginx"})
	s.Exec(`INSERT INTO asset_fingerprints(project_id,web_url,category,name,first_seen) VALUES(?,?,?,?,'2026-01-01 00:00:00')`, pid, "https://ga.example.edu.cn", "框架", "Nginx")

	s.migrateCanonicalSlashURLs()
	s.migrateCanonicalSlashURLs() // 幂等

	var webs int
	s.queryRowDB(`SELECT COUNT(*) FROM asset_web WHERE project_id=?`, pid).Scan(&webs)
	if webs != 1 {
		t.Fatalf("Web 应收敛 1 行, got %d", webs)
	}
	// URL 子表 web_id 已改指保留行，且 url 已归一
	var webID int64
	var u string
	s.queryRowDB(`SELECT web_id, url FROM asset_urls WHERE project_id=? LIMIT 1`, pid).Scan(&webID, &u)
	if webID != keepID || u != "https://ga.example.edu.cn/" {
		t.Fatalf("子表改指/归一失败: web_id=%d(want %d) url=%q", webID, keepID, u)
	}
	var fps int
	s.queryRowDB(`SELECT COUNT(*) FROM asset_fingerprints WHERE project_id=?`, pid).Scan(&fps)
	if fps != 1 {
		t.Fatalf("指纹应收敛 1 行, got %d", fps)
	}
}
