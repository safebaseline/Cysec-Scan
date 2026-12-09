package store

import (
	"testing"

	"cysec/internal/model"
)

// 弱点分表路由：各类型写各自分表；同 URL 跨类型不互斥；ID 分段全局唯一；
// 标记/详情按 ID 定位回正确分表；「全部」列表四类齐收且 type 别名正确
func TestWeaknessSplitRouting(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const pid int64 = 1

	mk := func(typ, url string) int64 {
		_, id, err := s.UpsertWeaknessID(model.Weakness{
			ProjectID: pid, WebURL: "http://site.example.cn/", Type: typ, URL: url,
			Anchor: "a", Detail: "d", Severity: "low",
		})
		if err != nil {
			t.Fatalf("入库 %s: %v", typ, err)
		}
		return id
	}
	idDark := mk("darklink", "http://ext.example.cn/x")
	idBroken := mk("brokenlink", "http://ext.example.cn/x") // 同 URL 跨类型：应各存一条
	idSens := mk("sensword", "http://site.example.cn/p")
	idWih := mk("wih", "http://site.example.cn/doc.xlsx")

	if idDark >= 10_000_000 || idBroken < 10_000_000 || idBroken >= 20_000_000 ||
		idSens < 20_000_000 || idSens >= 30_000_000 || idWih < 30_000_000 {
		t.Fatalf("ID 未按类型分段: dark=%d broken=%d sens=%d wih=%d", idDark, idBroken, idSens, idWih)
	}
	// 同类型同 URL 幂等
	isDup, _, _ := s.UpsertWeaknessID(model.Weakness{ProjectID: pid, WebURL: "http://site.example.cn/", Type: "darklink", URL: "http://ext.example.cn/x"})
	if isDup {
		t.Fatal("同类型同 URL 不应新增")
	}
	// 标记与详情按 ID 路由
	if err := s.SetWeaknessMark(idDark, "confirmed"); err != nil {
		t.Fatalf("标记: %v", err)
	}
	w, err := s.GetWeakness(idDark)
	if err != nil || w.Type != "darklink" || w.Mark != "confirmed" {
		t.Fatalf("详情路由: %+v err=%v", w, err)
	}
	if w2, _ := s.GetWeakness(idWih); w2.Type != "wih" {
		t.Fatalf("wih 详情路由: %+v", w2)
	}
	// 「全部」列表：四类齐收，type 别名正确
	items, total, err := s.ListWeaknessesPaged(pid, "", "", "", 50, 0)
	if err != nil || total != 4 {
		t.Fatalf("全部列表: total=%d err=%v", total, err)
	}
	seen := map[string]bool{}
	for _, it := range items {
		seen[it["type"].(string)] = true
	}
	if len(seen) != 4 {
		t.Fatalf("应含四类: %v", seen)
	}
	// 单类型筛选
	if _, total, _ := s.ListWeaknessesPaged(pid, "", "wih", "", 50, 0); total != 1 {
		t.Fatalf("wih 筛选 total=%d", total)
	}
	// 未标记计数（typ 空=四类合计）
	if n := s.WeaknessUnmarkedCount(pid, ""); n != 3 { // darklink 已标记
		t.Fatalf("未标记合计 %d != 3", n)
	}
	// 删除按 ID 路由
	if err := s.DeleteWeakness(idBroken); err != nil {
		t.Fatalf("删除: %v", err)
	}
	if _, total, _ := s.ListWeaknessesPaged(pid, "", "", "", 50, 0); total != 3 {
		t.Fatalf("删除后 total=%d", total)
	}
	// 泄露类型路由（专属页）
	if _, _, err := s.UpsertWeaknessID(model.Weakness{ProjectID: pid, WebURL: "http://site.example.cn/", Type: "panleak", URL: "http://pan.example.cn/f"}); err != nil {
		t.Fatalf("panleak 入库: %v", err)
	}
	if _, total, _ := s.ListWeaknessesPaged(pid, "", "panleak", "", 50, 0); total != 1 {
		t.Fatal("panleak 筛选失败")
	}
	if _, total, _ := s.ListWeaknessesPaged(pid, "", "", "", 50, 0); total != 3 {
		t.Fatalf("全部口径不应含泄露类（brokenlink 已删应为 3）: %d", total)
	}
}

// 旧单表迁移：预置旧 schema 的 weaknesses 表（含 type 列与混合类型行），
// migrateWeaknessSplit 后按类型分发至分表、ID 进对应分段、旧表删除，且幂等
func TestMigrateWeaknessSplit(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 预置旧单表（旧 schema：含 type 列，不含分表时期列之外的东西）
	s.Exec(`CREATE TABLE weaknesses (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id INTEGER NOT NULL,
		task_id INTEGER NOT NULL DEFAULT 0,
		web_url TEXT DEFAULT '',
		page_url TEXT DEFAULT '',
		page_title TEXT DEFAULT '',
		type TEXT NOT NULL,
		url TEXT DEFAULT '',
		anchor TEXT DEFAULT '',
		status_code INTEGER DEFAULT 0,
		detail TEXT DEFAULT '',
		severity TEXT DEFAULT 'low',
		evidence TEXT DEFAULT '',
		context TEXT DEFAULT '',
		mark TEXT DEFAULT '',
		created_at DATETIME NOT NULL,
		UNIQUE(project_id, web_url, type, url)
	)`)
	const pid int64 = 7
	rows := [][2]string{{"darklink", "http://a.example.cn/"}, {"brokenlink", "http://b.example.cn/"}, {"wih", "http://c.example.cn/"}}
	for i, r := range rows {
		s.Exec(`INSERT INTO weaknesses(project_id,task_id,web_url,type,url,anchor,severity,created_at) VALUES(?,?,?,?,?,?,?,datetime('now'))`,
			pid, 1, "http://t.example.cn/", r[0], r[1], "锚", "low")
		_ = i
	}
	s.migrateWeaknessSplit()
	s.migrateWeaknessSplit() // 幂等

	for _, r := range rows {
		if s.tableExists("weaknesses") {
			t.Fatal("旧单表应已删除")
		}
		_ = r
	}
	// 分布与 ID 分段
	items, total, err := s.ListWeaknessesPaged(pid, "", "", "", 50, 0)
	if err != nil || total != 3 {
		t.Fatalf("迁移后 total=%d err=%v", total, err)
	}
	for _, it := range items {
		typ := it["type"].(string)
		id := it["id"].(int64)
		if weaknessTypeOfID(id) != typ {
			t.Fatalf("ID %d 未落 %s 分段", id, typ)
		}
	}
	// 标记路由（迁移后行为一致）
	var wihID int64
	for _, it := range items {
		if it["type"].(string) == "wih" {
			switch v := it["id"].(type) {
			case int64:
				wihID = v
			case int:
				wihID = int64(v)
			}
		}
	}
	if err := s.SetWeaknessMark(wihID, "confirmed"); err != nil {
		t.Fatalf("迁移后标记: %v", err)
	}
}
