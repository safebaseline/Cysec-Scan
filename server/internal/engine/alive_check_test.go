package engine

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"cysec/internal/config"
	"cysec/internal/model"
	"cysec/internal/store"
)

// 存活检测退库：不可达的 Web 资产自动删除（含 URL/指纹），存活的保留；
// 代理路径对 127.0.0.1 与直连等价（隔离实例无代理配置）
func TestAliveCheckRemovesDeadWebs(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := New(db, &config.Config{})

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("alive"))
	}))
	defer up.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close() // 立即关闭得到不可达地址

	if _, _, err := db.UpsertWeb(model.AssetWeb{ProjectID: 1, URL: up.URL, StatusCode: 200, Source: "test"}); err != nil {
		t.Fatal(err)
	}
	deadID, _, err := db.UpsertWeb(model.AssetWeb{ProjectID: 1, URL: deadURL, StatusCode: 200, Source: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertURL(model.AssetURL{ProjectID: 1, WebID: deadID, URL: deadURL, Source: "test"}); err != nil {
		t.Fatal(err)
	}

	e.runAliveCheck(&model.ScanTask{ProjectID: 1, Mode: "custom", TimeoutSec: 3})

	// 入库 URL 已做根斜杠归一（http://127.0.0.1:PORT → …/），断言用归一形式比较
	upCanon := store.CanonicalURL(up.URL)
	deadCanon := store.CanonicalURL(deadURL)
	webs := db.WebsOfProject(1)
	if len(webs) != 1 || webs[0].URL != upCanon {
		t.Fatalf("不可达 Web 应已退库，剩余: %v", webs)
	}
	// 变化记录：存活 add + 不可达 remove
	changes, err := db.ListChanges(1, 100)
	if err != nil {
		t.Fatal(err)
	}
	removeCnt := 0
	for _, c := range changes {
		if c["change"] == "remove" && c["asset"] == deadCanon {
			removeCnt++
		}
	}
	if removeCnt != 1 {
		t.Fatalf("不可达 Web 应有一条 remove 变化记录, got %d", removeCnt)
	}
}
