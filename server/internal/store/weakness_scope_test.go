package store

import (
	"testing"

	"cysec/internal/model"
)

// TestWeaknessScopeExcludesLeaks 「全部」口径隔离：codeleak/panleak 不出现在
// 弱点管理全部视图/清空/AI 全量研判中，仅在显式指定 type 时可见可操作
func TestWeaknessScopeExcludesLeaks(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const pid = int64(1)
	s.UpsertWeaknessBatch([]model.Weakness{
		{ProjectID: pid, Type: "darklink", WebURL: "https://a.com/", URL: "https://bad.example/"},
		{ProjectID: pid, Type: "codeleak", WebURL: "github.com", URL: "https://github.com/x/y"},
		{ProjectID: pid, Type: "panleak", WebURL: "百度网盘", URL: "https://pan.baidu.com/s/1"},
	})

	// 全部视图：仅弱点四类（此处 1 条 darklink）
	rows, total, err := s.ListWeaknessesPaged(pid, "", "", "", 50, 0)
	if err != nil || total != 1 || rows[0]["type"] != "darklink" {
		t.Fatalf("全部视图应仅含弱点类型: total=%d err=%v", total, err)
	}
	// 显式 type：泄露两类各自可见
	if _, n, _ := s.ListWeaknessesPaged(pid, "", "codeleak", "", 50, 0); n != 1 {
		t.Fatalf("codeleak 显式查询应可见: %d", n)
	}
	if _, n, _ := s.ListWeaknessesPaged(pid, "", "panleak", "", 50, 0); n != 1 {
		t.Fatalf("panleak 显式查询应可见: %d", n)
	}
	// AI 全量研判取数：不含泄露；泄露类型显式通道可见
	if rows, err := s.UnmarkedWeaknesses(pid, "", 100); err != nil || len(rows) != 1 {
		t.Fatalf("AI 全量研判取数应仅 1 条: %d err=%v", len(rows), err)
	}
	if rows, err := s.UnmarkedWeaknesses(pid, "codeleak", 100); err != nil || len(rows) != 1 {
		t.Fatalf("codeleak 按类型研判取数应 1 条: %d err=%v", len(rows), err)
	}
	// 清空「全部」：只清弱点类型，泄露记录保留
	if n, _ := s.ClearWeaknesses(pid, ""); n != 1 {
		t.Fatalf("清空应只删 1 条弱点: %d", n)
	}
	if _, n, _ := s.ListWeaknessesPaged(pid, "", "codeleak", "", 50, 0); n != 1 {
		t.Fatal("清空全部后 codeleak 应保留")
	}
	if _, n, _ := s.ListWeaknessesPaged(pid, "", "panleak", "", 50, 0); n != 1 {
		t.Fatal("清空全部后 panleak 应保留")
	}
	// 显式清空泄露仍可用
	if n, _ := s.ClearWeaknesses(pid, "codeleak"); n != 1 {
		t.Fatalf("显式清空 codeleak 应删 1 条: %d", n)
	}
}
