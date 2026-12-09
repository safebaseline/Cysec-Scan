package weakness

import (
	"strings"
	"testing"
)

// 敏感字命中：多词命中、每词一次、大小写不敏感、首字分桶不漏词
func TestMatchSensWords(t *testing.T) {
	words := []string{"赌博", "博彩", "AV ", "Deny", "黑客"}
	text := "正常页面内容包含 赌博 和 av 广告，以及 deny 与 黑客 字样；无相关违禁词表内容。"
	hits := matchSensWords(text, words)
	got := map[string]bool{}
	for _, h := range hits {
		got[h.word] = true
	}
	for _, w := range []string{"赌博", "AV ", "Deny", "黑客"} {
		if !got[w] {
			t.Errorf("应命中 %q: %v", w, hits)
		}
	}
	if got["博彩"] {
		t.Errorf("不应命中 博彩")
	}
	// 命中位置指向小写化文本中的首次出现
	for _, h := range hits {
		if h.at < 0 || h.at >= len(text) {
			t.Errorf("命中位置越界: %q at %d", h.word, h.at)
		}
	}
	// 空输入
	if matchSensWords("", words) != nil {
		t.Fatal("空文本不命中")
	}
	if matchSensWords("任意", nil) != nil {
		t.Fatal("空词表不命中")
	}
	// 词表缓存：不同词表同长度不串结果
	words2 := []string{"彩票", "套现", "发票", "刷单", "贷款"}
	h2 := matchSensWords("页面含 彩票 与 刷单", words2)
	if len(h2) != 2 {
		t.Fatalf("词表切换后应命中 2: %v", h2)
	}
}

// 暗链关键词：小写化缓存路径行为一致
func TestMatchDarkKeywordCache(t *testing.T) {
	st := Settings{DarkKeywords: []string{"Casino", "澳门"}}
	if kw := MatchDarkKeyword("visit CASINO now", st); kw != "Casino" {
		t.Fatalf("大小写不敏感命中: %q", kw)
	}
	if kw := MatchDarkKeyword("welcome 澳门威尼斯人", st); kw != "澳门" {
		t.Fatalf("中文命中: %q", kw)
	}
	if kw := MatchDarkKeyword("clean site", st); kw != "" {
		t.Fatalf("未命中应空串: %q", kw)
	}
	// 词表切换后旧缓存失效
	st.DarkKeywords = []string{"ticket"}
	if kw := MatchDarkKeyword("澳门站", st); kw != "" {
		t.Fatalf("切换词表后不应命中旧词: %q", kw)
	}
}

// BenchmarkSensWords 词表扫描（订阅词库规模）：优化前为 每词×整页 ToLower+Index
func BenchmarkSensWords(b *testing.B) {
	words := make([]string, 0, 2800)
	extra := []string{"反动", "暴恐", "色情", "贪腐", "涉枪", "补充"}
	for i := 0; len(words) < 2800; i++ {
		words = append(words, extra[i%len(extra)]+string(rune('A'+i%26))+strings.Repeat("词", 3))
	}
	words = append(words, "赌博")
	text := strings.Repeat("这是高校门户正常页面的正文内容，包含新闻、通知与公告栏目文字。", 400) // ~28KB
	text += "页面尾部出现一次赌博字样用于命中。"
	matchSensWords(text, words) // 预热构建分桶
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if len(matchSensWords(text, words)) != 1 {
			b.Fatal("应命中 1 词")
		}
	}
}
