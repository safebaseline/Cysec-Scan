package weakness

import (
	"math/rand"
	"strings"
	"testing"
)

// 差分等价测试：优化后的 matchSensWords 与"优化前参考实现"（逐词 Index+ToLower）
// 在随机文本/词表上命中集合必须完全一致——保证 CPU 优化不改变任何检测结论
func TestMatchSensWordsEquivalence(t *testing.T) {
	ref := func(text string, words []string) map[string]bool { // 优化前算法（语义参考）
		got := map[string]bool{}
		low := strings.ToLower(text)
		for _, kw := range words {
			if kw == "" {
				continue
			}
			if strings.Index(low, strings.ToLower(kw)) >= 0 {
				got[kw] = true
			}
		}
		return got
	}
	alphabet := []string{"赌博", "博彩", "彩票", "AV ", "Deny", "deny", "黑客", "高校", "News", "news", "公告", "av", "澳门", "normal", "页", "面", "内", "容"}
	rng := rand.New(rand.NewSource(42))
	for round := 0; round < 300; round++ {
		// 随机词表（4-12 词，含重复/空串）
		words := []string{}
		for i := 0; i < 4+rng.Intn(9); i++ {
			if rng.Intn(8) == 0 {
				words = append(words, "")
				continue
			}
			words = append(words, alphabet[rng.Intn(len(alphabet))])
		}
		// 随机文本（5-60 段拼接）
		var sb strings.Builder
		for i := 0; i < 5+rng.Intn(56); i++ {
			sb.WriteString(alphabet[rng.Intn(len(alphabet))])
			if rng.Intn(3) == 0 {
				sb.WriteString(" ")
			}
		}
		text := sb.String()

		want := ref(text, words)
		got := map[string]bool{}
		for _, h := range matchSensWords(text, words) {
			got[h.word] = true
		}
		if len(got) != len(want) {
			t.Fatalf("round %d 命中数不一致 want=%v got=%v\ntext=%q\nwords=%v", round, want, got, text, words)
		}
		for w := range want {
			if !got[w] {
				t.Fatalf("round %d 缺少命中 %q want=%v\ntext=%q\nwords=%v", round, w, want, text, words)
			}
		}
	}
}
