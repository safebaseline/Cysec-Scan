package mapper

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestTruncateStrRuneSafe 截断必须落在 UTF-8 边界：多字节中文被字节级硬切会产生
// 非法序列，MySQL 严格模式写入报 Error 1366（Incorrect string value）
func TestTruncateStrRuneSafe(t *testing.T) {
	// 构造 999 个 ASCII + 中文（3 字节/字）：任何紧贴边界的中文都可能被切断
	base := strings.Repeat("a", 999)
	for extra := 1; extra <= 3; extra++ {
		s := base + strings.Repeat("中", extra) + "尾部"
		got := truncateStr(s, 1000)
		if !utf8.ValidString(got) {
			t.Fatalf("extra=%d 截断结果含非法 UTF-8: %q", extra, got[len(got)-6:])
		}
		if len(got) < 997 || len(got) > 1000 {
			t.Fatalf("extra=%d 截断长度异常: %d", extra, len(got))
		}
	}
	// 短串原样；ASCII 不受影响
	if got := truncateStr("hello", 10); got != "hello" {
		t.Fatalf("短串应原样: %q", got)
	}
	if got := truncateStr(strings.Repeat("a", 1005), 1000); len(got) != 1000 {
		t.Fatalf("ASCII 截断长度应恰为 1000: %d", len(got))
	}
}
