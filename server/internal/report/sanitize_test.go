package report

import (
	"strings"
	"testing"
)

// TestSanitizeXMLText 非法 XML 字符剥离：扫描产物（Banner/响应体）常携带控制字节
func TestSanitizeXMLText(t *testing.T) {
	cases := []struct{ in, want string }{
		{"正常文本", "正常文本"},
		{"a\x00b\x08c", "abc"},                  // NUL/退格剥离
		{"line1\nline2\ttab\rcr", "line1\nline2\ttab\rcr"}, // \n \t \r 保留
		{"\x1f中\x7f文", "中文"},                   // DEL/C1 剥离
		{"", ""},
	}
	for _, c := range cases {
		if got := sanitizeXMLText(c.in); got != c.want {
			t.Errorf("sanitizeXMLText(%q)=%q want %q", c.in, got, c.want)
		}
	}
	// 端口 Banner 实战形态：NUL + ANSI 控制序列混排
	banner := "HTTP/1.1 200 OK\x00\r\nServer: nginx\x08\x1b[31m"
	if got := sanitizeXMLText(banner); strings.ContainsAny(got, "\x00\x08\x1b") {
		t.Fatalf("Banner 净化残留控制字符: %q", got)
	}
}
