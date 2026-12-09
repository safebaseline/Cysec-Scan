package charset

import "testing"

func TestFixMojibake(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ä¸‡ä¸šå‚¨èƒ½æ•°æ™ºåŒ–å¹³å�°", "万业储能数智化平台"},
		{"Normal ASCII Title", "Normal ASCII Title"},          // 正常英文：恒等
		{"Müller Straße", "Müller Straße"},                    // 正常拉丁文本：含 CP1252 可映射字符但逆解不出 CJK → 原样
		{"已正常中文", "已正常中文"},                        // 已含 CJK：原样
		{"", ""},
	}
	for _, c := range cases {
		if got := FixMojibake(c.in); got != c.want {
			t.Errorf("FixMojibake(%q)=%q want %q", c.in, got, c.want)
		}
	}
}
