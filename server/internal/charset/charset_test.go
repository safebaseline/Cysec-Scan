package charset

import (
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 真 GBK 页面：声明与字节一致，按 GB18030 正确解码为中文
func TestNormalizeRealGBK(t *testing.T) {
	gbk, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("<html><title>四川科技原型中心</title>中文正文内容较多的一段文字用于测试</html>"))
	if err != nil {
		t.Fatal(err)
	}
	out := Normalize(gbk, "text/html; charset=gbk")
	if !strings.Contains(string(out), "四川科技原型中心") {
		t.Fatalf("真 GBK 页应正确解码: %q", out)
	}
}

// 声明 GBK 实发 UTF-8（错配站点）：内容绝大部分是合法 UTF-8，仅剔除坏字节，不整页转码
func TestNormalizeDeclaredGBKButUTF8(t *testing.T) {
	utf8Body := []byte("<html><title>物质科学原位中心 &#8211; 上海交通大学</title><body>中文正文内容较长，构成绝大部分合法 UTF-8 字节的一段文本，用于抬高合法字节覆盖率。</body></html>")
	// 混入两个坏字节（截断的多字节序列）
	bad := append(append([]byte{}, utf8Body[:40]...), 0xE6, 0xB4)
	bad = append(bad, utf8Body[40:]...)
	out := Normalize(bad, "text/html; charset=gbk")
	if !strings.Contains(string(out), "物质科学原位中心") {
		t.Fatalf("声明 GBK 实发 UTF-8 应按 UTF-8 剔坏字节处理: %q", out)
	}
	if strings.Contains(string(out), "鐗") || strings.Contains(string(out), "涓") {
		t.Fatalf("不应出现 GBK 解码 UTF-8 的乱码特征: %q", out)
	}
}

// ASCII 为主的真 GBK 页（仅 meta 声明字符集）：覆盖率 0.9x 但低于 0.98 声明阈值，
// 仍按 GB 解码保住中文字符（防覆盖率启发式误伤）
func TestNormalizeAsciiDominantGBKMetaOnly(t *testing.T) {
	gbkCN, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("公告通知"))
	if err != nil {
		t.Fatal(err)
	}
	// 95% ASCII + 少量 GBK 中文，仅在 meta 声明 gb2312
	body := append([]byte("<html><head><meta charset=\"gb2312\"><title>"), gbkCN...)
	body = append(body, []byte("</title></head><body>"+strings.Repeat("plain english paragraph content. ", 200)+"</body></html>")...)
	out := Normalize(body, "text/html")
	if !strings.Contains(string(out), "公告通知") {
		t.Fatalf("ASCII 为主的 GBK 页应正确解码中文: %q", string(out[:80]))
	}
}

// 声明 GBK 实发 UTF-8（错配，meta 声明）：覆盖率 ≈1（仅个别坏字节），按 UTF-8 剔坏字节
func TestNormalizeDeclaredGBKButUTF8Meta(t *testing.T) {
	utf8Body := []byte("<html><head><meta charset=\"gbk\"></head><body>物质科学原位中心 上海交通大学，中文正文内容较长，构成绝大部分合法 UTF-8 字节的一段文本，用于抬高合法字节覆盖率。</body></html>")
	bad := append(append([]byte{}, utf8Body...), 0xE6, 0xB4) // 坏字节置于末尾，不破坏断言短语
	out := Normalize(bad, "text/html")
	if !strings.Contains(string(out), "物质科学原位中心") {
		t.Fatalf("错配页应按 UTF-8 处理: %q", string(out[:80]))
	}
	if strings.Contains(string(out), "鐗") || strings.Contains(string(out), "涓") {
		t.Fatalf("不应出现 GBK 解码乱码: %q", string(out[:80]))
	}
}

// 覆盖率统计：合法 UTF-8 占比
func TestUtf8ValidCoverage(t *testing.T) {
	if c := utf8ValidCoverage([]byte("全英文 ascii text")); c != 1 {
		t.Fatalf("ascii 应全覆盖: %v", c)
	}
	gbk, _ := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("这是一段足够长的中文文本用来验证覆盖率统计，真GBK内容按UTF-8解码应当处处断链，覆盖率显著低于阈值才是正确行为。"))
	if c := utf8ValidCoverage(gbk); c >= 0.9 {
		t.Fatalf("真 GBK 覆盖率应低于 0.9: %v", c)
	}
	mostlyUTF8 := append(append([]byte{}, []byte("很长的合法UTF-8文本内容")...), 0xFF)
	if c := utf8ValidCoverage(mostlyUTF8); c < 0.9 {
		t.Fatalf("带个别坏字节的 UTF-8 覆盖率应 ≥ 0.9: %v", c)
	}
}
