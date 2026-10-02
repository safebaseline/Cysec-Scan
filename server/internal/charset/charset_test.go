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
