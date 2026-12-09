package weakness

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// 构造最小 xlsx（zip: sharedStrings + 工作表，含 <t>/<v> 节点）
func buildXlsx(t *testing.T, shared, sheet string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := map[string]string{
		"xl/sharedStrings.xml":       shared,
		"xl/worksheets/sheet1.xml":   sheet,
		"xl/theme/theme1.xml":        "<theme/>", // 干扰项：应被忽略
	}
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	return buf.Bytes()
}

// 构造最小 docx（zip: word/document.xml 的 <w:t> 文本）
func buildDocx(t *testing.T, document string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("word/document.xml")
	w.Write([]byte(document))
	zw.Close()
	return buf.Bytes()
}

// xlsx 结构化解析：sharedStrings 与工作表文本节点中的手机号/身份证/邮箱被检出（各≥阈值）
func TestHuntDocPIIXlsx(t *testing.T) {
	ids := validIDSamples(t, 5)
	shared := `<sst><si><t>13812345678</t></si><si><t>13812345679</t></si><si><t>13812345670</t></si><si><t>13812345671</t></si><si><t>` +
		strings.Join(ids, `</t></si><si><t>`) + `</t></si></sst>`
	sheet := `<worksheet><sheetData><row><c r="A1" t="s"><v>1</v></c></row><row><c r="B2"><v>a1@e.cn</v></c></row><row><c r="B3"><v>a2@e.cn</v></c></row><row><c r="B4"><v>a3@e.cn</v></c></row><row><c r="B5"><v>a4@e.cn</v></c></row></sheetData></worksheet>`
	pr := HuntDocPII(buildXlsx(t, shared, sheet), "xlsx")
	if len(pr.Phone) != 4 {
		t.Fatalf("手机号 %d != 4: %+v", len(pr.Phone), pr.Phone)
	}
	if len(pr.IDCard) != len(ids) {
		t.Fatalf("身份证 %d != %d: %+v", len(pr.IDCard), len(ids), pr.IDCard)
	}
	if len(pr.Email) != 4 {
		t.Fatalf("邮箱 %d != 4: %+v", len(pr.Email), pr.Email)
	}
}

// docx 正文文本节点解析（各≥阈值）
func TestHuntDocPIIDocx(t *testing.T) {
	ids := validIDSamples(t, 4)
	doc := `<w:document><w:body><w:p><w:r><w:t>13998887771 13998887772 13998887773 13998887774</w:t></w:r><w:r><w:t>` +
		strings.Join(ids, " ") + `</w:t></w:r><w:r><w:t>b1@e.cn b2@e.cn b3@e.cn b4@e.cn</w:t></w:r></w:body></w:document>`
	pr := HuntDocPII(buildDocx(t, doc), "docx")
	if len(pr.IDCard) != 4 || len(pr.Phone) != 4 || len(pr.Email) != 4 {
		t.Fatalf("docx 检出: %+v", pr)
	}
}

// 原始字节扫描（xls/doc/pdf 兜底路径）：可打印 ASCII 中的命中
func TestHuntDocPIIRawScan(t *testing.T) {
	raw := "学号 姓名 电话\n1 张三 13712345678\n2 李四 13712345679\n" +
		"3 王五 13712345670\n4 赵六 13712345671\nmail: a123@example.cn b456@example.cn c789@example.cn d012@example.cn"
	pr := HuntDocPII([]byte(raw), "pdf")
	if len(pr.Phone) < 4 {
		t.Fatalf("原始扫描手机号: %+v", pr.Phone)
	}
	if len(pr.Email) < 4 {
		t.Fatalf("原始扫描邮箱: %+v", pr.Email)
	}
}

// 阈值抑制（WSPIH 同语义）：每类不足 4 条不报
func TestHuntDocPIIThreshold(t *testing.T) {
	raw := "13712345678 13712345679 13712345670 a1@e.cn b2@e.cn"
	if pr := HuntDocPII([]byte(raw), "doc"); len(pr.Phone) != 0 || len(pr.Email) != 0 {
		t.Fatalf("低于阈值不应报: %+v", pr)
	}
}

// 边界与合法性：长数字串中的片段不算、+86 前缀归一检出、身份证前缀不误报为手机号
func TestHuntDocPIIValidity(t *testing.T) {
	id := validIDSamples(t, 4) // 首个作为"身份证前缀撞手机号"样本
	raw := "order:1234567890123456 tel:+8613712345678 " + id[0] + " " +
		"13612345671 13512345672 13412345673 13312345674"
	pr := HuntDocPII([]byte(raw), "xls")
	joined := strings.Join(pr.Phone, ",")
	if strings.Contains(joined, "23456789012") {
		t.Fatalf("长数字片段误报: %s", joined)
	}
	if !strings.Contains(joined, "13712345678") {
		t.Fatalf("+86 号码未归一检出: %s", joined)
	}
	if id := id[0]; strings.Contains(joined, id[:11]) {
		t.Fatalf("身份证前缀被误报为手机号: %s（身份证 %s）", joined, id)
	}
	if len(pr.Phone) != 5 { // +86 归一 1 + 常规 4，身份证前缀 1 条被滤
		t.Fatalf("手机号应 5 条: %s", joined)
	}
	// 校验位错误的身份证不报
	bad := "11010119900307" + "891"
	if validIDCard(bad) {
		t.Fatal("错误校验位应被拒绝")
	}
}

// 脱敏展示
func TestMaskPII(t *testing.T) {
	if m := MaskPII("phone", "13812345678"); m != "138****5678" {
		t.Fatalf("手机脱敏: %s", m)
	}
	id := validIDSamples(t, 1)[0]
	if m := MaskPII("idcard", id); m != id[:6]+"********"+id[14:] {
		t.Fatalf("身份证脱敏: %s", m)
	}
	if m := MaskPII("email", "zhangsan@qq.com"); m != "zh***@qq.com" {
		t.Fatalf("邮箱脱敏: %s", m)
	}
}

// DocExt 文档扩展判定
func TestDocExt(t *testing.T) {
	cases := map[string]string{
		"https://a.cn/b.xlsx":          "xlsx",
		"https://a.cn/b.XLS?q=1":       "xls",
		"http://a.cn/files/名单.docx":   "docx",
		"https://a.cn/b.pdf#page=2":    "pdf",
		"https://a.cn/":                "",
		"https://a.cn/a.js":            "",
		"https://a.cn/noext":           "",
	}
	for u, want := range cases {
		if got := DocExt(u); got != want {
			t.Errorf("DocExt(%q)=%q want %q", u, got, want)
		}
	}
}

// validIDSamples 生成 n 个校验位正确的 18 位身份证（日期段合法、顺序码递增）
func validIDSamples(t *testing.T, n int) []string {
	t.Helper()
	out := make([]string, 0, n)
	seq := 100
	for len(out) < n {
		base := "11010119900307" + pad3(seq)
		seq++
		if id := base + string(checkDigit(base)); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func checkDigit(base17 string) byte {
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(base17[i]-'0') * idWeights[i]
	}
	return byte("10X98765432"[sum%11])
}

func pad3(n int) string {
	s := "000"
	if n < 10 {
		return s[:2] + string(rune('0'+n))
	}
	if n < 100 {
		return s[:1] + string(rune('0'+n/10)) + string(rune('0'+n%10))
	}
	return string(rune('0'+n/100)) + string(rune('0'+n/10%10)) + string(rune('0'+n%10))
}
