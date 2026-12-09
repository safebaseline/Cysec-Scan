// 复刻 WSPIH（Website Sensitive Personal Information Hunter）核心能力：
// 站点爬取过程中收集文档文件链接（xls/xlsx/doc/docx/pdf），下载后解析其中的
// 个人敏感信息（手机号 / 身份证 / 邮箱），阈值抑制误报（每类命中不足 4 条不报，
// 与 WSPIH reduce_error_report 同语义）。
//   - xlsx / docx：Office Open XML（zip + XML），标准库解析（sharedStrings/工作表/文档正文）
//   - xls / doc / pdf：二进制格式做原始字节文本扫描（ASCII 数字/邮箱直接命中；
//     压缩内容的 PDF 可能漏检——文档级解析不引第三方依赖的取舍）
package weakness

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// 文档扩展名（与 WSPIH 的 EXCEL/WORD/PDF 扩展集一致）
var docExts = map[string]bool{"xls": true, "xlsx": true, "doc": true, "docx": true, "pdf": true}

// DocExt 返回链接的文档扩展名（非文档链接返回空串）
func DocExt(link string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return ""
	}
	p := strings.ToLower(u.Path)
	i := strings.LastIndexByte(p, '.')
	if i < 0 {
		return ""
	}
	ext := p[i+1:]
	if docExts[ext] {
		return ext
	}
	return ""
}

// PIIResult 文档内个人敏感信息命中（各类型已过阈值判定；不足阈值的类型为空）
type PIIResult struct {
	Phone  []string
	IDCard []string
	Email  []string
}

const (
	piiMinHits  = 4  // 每类最低命中数（低于视为误报噪声不报，WSPIH 同语义）
	piiMaxSamp  = 8  // 各类型证据采样上限
	piiMaxDocMB = 10 // 单文件解析上限（超出截断）
)

// 手机号：1[3-9] 开头 11 位，可带 +86/86 前缀（前后不得再邻数字——防订单号/时间戳误报）
var rePhone = regexp.MustCompile(`(?:\+?86)?1[3-9]\d{9}`)
// 18 位身份证：6 位地址码 + 19/20 世纪日期 + 3 位顺序码 + 校验位（日期段合法性由正则约束）
var reIDCard = regexp.MustCompile(`[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`)
// 邮箱：与 WSPIH 同式（宽松词字符域）
var reEmail = regexp.MustCompile(`[A-Za-z0-9_]+@(?:[A-Za-z0-9_]+\.)+[A-Za-z0-9_]+`)

// HuntDocPII 解析文档内容并提取个人敏感信息。ext 由 DocExt 判定；
// 返回结果已应用阈值（每类 ≥piiMinHits）与采样上限。
func HuntDocPII(body []byte, ext string) PIIResult {
	if len(body) > piiMaxDocMB<<20 {
		body = body[:piiMaxDocMB<<20]
	}
	texts := docTexts(body, ext)
	var phones, idcards, emails []string
	for _, t := range texts {
		phones = appendBounded(phones, rePhone, t, validPhone)
		idcards = appendBounded(idcards, reIDCard, t, validIDCard)
		emails = appendBounded(emails, reEmail, t, nil)
	}
	out := PIIResult{}
	if n := uniqTrim(filterIDPrefix(phones, idcards)); len(n) >= piiMinHits {
		out.Phone = sample(n)
	}
	if n := uniqTrim(idcards); len(n) >= piiMinHits {
		out.IDCard = sample(n)
	}
	if n := uniqTrim(emails); len(n) >= piiMinHits {
		out.Email = sample(n)
	}
	return out
}

// filterIDPrefix 手机号归一（剥 +86/86 前缀）并剔除与文中身份证前缀重合的"手机号"
//（身份证前 11 位恰为合法手机号形态且后邻字母 X 不拦；同文件已检出身份证时按前缀排除防重复误报）
func filterIDPrefix(phones, idcards []string) []string {
	out := phones[:0]
	for _, p := range phones {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "+86"), "86")
		dup := false
		for _, id := range idcards {
			if strings.HasPrefix(id, p) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, p)
		}
	}
	return out
}

// docTexts 提取文档的可检文本片段：xlsx/docx 走结构化解析，其余做原始字节扫描
func docTexts(body []byte, ext string) []string {
	switch ext {
	case "xlsx", "docx":
		if ts, ok := officeXMLTexts(body, ext); ok {
			return ts
		}
		// zip 解析失败（伪扩展名/损坏文件）退回原始扫描
	}
	return []string{scanPrintable(body)}
}

// officeXMLTexts Office Open XML：收集 sharedStrings/工作表（xlsx）或正文（docx）的
// 全部 <t>/<v> 文本节点（单元格字符串与数值都在其中）
func officeXMLTexts(body []byte, ext string) ([]string, bool) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, false
	}
	var texts []string
	for _, f := range zr.File {
		want := false
		switch ext {
		case "xlsx":
			want = strings.HasPrefix(f.Name, "xl/sharedStrings.xml") ||
				(strings.HasPrefix(f.Name, "xl/worksheets/") && strings.HasSuffix(f.Name, ".xml"))
		case "docx":
			want = f.Name == "word/document.xml"
		}
		if !want || f.UncompressedSize64 > 8<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		texts = append(texts, xmlTextNodes(rc)...)
		rc.Close()
	}
	return texts, true
}

// xmlTextNodes 流式收集 <t> 与 <v> 元素的字符数据（xlsx 的共享字符串/内联串/数值、
// docx 的正文文本 run 均覆盖）
func xmlTextNodes(r io.Reader) []string {
	dec := xml.NewDecoder(r)
	var texts []string
	var inTV bool
	for {
		tok, err := dec.Token()
		if err != nil {
			return texts
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "t" || t.Name.Local == "v" {
				inTV = true
			}
		case xml.CharData:
			if inTV && len(t) > 0 {
				texts = append(texts, string(t))
			}
		case xml.EndElement:
			if t.Name.Local == "t" || t.Name.Local == "v" {
				inTV = false
			}
		}
	}
}

// scanPrintable 原始字节中的可打印 ASCII 段（二进制格式的数字/邮箱以 ASCII 存在）
func scanPrintable(body []byte) string {
	var b strings.Builder
	b.Grow(min(len(body), 1<<20))
	for _, c := range body {
		if c >= 0x20 && c < 0x7F {
			b.WriteByte(c)
		} else {
			b.WriteByte(' ') // 非可打印折叠为空白，避免跨段拼接出伪命中
		}
	}
	return b.String()
}

// appendBounded 收集正则命中（前后不得再邻数字——订单号/时间戳等长数字串中截出的
// 子串不算），可选合法性校验
func appendBounded(out []string, re *regexp.Regexp, s string, validate func(string) bool) []string {
	for _, loc := range re.FindAllStringIndex(s, -1) {
		v := s[loc[0]:loc[1]]
		// 命中前后相邻数字则跳过（更大数字串的片段，如 15 位订单号中的 11 位）
		if loc[0] > 0 && isDigit(s[loc[0]-1]) {
			continue
		}
		if loc[1] < len(s) && isDigit(s[loc[1]]) {
			continue
		}
		if validate != nil && !validate(v) {
			continue
		}
		out = append(out, v)
		if len(out) >= 64 { // 单片段命中上限，防超大文本拖慢
			break
		}
	}
	return out
}

// validPhone 号段校验（第二位约束与主流号段对齐；+86 前缀剥离后 11 位）
func validPhone(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "+86"), "86")
	return len(s) == 11 && s[0] == '1' && s[1] >= '3' && s[1] <= '9'
}

// idCheckSum 身份证 GB 11643 校验位加权因子
var idWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

// validIDCard 18 位身份证校验位验证（比 WSPIH 的纯正则更严，进一步降误报）
func validIDCard(s string) bool {
	if len(s) != 18 {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		sum += int(s[i]-'0') * idWeights[i]
	}
	want := byte("10X98765432"[sum%11])
	last := s[17]
	return last == want || (last == 'x' && want == 'X')
}

// MaskPII 证据脱敏展示（138****5678 / 110101********1234 / ab***@qq.com）
func MaskPII(kind, v string) string {
	switch kind {
	case "phone":
		if len(v) >= 7 {
			return v[:3] + "****" + v[len(v)-4:]
		}
	case "idcard":
		if len(v) == 18 {
			return v[:6] + "********" + v[14:]
		}
	case "email":
		if i := strings.IndexByte(v, '@'); i > 0 {
			head := v[:i]
			if len(head) > 2 {
				head = head[:2] + "***"
			}
			return head + v[i:]
		}
	}
	return v
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func uniqTrim(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sample(in []string) []string {
	if len(in) > piiMaxSamp {
		return in[:piiMaxSamp]
	}
	return in
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
