// Package charset 响应体编码规范化：GBK/GB18030 等中文页面按 UTF-8 解析会出现
// "锟斤拷/????"式乱码入库。非合法 UTF-8 时尝试 GBK 系解码，仍失败则剔除非法字节。
// 供 Web 探测（restrictedDoer）与弱点爬虫（colly）共用同一口径。
package charset

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// Normalize 按响应 Content-Type 与字节内容归一为合法 UTF-8
func Normalize(body []byte, contentType string) []byte {
	if utf8.Valid(body) {
		return body
	}
	// 内容绝大部分是合法 UTF-8（仅个别坏字节）→ 按坏字节剔除处理：
	// 常见于"声明 GBK 实发 UTF-8"的错配站点（响应头/meta 声明与实际编码不符），
	// 若按声明字符集整页解码会把全部中文变成乱码（GBK 解码 UTF-8 字节的典型症状）
	if utf8ValidCoverage(body) >= 0.9 {
		return bytes.ToValidUTF8(body, []byte("?"))
	}
	encs := []encoding.Encoding{simplifiedchinese.GBK, simplifiedchinese.GB18030}
	if ct := strings.ToLower(contentType); strings.Contains(ct, "gb2312") || strings.Contains(ct, "gbk") {
		encs = []encoding.Encoding{simplifiedchinese.GB18030, simplifiedchinese.GBK}
	}
	for _, enc := range encs {
		if out, err := enc.NewDecoder().Bytes(body); err == nil && utf8.Valid(out) {
			return out
		}
	}
	return bytes.ToValidUTF8(body, []byte("?"))
}

// utf8ValidCoverage 统计字节流中属于合法 UTF-8 序列的字节占比：
// 真 GBK 中文页按 UTF-8 严格解码几乎处处断链（占比通常远低于一半），
// 而带个别坏字节的 UTF-8 页占比接近 1，以此区分两种情形
func utf8ValidCoverage(b []byte) float64 {
	if len(b) == 0 {
		return 1
	}
	valid := 0
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			i++ // 非法字节
			continue
		}
		valid += size
		i += size
	}
	return float64(valid) / float64(len(b))
}
