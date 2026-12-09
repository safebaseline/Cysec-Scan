// Package charset 响应体编码规范化：GBK/GB18030 等中文页面按 UTF-8 解析会出现
// "锟斤拷/????"式乱码入库。非合法 UTF-8 时尝试 GBK 系解码，仍失败则剔除非法字节。
// 供 Web 探测（restrictedDoer）与弱点爬虫（colly）共用同一口径。
package charset

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// FixMojibake 修复「UTF-8 被按 Windows-1252 双重编码」的文本（测绘引擎偶发）：
// 形如 "ä¸‡ä¸šå‚¨èƒ½" 实为 "万业储能" 的 UTF-8 字节被误当 CP1252 解码后再编成 UTF-8。
// 判定：原串不含 CJK → 按 CP1252 逆向取回原始字节 → 是合法 UTF-8 且解码出 CJK → 采纳。
// ASCII 子集双向恒等，正常拉丁文本不受影响；不满足条件原样返回
func FixMojibake(s string) string {
	rs := []rune(s)
	if len(rs) == 0 || containsCJK(s) {
		return s
	}
	// U+FFFD 个数上限：CP1252 未定义槽位候选 DFS 为 5^k，标题场景 k 极小（通常 ≤2）
	und := 0
	for _, r := range rs {
		if r == utf8.RuneError {
			und++
		}
	}
	if und > 3 {
		return s
	}
	if b, ok := cp1252Roundtrip(rs, 0, nil); ok && utf8.Valid(b) {
		if back := string(b); containsCJK(back) {
			return back
		}
	}
	return s
}

// cp1252Undefined CP1252 未定义槽位：这些字节被按 CP1252 解码时会产生 U+FFFD，
// 逆向修复时按候选逐一尝试（取使整体为合法 UTF-8 的组合）。
// 排序按 CJK UTF-8 续字节出现频率：0x8F 最高频（台=E5 8F B0 / 变=E5 8F 98 一族）
var cp1252Undefined = []byte{0x8F, 0x90, 0x81, 0x8D, 0x9D}

// cp1252Roundtrip 逐字符逆向回 CP1252 字节（DFS 回溯）
func cp1252Roundtrip(rs []rune, i int, acc []byte) ([]byte, bool) {
	if i == len(rs) {
		return acc, true
	}
	r := rs[i]
	if r == utf8.RuneError {
		for _, c := range cp1252Undefined {
			out, ok := cp1252Roundtrip(rs, i+1, append(acc, c))
			if ok && utf8.Valid(out) {
				return out, true
			}
		}
		return nil, false
	}
	enc, err := charmap.Windows1252.NewEncoder().Bytes([]byte(string(r)))
	if err != nil || len(enc) != 1 {
		return nil, false
	}
	return cp1252Roundtrip(rs, i+1, append(acc, enc[0]))
}

// containsCJK 是否含中日韩统一表意文字（0x4E00-0x9FFF）
func containsCJK(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// Normalize 按响应 Content-Type 与字节内容归一为合法 UTF-8
func Normalize(body []byte, contentType string) []byte {
	if utf8.Valid(body) {
		return body
	}
	// 判定顺序（三类输入的可靠区分信号，与字符集声明方式无关——header 与 meta-only 声明同等对待）：
	//  1) 真 GBK 页：GB18030 解码结果不含替换符 U+FFFD（GBK/GB18030 对自身内容全量可解码）
	//  2) "声明 GBK 实发 UTF-8"的错配页：UTF-8 字节按 GB 解码，中英混排必然错位产生 U+FFFD；
	//     此类内容绝大部分是合法 UTF-8，按坏字节剔除即可
	//  3) 其余（非 UTF-8 且 GB 解码不可用的罕见编码）：坏字节剔除兜底
	if out, ok := tryGBDecode(body); ok && !strings.Contains(out, "\uFFFD") {
		return []byte(out) // 真 GBK 内容：整页正确解码
	}
	// GB 解码不可用或解码出替换符（错配页特征）：内容绝大部分为合法 UTF-8 时按坏字节剔除
	if utf8ValidCoverage(body) >= 0.9 {
		return bytes.ToValidUTF8(body, []byte("?"))
	}
	if out, ok := tryGBDecode(body); ok {
		return []byte(out) // 无声明且覆盖率低：GB 系兜底（可能含替换符，仍优于直接剔除）
	}
	return bytes.ToValidUTF8(body, []byte("?"))
}

// tryGBDecode 按 GB18030/GBK 优先级解码，成功返回解码文本
func tryGBDecode(body []byte) (string, bool) {
	for _, enc := range []encoding.Encoding{simplifiedchinese.GB18030, simplifiedchinese.GBK} {
		if out, err := enc.NewDecoder().Bytes(body); err == nil && utf8.Valid(out) {
			return string(out), true
		}
	}
	return "", false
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
