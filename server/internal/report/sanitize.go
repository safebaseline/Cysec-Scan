// 报告文本净化：剥离 XML 1.0 / Office Open XML 不允许的控制字符。
// 扫描产物（Banner、HTTP 响应、0.zone 原文等）常携带 NUL/退格/C1 控制字节，
// 直写 Word/Excel 会让 Office 判定文件损坏拒绝打开。
package report

import "regexp"

// invalidXMLChars XML 1.0 合法字符范围之外的全部码点：
// C0 控制符（保留 \t \n \r）、DEL、C1 控制区、非字符码点、BOM 外的 U+FFFE/U+FFFF
var invalidXMLChars = regexp.MustCompile(
	`[\x{0}-\x{8}\x{B}\x{C}\x{E}-\x{1F}\x{7F}-\x{9F}\x{FFFE}\x{FFFF}]`)

// sanitizeXMLText 剥离字符串中的非法 XML 字符（Word/Excel 文本统一入口）
func sanitizeXMLText(s string) string {
	return invalidXMLChars.ReplaceAllString(s, "")
}
