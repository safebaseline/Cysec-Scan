package store

import "strings"

// CanonicalURL 根路径缺斜杠归一（https://host → https://host/）。
// RFC 3986 中空路径等价于 "/"，两种写法指同一资源；而资产唯一键按字符串精确比对，
// 不归一会使同一站点以两条记录并存（如 https://ga.shsmu.edu.cn 与 https://ga.shsmu.edu.cn/）。
// 非 http(s) 形态、已带路径/查询/锚点的 URL 原样返回（不做其他改写）。
func CanonicalURL(u string) string {
	s := strings.TrimSpace(u)
	if s == "" {
		return s
	}
	i := strings.Index(s, "://")
	if i <= 0 {
		return s // 非绝对 URL（裸 host 等合成中间态）原样返回
	}
	rest := s[i+3:]
	if rest == "" {
		return s
	}
	if strings.ContainsAny(rest, "/?#") {
		return s // 已有根斜杠/路径/查询/锚点
	}
	return s + "/" // scheme://host[:port] → 补根斜杠
}
