// 网盘泄露检测（盘他 panothers.com 聚合搜索）：检索百度网盘/蓝奏云/阿里云盘/夸克/天翼/迅雷
// 六大网盘的公开分享资源（公开接口无需 Key），用于发现企业敏感数据经网盘公开分享的泄露面。
// 出站为固定公网地址，请求前做 SSRF 边界校验（仅 http(s) 且拒绝私网/环回 host）。
package mapper

import (
	"encoding/json"
	"net"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// panLocation 展示时区：与平台口径一致（中国标准时间 UTC+8）
var panLocation = time.FixedZone("CST", 8*3600)

const (
	defaultPanURL = "https://www.panothers.com/api/search"
	panSite       = "https://www.panothers.com"
)

// panBaseURL 检索端点（包级变量便于测试注入 httptest；线上恒为 defaultPanURL）
var panBaseURL = defaultPanURL

// panSkipGuard 测试注入内网地址时跳过 SSRF 边界校验（仅 PanBaseURLForTest 置位）
var panSkipGuard bool

// PanBaseURLForTest 测试专用：注入检索端点并跳过 SSRF 守卫（httptest 为 127.0.0.1），
// 返回旧端点便于 defer 恢复；恢复默认地址时守卫随之恢复
func PanBaseURLForTest(u string) string {
	old := panBaseURL
	panBaseURL = u
	panSkipGuard = u != defaultPanURL
	return old
}

// 网盘编码 → 名称（响应 server 字段为 "1"-"6"）
var panServerNames = map[string]string{
	"1": "百度网盘", "2": "蓝奏云盘", "3": "阿里云盘",
	"4": "夸克网盘", "5": "天翼网盘", "6": "迅雷网盘",
}

// 类型编码 → 名称（响应 category 字段为 "1"-"8"；dir=1 时为文件夹）
var panCategoryNames = map[string]string{
	"1": "视频", "2": "音频", "3": "图片", "4": "文档",
	"5": "软件", "6": "压缩包", "7": "种子", "8": "文件夹",
}

// 查询参数枚举白名单（与盘他网页端一致）
var (
	panValidServer   = []string{"all", "baidu", "lanzou", "ali", "quark", "tianyi", "xunlei"}
	panValidCategory = []string{"all", "video", "audio", "software", "doc", "picture", "torrent", "package", "folder"}
	panValidTime     = []string{"all", "week", "month", "season", "year", "tyear"}
	panValidFilter   = []string{"exact", "fuzzy"}
	panValidSort     = []string{"auto", "asc", "desc"}
)

// PanSearchParams 网盘检索参数（Keyword 必填，其余可选，非法枚举值报错）
type PanSearchParams struct {
	Keyword  string
	Server   string
	Category string
	Time     string
	Filter   string
	Sort     string
	Page     int
}

// PanResource 网盘资源（json 直出前端预览）
type PanResource struct {
	Title     string   `json:"title"`
	Netdisk   string   `json:"netdisk"`
	Category  string   `json:"category"`
	IsFolder  bool     `json:"is_folder"`
	SizeBytes int64    `json:"size_bytes"`
	SizeHuman string   `json:"size"`
	ShareTime string   `json:"share_time"`
	Password  string   `json:"password"`
	DetailURL string   `json:"detail_url"`
	RealURL   string   `json:"real_url"` // 真实网盘分享地址（配置盘他账号后入库时解析；空=未解析）
	FileList  []string `json:"file_list"`
}

var panEmTag = regexp.MustCompile(`</?em>`)

// panClean 去除接口返回的高亮 <em> 标签并还原 HTML 实体
func panClean(s string) string {
	return strings.TrimSpace(html.UnescapeString(panEmTag.ReplaceAllString(s, "")))
}

// panHumanSize 字节数 → 人类可读
func panHumanSize(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.2fKB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.2fMB", float64(n)/1024/1024)
	}
	return fmt.Sprintf("%.2fGB", float64(n)/1024/1024/1024)
}

// panFmtTime unix 秒 → 本地时间字符串（解析失败返回空）
func panFmtTime(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).In(panLocation).Format("2006-01-02 15:04:05")
}

// panValidate 枚举白名单校验，非法值返回列明有效取值的错误
func panValidate(p PanSearchParams) error {
	kw := strings.TrimSpace(p.Keyword)
	if kw == "" {
		return fmt.Errorf("缺少 keyword（搜索关键词）")
	}
	if len(kw) > 200 {
		return fmt.Errorf("keyword 长度 %d 字符，不可超过 200", len(kw))
	}
	for _, chk := range []struct {
		name string
		val  string
		ok   []string
	}{
		{"server", p.Server, panValidServer},
		{"category", p.Category, panValidCategory},
		{"time", p.Time, panValidTime},
		{"filter", p.Filter, panValidFilter},
		{"sort", p.Sort, panValidSort},
	} {
		if !panIn(chk.val, chk.ok) {
			return fmt.Errorf("%s 取值无效: %s（有效值: %s）", chk.name, chk.val, strings.Join(chk.ok, " / "))
		}
	}
	return nil
}

func panIn(v string, list []string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// panDefaults 空可选项补默认值（与网页端一致）
func panDefaults(p PanSearchParams) PanSearchParams {
	p.Keyword = strings.TrimSpace(p.Keyword)
	for _, fill := range []struct {
		dst *string
		def string
	}{
		{&p.Server, "all"}, {&p.Category, "all"}, {&p.Time, "all"},
		{&p.Filter, "exact"}, {&p.Sort, "auto"},
	} {
		if strings.TrimSpace(*fill.dst) == "" {
			*fill.dst = fill.def
		} else {
			*fill.dst = strings.ToLower(strings.TrimSpace(*fill.dst))
		}
	}
	if p.Page <= 0 {
		p.Page = 1
	}
	return p
}

// panSearch 内部检索实现（baseURL 可注入测试），每页固定 10 条。
// 精确搜索无结果时自动降级模糊搜索重试一次（与盘他网页端一致），fallback 返回提示文案。
func panSearch(baseURL string, p PanSearchParams) (items []PanResource, total int, page int, fallback string, err error) {
	p = panDefaults(p)
	if err = panValidate(p); err != nil {
		return nil, 0, 0, "", err
	}
	fetch := func(filter string) (int, int, []map[string]any, error) {
		q := url.Values{
			"server": {p.Server}, "time": {p.Time}, "category": {p.Category},
			"filter": {filter}, "sort": {p.Sort}, "keyword": {p.Keyword},
			"page": {strconv.Itoa(p.Page)},
		}
		body, err := httpGet(baseURL + "?" + q.Encode())
		if err != nil {
			return 0, 0, nil, err
		}
		var resp struct {
			Code    jsonCode        `json:"code"` // 容错字符串/数字形态
			Message string          `json:"message"`
			Total   int             `json:"total"`
			Page    int             `json:"page"`
			Data    []map[string]any `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return 0, 0, nil, fmt.Errorf("响应解析失败: %v", err)
		}
		if resp.Code != "" && resp.Code != "0" {
			return 0, 0, nil, fmt.Errorf("盘他 API(%s): %s", resp.Code, resp.Message)
		}
		return resp.Total, resp.Page, resp.Data, nil
	}
	t, pg, data, err := fetch(p.Filter)
	if err != nil {
		return nil, 0, 0, "", err
	}
	if len(data) == 0 && p.Filter == "exact" {
		// 网页端同款兜底：精确无结果 → 模糊重试一次
		if t2, pg2, data2, err2 := fetch("fuzzy"); err2 == nil && len(data2) > 0 {
			t, pg, data = t2, pg2, data2
			fallback = "精确搜索无结果，已自动切换为模糊搜索"
		}
	}
	items = []PanResource{}
	for _, d := range data {
		srv := firstStr(d["server"])
		cat := firstStr(d["category"])
		isFolder := firstStr(d["dir"]) == "1"
		catName := panCategoryNames[cat]
		if catName == "" {
			catName = cat
		}
		if isFolder {
			catName = "文件夹"
		}
		size := int64(firstInt(d["size"]))
		var files []string
		for _, line := range strings.Split(firstStr(d["list"]), "\n") {
			if c := panClean(line); c != "" {
				files = append(files, c)
				if len(files) >= 10 {
					break
				}
			}
		}
		items = append(items, PanResource{
			Title:     panClean(firstStr(d["title"])),
			Netdisk:   panMapName(panServerNames, srv),
			Category:  catName,
			IsFolder:  isFolder,
			SizeBytes: size,
			SizeHuman: panHumanSize(size),
			ShareTime: panFmtTime(int64(firstInt(d["stime"]))),
			Password:  panClean(firstStr(d["password"])),
			DetailURL: panSite + firstStr(d["link"]),
			FileList:  files,
		})
	}
	return items, t, pg, fallback, nil
}

func panMapName(m map[string]string, code string) string {
	if n, ok := m[code]; ok {
		return n
	}
	return code
}

// PanSearch 网盘泄露检索（盘他公开接口，无需 Key）：出站前做 SSRF 边界校验并限速
func PanSearch(p PanSearchParams) ([]PanResource, int, int, string, error) {
	if !panSkipGuard {
		if err := assertPublicHTTPURL(panBaseURL); err != nil {
			return nil, 0, 0, "", err
		}
	}
	throttle("panothers", 1000) // 公开接口礼貌限速：两次请求至少间隔 1s
	return panSearch(panBaseURL, p)
}

// assertPublicHTTPURL 服务端出站 SSRF 边界校验：仅 http(s)，拒绝 localhost/环回/私网/内网后缀 host
func assertPublicHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("非法 URL: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("仅允许 http/https，当前 scheme: %s", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !strings.Contains(host, ".") {
		return fmt.Errorf("非法 host: %q", host)
	}
	if host == "localhost" || host == "0.0.0.0" || host == "::1" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasPrefix(host, "127.") || strings.HasPrefix(host, "10.") || strings.HasPrefix(host, "192.168.") {
		return fmt.Errorf("拒绝内网/环回地址: %s", host)
	}
	// IP 形态主机全量私网/链路本地判定（覆盖 172.16/12、169.254/16 等）
	if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()) {
		return fmt.Errorf("拒绝内网/环回地址: %s", host)
	}
	return nil
}
