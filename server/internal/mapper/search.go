// 通用搜索引擎组织维度采集（无需 API Key）：
// 作为空间测绘的补充通道——测绘引擎未配置或对国内机构收录少时，
// 仍能通过搜索引擎拿到公司官网等公开入口的域名与 URL。
// 结果与测绘记录同构（Record），由调用方统一走存活验证与入库过滤。
package mapper

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"cysec/internal/netproxy"
)

const (
	searchPageInterval = 1200 * time.Millisecond // 搜索页间隔（避免触发风控）
	searchTimeoutSec   = 15
	searchUA           = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

// searchBlocklist 通用第三方站点（与公司自有资产无关）：门户/百科/社区/招聘/企业信息
// 平台等——公司名搜索的高频噪音源，命中即丢弃。仅做后缀匹配（含全部子域）。
var searchBlocklist = []string{
	"bing.com", "microsoft.com", "duckduckgo.com", "baidu.com", "baidu.com.cn",
	"github.com", "gitee.com", "gitlab.com", "csdn.net", "juejin.cn", "cnblogs.com",
	"zhihu.com", "weibo.com", "weixin.qq.com", "qq.com", "bilibili.com", "douyin.com",
	"sina.com.cn", "sohu.com", "163.com", "ifeng.com", "xinhuanet.com", "people.com.cn",
	"tianyancha.com", "qcc.com", "qixin.com", "aiqicha.baidu.com",
	"zhipin.com", "liepin.com", "51job.com", "zhaopin.com", "lagou.com",
	"chsi.com.cn", "eol.cn",
	"taobao.com", "tmall.com", "jd.com", "alibaba.com", "1688.com", "alipay.com",
	"huawei.com", "aliyun.com", "cloud.tencent.com", "volcengine.com",
	"wikipedia.org", "wikimedia.org", "youtube.com", "facebook.com", "x.com", "twitter.com",
	"apple.com", "google.com", "amazon.com", "microsofttranslator.com",
}

// SearchOrgCollect 按公司名称经通用搜索引擎采集资产（Bing 优先，DuckDuckGo 兜底）。
// 返回记录与各引擎错误；无 Key 依赖，引擎地址固定（www.bing.com / html.duckduckgo.com）。
func SearchOrgCollect(org string) ([]Record, map[string]string) {
	errs := map[string]string{}
	var recs []Record
	if r, err := bingSearchOrg(org); len(r) > 0 {
		recs = append(recs, r...)
	} else if err != nil {
		errs["bing"] = err.Error()
	}
	if len(recs) == 0 {
		if r, err := ddgSearchOrg(org); len(r) > 0 {
			recs = append(recs, r...)
		} else if err != nil {
			errs["duckduckgo"] = err.Error()
		}
	}
	return collapseToSiteRoot(dedupeRecords(recs)), errs
}

// collapseToSiteRoot 同一站点的多条搜索结果归并为站点根一条：
// Web 资产以站点为粒度（asset_web 按 URL 去重），页面级路径（如 /main.htm、/387/list.htm）
// 不单独入库；站点标题取原始路径最短（最接近主页）的一条，端口保留在根 URL 中。
func collapseToSiteRoot(recs []Record) []Record {
	type agg struct {
		title, provider string
		bestLen         int
	}
	var order []string
	m := map[string]*agg{}
	for _, r := range recs {
		root := siteRoot(r.URL)
		if root == "" {
			root = r.URL
		}
		pathLen := len(urlPath(r.URL))
		a, ok := m[root]
		if !ok {
			m[root] = &agg{title: r.Title, provider: r.Provider, bestLen: pathLen}
			order = append(order, root)
			continue
		}
		if r.Title != "" && (a.title == "" || pathLen < a.bestLen) {
			a.title, a.bestLen = r.Title, pathLen
		}
	}
	out := make([]Record, 0, len(order))
	for _, root := range order {
		a := m[root]
		u, _ := url.Parse(root)
		host := ""
		if u != nil {
			host = u.Hostname()
		}
		out = append(out, Record{Provider: a.provider, Domain: host, URL: root, Title: a.title})
	}
	return out
}

// siteRoot URL 归一化到站点根（scheme://host[:port]/）；解析失败返回空串
func siteRoot(link string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + "/"
}

// urlPath 原始 URL 的路径长度（主页判定参考：越短越接近站点入口）
func urlPath(link string) string {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return "/"
	}
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

// bingSearchOrg Bing 网页搜索前 3 页（国内直连可达，代理亦可）。
// cn.bing 会把外链包装为 bing.com/ck/a?...&u=a1<base64url>，需解码还原。
func bingSearchOrg(org string) ([]Record, error) {
	var recs []Record
	var lastErr error
	for page := 0; page < 3; page++ {
		if page > 0 {
			time.Sleep(searchPageInterval)
		}
		u := fmt.Sprintf("https://www.bing.com/search?q=%s&first=%d&count=10&setlang=zh-hans",
			url.QueryEscape(org), page*10+1)
		body, err := searchFetch(u)
		if err != nil {
			lastErr = err
			break
		}
		n := 0
		for _, m := range algoRe.FindAllStringSubmatch(body, -1) {
			if r, ok := resultToRecord(decodeBingLink(htmlUnescape(m[1])), htmlUnescape(stripTags(m[2])), "bing"); ok {
				recs = append(recs, r)
				n++
			}
		}
		if n == 0 {
			break // 无结果页/被风控，停止翻页
		}
	}
	if len(recs) == 0 && lastErr == nil {
		lastErr = fmt.Errorf("搜索无结果")
	}
	return recs, lastErr
}

// ddgSearchOrg DuckDuckGo HTML 版（国内直连不可达，全局代理启用时作为 Bing 失败的兜底）。
// 结果链接可能为 //duckduckgo.com/l/?uddg=<编码> 跳转，需解码还原。
func ddgSearchOrg(org string) ([]Record, error) {
	var recs []Record
	var lastErr error
	for page := 0; page < 2; page++ {
		if page > 0 {
			time.Sleep(searchPageInterval)
		}
		u := fmt.Sprintf("https://html.duckduckgo.com/html/?q=%s&s=%d", url.QueryEscape(org), page*30+1)
		body, err := searchFetch(u)
		if err != nil {
			lastErr = err
			break
		}
		n := 0
		for _, m := range ddgRe.FindAllStringSubmatch(body, -1) {
			if r, ok := resultToRecord(decodeDDGLink(htmlUnescape(m[1])), htmlUnescape(stripTags(m[2])), "duckduckgo"); ok {
				recs = append(recs, r)
				n++
			}
		}
		if n == 0 {
			break
		}
	}
	if len(recs) == 0 && lastErr == nil {
		lastErr = fmt.Errorf("搜索无结果")
	}
	return recs, lastErr
}

// 搜索结果解析：Bing b_algo 块与 DDG result__a 链接（宽松容错，兼容各区域页面微差）
var (
	algoRe = regexp.MustCompile(`(?is)<li[^>]+class="b_algo"[^>]*>.*?<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
	ddgRe  = regexp.MustCompile(`(?is)<a[^>]+class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>`)
)

// searchFetch 抓取搜索结果页（代理感知客户端 + 浏览器 UA；目标仅限本文件内固定引擎域名）
func searchFetch(u string) (string, error) {
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Host != "www.bing.com" && parsed.Host != "html.duckduckgo.com") {
		return "", fmt.Errorf("非法搜索目标")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", searchUA)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	resp, err := netproxy.NewHTTPClient(searchTimeoutSec, 3).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	buf := make([]byte, 0, 256<<10)
	tmp := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil || len(buf) >= 512<<10 {
			break
		}
	}
	return string(buf), nil
}

// decodeBingLink 还原 cn.bing 包装的外链（u=a1<base64url(RawURL)>）；普通直链原样返回
func decodeBingLink(link string) string {
	u, err := url.Parse(link)
	if err != nil || !strings.HasSuffix(u.Host, "bing.com") || u.Path != "/ck/a" {
		return link
	}
	v := u.Query().Get("u")
	if len(v) < 3 || !strings.HasPrefix(v, "a1") {
		return link
	}
	if raw, err := base64.RawURLEncoding.DecodeString(v[2:]); err == nil {
		return string(raw)
	}
	return link
}

// decodeDDGLink 还原 DDG 跳转链接（uddg=编码参数）；兼容协议相对形式 //duckduckgo.com/...
func decodeDDGLink(link string) string {
	l := strings.TrimSpace(link)
	if strings.HasPrefix(l, "//") {
		l = "https:" + l
	}
	u, err := url.Parse(l)
	if err != nil || !strings.HasSuffix(u.Host, "duckduckgo.com") {
		return strings.TrimPrefix(strings.TrimSpace(link), "//")
	}
	if t := u.Query().Get("uddg"); t != "" {
		return t
	}
	return strings.TrimPrefix(strings.TrimSpace(link), "//")
}

// resultToRecord 搜索结果条目 → 资产记录。仅收 http/https 公网域名主机：
// 引擎自身域名、通用第三方站点、内网/保留地址、纯 IP 一律丢弃（防污染与 SSRF）。
func resultToRecord(link, title, provider string) (Record, bool) {
	link = strings.TrimSpace(link)
	if link == "" || (strings.HasPrefix(link, "http://") == false && strings.HasPrefix(link, "https://") == false) {
		return Record{}, false
	}
	u, err := url.Parse(link)
	if err != nil {
		return Record{}, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !strings.Contains(host, ".") {
		return Record{}, false
	}
	if ip := net.ParseIP(host); ip != nil {
		return Record{}, false // 搜索结果中的裸 IP 噪音大，不采集
	}
	if isPrivateOrReservedHost(host) {
		return Record{}, false
	}
	for _, b := range searchBlocklist {
		if host == b || strings.HasSuffix(host, "."+b) {
			return Record{}, false
		}
	}
	title = strings.TrimSpace(title)
	if len(title) > 256 {
		title = title[:256]
	}
	return Record{Provider: provider, Domain: host, URL: link, Title: title}, true
}

// isPrivateOrReservedHost 内网/环回/保留地址判定（搜索采集不引入内网目标）
func isPrivateOrReservedHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".localhost") ||
			strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local")
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast()
}

func dedupeRecords(recs []Record) []Record {
	seen := map[string]bool{}
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		k := r.URL + "|" + r.Domain
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}

func stripTags(s string) string {
	return regexp.MustCompile(`<[^>]+>`).ReplaceAllString(s, "")
}

func htmlUnescape(s string) string {
	r := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&#34;", `"`, "&nbsp;", " ")
	return r.Replace(s)
}
