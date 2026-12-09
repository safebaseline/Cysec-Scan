package weakness

import (
	"net/http"
	"path"
	"regexp"
	"strings"

	"cysec/internal/charset"

	"github.com/PuerkitoBio/goquery"
	"github.com/gocolly/colly/v2"
	"golang.org/x/net/html"
)

// Page 单页爬取结果（全站爬取的组成单元）
type Page struct {
	URL     string // 页面绝对 URL
	Title   string // <title>（入库 page_title）
	Code    int    // HTTP 状态码（2xx/3xx 视为"已验证可达"，引擎据此跳过坏链探测；404 页不算）
	Links   []Link // 页面内全部超链接（含外链；坏链/暗链检测输入）
	Text    string // 摘除 script/style 后的正文（敏感字检测输入）
	Body    string // 原始响应体（编码归一后；敏感信息检测输入——页面注释/内联脚本中的凭据在正文中不可见）
	SPAHint bool   // 页面无 <a href> 但引用了 JS 脚本——疑似纯前端渲染站点，静态爬取看不到其真实页面
}

// maxPageBody 单页原始响应体保留上限（与 WIH 匹配内容上限 2MB 同口径，防超大页面拖垮内存）
const maxPageBody = 2 << 20

// CrawlPage 基于 colly 的单页抓取：拉取一页并提取标题、全部超链接与正文文本。
// 传输由调用方注入（引擎传代理感知 client 与全局 UA 头）；Link 携带隐藏检测、锚文本与引用位置
// （祖先链 + <a> 标签 HTML 片段）。javascript:/mailto:/tel:/# 链接忽略。
func CrawlPage(pageURL string, hc *http.Client, headers map[string]string) Page {
	var p Page
	p.URL = pageURL
	c := colly.NewCollector()
	if hc == nil {
		hc = directClient()
	}
	c.SetClient(hc)
	if len(headers) > 0 {
		hdr := http.Header{}
		for k, v := range headers {
			hdr.Set(k, v)
		}
		c.Headers = &hdr
	}
	var tb strings.Builder
	c.OnResponse(func(r *colly.Response) {
		p.Code = r.StatusCode
		// 字符集归一：GBK/GB18030 中文站点直接按 UTF-8 解析会乱码入库（与 restrictedDoer 同口径）
		body := charset.Normalize(r.Body, contentTypeOf(r))
		p.Body = truncate(string(body), maxPageBody)
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(body)))
		if err != nil {
			return
		}
		p.Title = truncate(strings.TrimSpace(doc.Find("title").First().Text()), 120)
		doc.Find("a[href]").Each(func(_ int, sel *goquery.Selection) {
			node := sel.Get(0)
			if node == nil {
				return
			}
			href, _ := sel.Attr("href")
			if href == "" || strings.HasPrefix(href, "javascript:") || strings.HasPrefix(href, "#") ||
				strings.HasPrefix(href, "mailto:") || strings.HasPrefix(href, "tel:") {
				return
			}
			abs := absURL(r, href)
			if abs == "" {
				return
			}
			p.Links = append(p.Links, Link{
				URL:     abs,
				Anchor:  truncate(strings.TrimSpace(sel.Text()), 80),
				Hidden:  hiddenStyle(styleOf(sel)) || inheritedHidden(node),
				Inner:   hostOf(abs) == hostOf(pageURL),
				Context: truncate(nodeAncestorChain(node, "")+" ▸ "+renderNodeHTML(node), 400),
			})
		})
		// SPA 识别（须在摘除 script 节点前判定）：无任何 <a href> 导航但引用了 JS——
		// 页面/链接由脚本在浏览器中动态生成
		if len(p.Links) == 0 && doc.Find("script[src]").Length() > 0 {
			p.SPAHint = true
		}
		doc.Find("script,style,noscript").Each(func(_ int, sel *goquery.Selection) {
			sel.Remove() // 从 DOM 摘除脚本/样式后再取正文，保证敏感字文本纯净
		})
		text := doc.Text()
		// 纯文本中的裸 URL 并入链接列表：正文里作者未加超链接的引用地址（如
		// 「相关表格可登录中国博士后网站查询（http://www.chinapostdoctor.org.cn）」）
		// 同样是对外披露的地址——与 <a> 链接同口径参与暗链词库匹配与坏链探测。
		// script/style/noscript 已摘除不会误提 JS 字符串；<a> 已提取的同 URL 跳过防重复记录；
		// TextURL 标记的链接在 Classify 中一律走目标页内容核验（正文窗口命中词库不足以定性）。
		// 已知边界：隐藏容器内的文本 URL 不标记 Hidden（文本位置到样式的映射成本高，
		// 可见文本 URL 是主场景）；同站文本 URL 会入爬取队列（isPageLike），扩大页面覆盖
		have := map[string]bool{}
		for _, l := range p.Links {
			have[l.URL] = true
		}
		seenText := map[string]bool{}
		addTextLink := func(u, win string) {
			if u == "" || len(u) > 500 || seenText[u] || have[u] {
				return
			}
			seenText[u] = true
			p.Links = append(p.Links, Link{
				URL:     u,
				Anchor:  truncate(strings.Join(strings.Fields(win), " "), 80),
				TextURL: true,
				Inner:   hostOf(u) == hostOf(pageURL),
				Context: truncate(strings.Join(strings.Fields(win), " "), 200),
			})
		}
		// 第一遍：完整 URL（http/https 开头，高置信）
		var occ [][2]int // 已占用文本区间（防裸域名候选与完整 URL 重叠双提取）
		for _, m := range textURLRe.FindAllString(text, -1) {
			u := trimTextURL(m)
			at := strings.Index(text, m)
			if at < 0 {
				continue
			}
			occ = append(occ, [2]int{at, at + len(m)})
			lo, hi := at-30, at+len(m)+30
			if lo < 0 {
				lo = 0
			}
			if hi > len(text) {
				hi = len(text)
			}
			addTextLink(u, text[lo:hi])
		}
		// 第二遍：裸域名（无 scheme，漏斗过滤）——完整 URL 占用区间内的候选跳过
		for _, m := range bareDomainRe.FindAllString(text, -1) {
			u := trimTextURL(strings.ToLower(m))
			at := strings.Index(text, m)
			if at < 0 || u == "" {
				continue
			}
			overlapped := false
			for _, o := range occ {
				if at < o[1] && at+len(m) > o[0] {
					overlapped = true
					break
				}
			}
			if overlapped || !bareDomainTrusted(u) {
				continue
			}
			lo, hi := at-30, at+len(m)+30
			if lo < 0 {
				lo = 0
			}
			if hi > len(text) {
				hi = len(text)
			}
			addTextLink(u, text[lo:hi])
		}
		tb.WriteString(text)
	})
	_ = c.Visit(pageURL) // 抓取失败（超时/非 2xx 由 OnResponse 状态码区分）返回空 Page，调用方按空页处理
	p.Text = tb.String()
	return p
}

// MaxBodyBudget 无回调模式下单站爬取的原始正文保留总预算（兜底内存保护；
// 引擎走 CrawlSiteStream 流式回调，正文即产即销不积攒，不受此预算约束）
const MaxBodyBudget = 128 << 20 // 128MB

// textURLRe 正文纯文本中的裸 URL（http/https 开头；字符类不含 CJK 与全角标点，
// 中文句读「）。」，」自然截断匹配）。ASCII 尾点/括号等标点由 trimTextURL 二次修剪
var textURLRe = regexp.MustCompile(`https?://[A-Za-z0-9\-._~:/?#@!$&'()*+,;=%]+`)

// trimTextURL 修剪匹配尾部的 ASCII 标点（句点/逗号/括号等——URL 后紧跟句子标点的场景）
func trimTextURL(u string) string {
	u = strings.TrimRight(u, ".,;:!?")
	for strings.HasSuffix(u, ")") && !strings.Contains(u, "(") {
		u = strings.TrimSuffix(u, ")") // 无配对左括号的右括号是正文标点
	}
	return u
}

// bareDomainRe 正文纯文本中的裸域名（无 scheme，第一层结构漏斗）：
// 标签 1-63 字符（字母数字连字符，首尾字母数字）、至少两段、
// 末段为纯字母 TLD 或 punycode（数字结尾的日期/版本号/IP 段在此层即被拦）；
// 可选端口与路径。TLD 合法性与主域纯数字链由 bareDomainTrusted 第二/三层过滤
var bareDomainRe = regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})(?::\d{1,5})?(?:/[^\s<>"'（）「」【】，。；：！？]*)?`)

// tldWhitelist 常见顶级域/二级公共后缀精选集（覆盖中文互联网绝大多数场景）。
// 不含文件扩展名（pdf/docx/png 等会被「文件名.扩展名」形态误报），
// 未收录的小众 TLD 不识别（漏报换取零维护）——需要时在此追加即可
var tldWhitelist = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(
		`com net org edu gov int info biz pro name xyz top club vip site online tech shop cloud store live news wiki fun icu cc tv me co
		 cn com.cn net.cn org.cn gov.cn edu.cn ac.cn hk com.hk tw com.tw mo jp kr sg my th in
		 us uk de fr it es nl be se no fi ru ua pl pt gr ch at eu
		 io ai app dev page art design`) {
		m[t] = true
	}
	return m
}()

// bareDomainTrusted 裸域名候选的第二/三层漏斗：
// 第二层 末段（或公共后缀 com.cn 等）∈ tldWhitelist；
// 第三层 主域标签不得全为纯数字（拦截 1.2.io / 0.2024.ai 这类「版本号+合法TLD」漏网
// 形状——代价是 114.com.cn 等纯数字主域的真实域名被漏，现实占比极小，取舍明确）。
func bareDomainTrusted(u string) bool {
	host := u
	if i := strings.Index(host, "/"); i >= 0 {
		host = host[:i] // 去路径
	}
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i] // 去端口（裸域名无 IPv6 括号形态，LastIndex 即端口冒号）
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	// 第二层：末段 ∈ 白名单；若倒数第二段与末段拼成公共后缀（com.cn）则一并视作后缀
	tld := labels[len(labels)-1]
	if !tldWhitelist[tld] {
		return false
	}
	main := labels[:len(labels)-1]
	if len(main) > 1 && tldWhitelist[labels[len(labels)-2]+"."+tld] {
		main = main[:len(main)-1] // com.cn/net.cn 等组合后缀：主域再退一段
	}
	if len(main) == 0 {
		return false
	}
	// 第三层：主域标签不得全为纯数字
	for _, lb := range main {
		if !isAllDigits(lb) {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// CrawlSite 全站爬取（无回调模式：页面含正文一并返回，受 MaxBodyBudget 预算约束）。
// 引擎路径请用 CrawlSiteStream（敏感信息检测随爬随测，覆盖不受预算影响）。
func CrawlSite(entryURL string, hc *http.Client, headers map[string]string, maxPages int, stop func() bool) []Page {
	return crawl(entryURL, hc, headers, maxPages, nil, stop)
}

// CrawlSiteStream 全站爬取 + 逐页流式回调：每个成功收录的页面（含原始正文与链接）立即
// 交 onPage 处理后即销——引擎在回调内完成该页全部检测（敏感信息/敏感字/暗链分类与链接登记），
// 返回的页面仅保留 URL/标题/状态码等轻字段。万页级站点内存平稳，检测覆盖与页面数完全一致。
func CrawlSiteStream(entryURL string, hc *http.Client, headers map[string]string, maxPages int, onPage func(p Page), stop func() bool) []Page {
	if onPage == nil { // 防御：无回调等同保留正文模式
		return CrawlSite(entryURL, hc, headers, maxPages, stop)
	}
	return crawl(entryURL, hc, headers, maxPages, onPage, stop)
}

func crawl(entryURL string, hc *http.Client, headers map[string]string, maxPages int, onPage func(p Page), stop func() bool) []Page {
	if hc == nil {
		hc = directClient()
	}
	visited := map[string]bool{PageKey(entryURL): true}
	queue := []string{entryURL}
	pages := []Page{}
	bodyBytes := 0
	for len(queue) > 0 && (maxPages <= 0 || len(pages) < maxPages) {
		if stop != nil && stop() {
			break
		}
		u := queue[0]
		queue = queue[1:]
		p := CrawlPage(u, hc, headers)
		// 仅收录成功响应（2xx/3xx）且有检测输入的页面；错误状态页（如 404 兜底页）
		// 不算"已验证可达"，留给坏链探测判定，其链接也不入队
		if p.Code < 200 || p.Code >= 400 || (len(p.Links) == 0 && strings.TrimSpace(p.Text) == "") {
			p.Body = "" // 未收录页立即释放正文
			continue
		}
		if onPage != nil {
			onPage(p) // 流式消费（含正文/正文文本/链接），返回后全部重字段即销
		} else if bodyBytes += len(p.Body); bodyBytes > MaxBodyBudget {
			p.Body = "" // 无回调模式兜底：超预算丢正文保内存
		}
		// 同站内链入队（两种模式共用；流式模式的 Links 在入队后才清空）
		for _, l := range p.Links {
			if !l.Inner || !isPageLike(l.URL) {
				continue
			}
			if k := PageKey(l.URL); !visited[k] {
				visited[k] = true
				queue = append(queue, l.URL)
			}
		}
		if onPage != nil {
			p.Body, p.Text, p.Links = "", "", nil // 页面集合只保留轻字段（URL/标题/状态码/SPA 提示）
		}
		pages = append(pages, p)
	}
	return pages
}

// contentTypeOf 从 colly 响应取 Content-Type（头 map 形式）
func contentTypeOf(r *colly.Response) string {
	if v := r.Headers.Get("Content-Type"); v != "" {
		return v
	}
	return ""
}

// directClient 兜底直连（不读系统/环境代理），与引擎注入的代理感知 client 语义一致
func directClient() *http.Client {
	return &http.Client{Timeout: 15 * 1e9, Transport: &http.Transport{Proxy: nil}}
}

// assetExts 不作为页面抓取的资源扩展名（坏链检测仍会探测这些链接）
var assetExts = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".bmp": true,
	".svg": true, ".ico": true, ".css": true, ".js": true, ".mjs": true, ".map": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
	".mp3": true, ".mp4": true, ".avi": true, ".mov": true, ".flv": true, ".wmv": true,
	".zip": true, ".rar": true, ".7z": true, ".tar": true, ".gz": true, ".bz2": true,
	".exe": true, ".msi": true, ".apk": true, ".dmg": true, ".iso": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".pdf": true, ".xml": true, ".txt": true,
}

// isPageLike 是否为可继续抓取的页面链接（http/https 且非资源扩展名）
func isPageLike(u string) bool {
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return false
	}
	p := u
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return !assetExts[strings.ToLower(path.Ext(p))]
}

// PageKey URL 归一化去重键：去锚点 + 去尾斜杠（引擎复用：剔除爬虫已验证可达的页面）
func PageKey(u string) string {
	if i := strings.IndexByte(u, '#'); i >= 0 {
		u = u[:i]
	}
	return strings.TrimSuffix(u, "/")
}

// absURL 复用 colly 的 URL 绝对化（Request 上下文基于访问页 URL）
func absURL(r *colly.Response, href string) string {
	req := r.Request
	if req == nil {
		return href
	}
	return req.AbsoluteURL(href)
}

func styleOf(sel *goquery.Selection) string {
	v, _ := sel.Attr("style")
	return v
}

// inheritedHidden 向上检查祖先 style 的隐藏样式（display:none 等）
func inheritedHidden(n *html.Node) bool {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type != html.ElementNode {
			continue
		}
		if hiddenStyle(attrValue(p, "style")) {
			return true
		}
	}
	return false
}

// nodeAncestorChain 从当前节点向上构建祖先链（tag#id.class，最外层在前，含 style 隐藏标记）
func nodeAncestorChain(n *html.Node, chain string) string {
	if n == nil || n.Type != html.ElementNode {
		return chain
	}
	seg := n.Data
	if id := attrValue(n, "id"); id != "" {
		seg += "#" + id
	}
	if cl := attrValue(n, "class"); cl != "" {
		seg += "." + strings.Join(strings.Fields(cl), ".")
	}
	if chain == "" {
		chain = seg
	} else {
		chain = seg + " < " + chain
	}
	if len(chain) > 200 {
		return chain
	}
	return nodeAncestorChain(n.Parent, chain)
}

func attrValue(n *html.Node, key string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// renderNodeHTML 渲染节点为 HTML 片段（引用位置展示）
func renderNodeHTML(n *html.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	_ = html.Render(&b, n)
	return b.String()
}
