package builtin

import (
	"crypto/tls"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"cysec/internal/charset"
	"cysec/internal/netproxy"
	"cysec/internal/plugins"
	"cysec/internal/ua"
)

// probeWeb 探测一个 URL，返回 Web 资产信息（非破坏性 GET，出站走全局代理）
func ProbeWeb(rawURL, ip string, timeoutSec int) *plugins.WebResult {
	client := netproxy.NewHTTPClient(timeoutSec, 3)
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", ua.Get())
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	headers := map[string]string{}
	for k := range resp.Header {
		headers[k] = strings.Join(resp.Header.Values(k), "; ")
	}
	w := &plugins.WebResult{
		URL:         rawURL,
		IP:          ip,
		StatusCode:  resp.StatusCode,
		Server:      headers["Server"],
		ContentType: headers["Content-Type"],
		RespSize:    int64(len(body)),
		Headers:     headers,
		// 标题提取前先做编码归一（GBK/GB18030 → UTF-8）：此处漏归一会把 GBK 站点
		// 标题按原始字节入库，形成"Уѧ԰"式逐字节乱码（restrictedDoer 与 colly 爬虫均有归一）
		Title:       extractTitle(string(charset.Normalize(body, headers["Content-Type"]))),
		Certificate: peerCertificate(resp.TLS),
		CertSANs:    certSANs(resp.TLS),
	}
	// TLS 端口误用明文 http 探测（nginx/常见网关的 400 特征页「The plain HTTP
	// request was sent to HTTPS port」）：该端口实为 TLS 监听，直接改用 https 重探
	// 一次并采用其结果（http://host:1443 之类的非常规 TLS 端口由此拿到真实站点信息）。
	// 重探递归以 https 前缀进入、不会再次命中本分支；重探失败（非 TLS）保留原结果
	//（注：此处 w.Protocol 尚未赋值，用 URL 前缀判定明文请求）
	if strings.HasPrefix(rawURL, "http://") && strings.Contains(
		strings.ToLower(w.Title), "plain http request was sent to https port") {
		if w2 := ProbeWeb("https://"+strings.TrimPrefix(rawURL, "http://"), ip, timeoutSec); w2 != nil {
			return w2
		}
	}
	u := strings.SplitN(strings.TrimPrefix(rawURL, "http://"), "/", 2)
	if strings.HasPrefix(rawURL, "https") {
		u = strings.SplitN(strings.TrimPrefix(rawURL, "https://"), "/", 2)
		w.Protocol = "https"
	} else {
		w.Protocol = "http"
	}
	if hp := u[0]; strings.Contains(hp, ":") {
		parts := strings.Split(hp, ":")
		w.Domain = hostIsDomain(parts[0])
		w.Port = atoiSafe(parts[1])
	} else {
		w.Domain = hostIsDomain(hp)
		w.Port = 80
		if w.Protocol == "https" {
			w.Port = 443
		}
	}
	return w
}

func hostIsDomain(h string) string {
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	// 标题按 HTML 文本语义解码实体（&#8211; &amp; &nbsp; 等——不少 CMS 在 title 里写实体，正则提取后原样残留）
	t := strings.TrimSpace(html.UnescapeString(m[1]))
	if r := []rune(t); len(r) > 200 { // 按 rune 截断，避免中文标题从多字节字符中间切断产生非法 UTF-8
		t = string(r[:200])
	}
	return t
}

func peerCertificate(ts *tls.ConnectionState) string {
	if ts == nil || len(ts.PeerCertificates) == 0 {
		return ""
	}
	c := ts.PeerCertificates[0]
	return c.Subject.CommonName + " | issuer: " + c.Issuer.CommonName +
		" | expires: " + c.NotAfter.Format("2006-01-02")
}

// certSANs 提取 TLS 证书 SAN 域名（DNSNames），截断至 20 个：同一证书承载的域名
// 是资产关联的重要线索（证书关联发现），交由引擎按第三方基础设施过滤后入库
func certSANs(ts *tls.ConnectionState) []string {
	if ts == nil || len(ts.PeerCertificates) == 0 {
		return nil
	}
	names := ts.PeerCertificates[0].DNSNames
	if len(names) > 20 {
		names = names[:20]
	}
	return names
}

// restrictedDoer 引擎使用的受限 HTTP 客户端封装（出站走全局代理）。
// bodyLimit 响应体读取上限（字节；0=默认 512KB）。默认值服务于漏洞规则匹配/坏链探测/
// 暗链目标核验等场景；WIH 的 JS 拉取用 NewDoerLimit 放宽到 2MB（与页面正文/WIH 匹配上限同口径）。
type restrictedDoer struct {
	timeoutSec int
	bodyLimit  int64 // 0 = 默认 512KB
}

func (d restrictedDoer) limit() int64 {
	if d.bodyLimit > 0 {
		return d.bodyLimit
	}
	return 512 * 1024
}

// NewDoerLimit 指定响应体读取上限的受限客户端（limit<=0 按默认 512KB）
func NewDoerLimit(timeoutSec int, limit int64) plugins.HTTPDoer {
	return restrictedDoer{timeoutSec: timeoutSec, bodyLimit: limit}
}

// directDoer 直连受限客户端（不走全局代理）：暗链目标页核验等场景使用——
// 暗链/可疑外链的目标多为境外或被墙域名，走代理会因代理出口被目标站拦截或代理自身
// 故障而大量"不可达"，导致待核验暗链被误丢弃；直连可达性判定更真实
type directDoer struct{ timeoutSec int }

func (d directDoer) Do(url string) (*plugins.HTTPResponse, error) {
	return d.do(url, "")
}

// DoReferer 带来源页 Referer 的直连请求（坏链检测直连兜底用）
func (d directDoer) DoReferer(url, referer string) (*plugins.HTTPResponse, error) {
	return d.do(url, referer)
}

func (d directDoer) do(url, referer string) (*plugins.HTTPResponse, error) {
	client := netproxy.NewDirectHTTPClient(d.timeoutSec, 0)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	ua.Apply(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	body = charset.Normalize(body, resp.Header.Get("Content-Type"))
	headers := map[string]string{}
	for k := range resp.Header {
		headers[k] = strings.Join(resp.Header.Values(k), "; ")
	}
	return &plugins.HTTPResponse{
		StatusCode:  resp.StatusCode,
		Headers:     headers,
		Body:        string(body),
		ContentType: headers["Content-Type"],
		RespSize:    int64(len(body)),
	}, nil
}

func (d restrictedDoer) Do(url string) (*plugins.HTTPResponse, error) {
	return d.do(url, "")
}

// DoReferer 带来源页 Referer 的受限请求（坏链检测用：防盗链站点无 Referer 会误判 404）
func (d restrictedDoer) DoReferer(url, referer string) (*plugins.HTTPResponse, error) {
	return d.do(url, referer)
}

func (d restrictedDoer) do(url, referer string) (*plugins.HTTPResponse, error) {
	client := netproxy.NewHTTPClient(d.timeoutSec, 0)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	ua.Apply(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, d.limit()))
	body = charset.Normalize(body, resp.Header.Get("Content-Type"))
	headers := map[string]string{}
	for k := range resp.Header {
		headers[k] = strings.Join(resp.Header.Values(k), "; ")
	}
	return &plugins.HTTPResponse{
		StatusCode:  resp.StatusCode,
		Headers:     headers,
		Body:        string(body),
		ContentType: headers["Content-Type"],
		RespSize:    int64(len(body)),
	}, nil
}

func NewDoer(timeoutSec int) plugins.HTTPDoer { return restrictedDoer{timeoutSec: timeoutSec} }

// NewDirectDoer 直连受限客户端（不走全局代理）
func NewDirectDoer(timeoutSec int) plugins.HTTPDoer { return directDoer{timeoutSec: timeoutSec} }
