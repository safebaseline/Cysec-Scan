package mapper

import (
	"encoding/base64"
	"testing"
)

// Bing cn 包装外链解码：u=a1<base64url> 还原；普通直链原样返回
func TestDecodeBingLink(t *testing.T) {
	raw := "https://www.example-hz.cn/about?id=1&x=2"
	enc := "https://www.bing.com/ck/a?u=a1" + base64.RawURLEncoding.EncodeToString([]byte(raw)) + "&FORM=ABC"
	if got := decodeBingLink(enc); got != raw {
		t.Fatalf("解码: %q != %q", got, raw)
	}
	if got := decodeBingLink(raw); got != raw {
		t.Fatalf("直链被误改: %q", got)
	}
}

// DDG 跳转链接解码：uddg 参数还原（含协议相对形式）
func TestDecodeDDGLink(t *testing.T) {
	raw := "https://edu.example.cn/news/1"
	enc := "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fedu.example.cn%2Fnews%2F1&rut=abc"
	if got := decodeDDGLink(enc); got != raw {
		t.Fatalf("解码: %q != %q", got, raw)
	}
	rel := "//duckduckgo.com/l/?uddg=https%3A%2F%2Fedu.example.cn%2Fnews%2F1"
	if got := decodeDDGLink(rel); got != raw {
		t.Fatalf("协议相对解码: %q != %q", got, raw)
	}
	if got := decodeDDGLink(raw); got != raw {
		t.Fatalf("直链被误改: %q", got)
	}
}

// 搜索结果过滤：仅收公网 http/https 域名；引擎自身/通用第三方/内网/纯 IP/非 http 丢弃
func TestResultToRecord(t *testing.T) {
	keep := resultMust(t, "https://www.hzstkjxy.edu.cn/", "杭州科技职业技术学院", "bing")
	if keep.Domain != "www.hzstkjxy.edu.cn" || keep.URL == "" || keep.Provider != "bing" {
		t.Fatalf("合法结果被误拒: %+v", keep)
	}
	bad := []string{
		"https://www.bing.com/search?q=x",          // 引擎自身
		"https://github.com/org/repo",              // 通用第三方
		"https://baike.baidu.com/item/x",           // 百科
		"http://192.168.1.1/admin",                 // 内网 IP
		"http://localhost:8080/",                   // 环回
		"ftp://files.example.cn/x",                 // 非 http(s)
		"javascript:alert(1)",                      // 非法协议
		"https://127.0.0.1/",                       // 环回 IP
		"https://10.0.0.5/",                        // 私有地址
		"https://intranet.internal/x",              // 保留后缀
	}
	for _, u := range bad {
		if _, ok := resultToRecord(u, "t", "bing"); ok {
			t.Fatalf("应被过滤: %s", u)
		}
	}
}

// 记录去重（URL+Domain 组合键）
func TestDedupeRecords(t *testing.T) {
	rs := []Record{
		{Domain: "a.cn", URL: "https://a.cn/"},
		{Domain: "a.cn", URL: "https://a.cn/"},
		{Domain: "a.cn", URL: "https://a.cn/x"},
	}
	if got := len(dedupeRecords(rs)); got != 2 {
		t.Fatalf("去重: %d != 2", got)
	}
}

// 同站点多页面结果归并为站点根一条：URL 取根，标题取路径最短（最接近主页）的一条，端口保留
func TestCollapseToSiteRoot(t *testing.T) {
	rs := []Record{
		{Provider: "bing", Domain: "www.hzpt.edu.cn", URL: "https://www.hzpt.edu.cn/main.htm", Title: "主页标题"},
		{Provider: "bing", Domain: "www.hzpt.edu.cn", URL: "https://www.hzpt.edu.cn/387/list.htm", Title: "新闻列表"},
		{Provider: "bing", Domain: "www.hzpt.edu.cn", URL: "https://www.hzpt.edu.cn/Recruitment/main.htm", Title: "招生"},
		{Provider: "bing", Domain: "eduip.cn", URL: "https://eduip.cn:8443/a/b/c", Title: "带端口"},
	}
	out := collapseToSiteRoot(rs)
	if len(out) != 2 {
		t.Fatalf("归并数: %d != 2（%+v）", len(out), out)
	}
	if out[0].URL != "https://www.hzpt.edu.cn/" || out[0].Title != "主页标题" || out[0].Domain != "www.hzpt.edu.cn" {
		t.Fatalf("站点根归并: %+v", out[0])
	}
	if out[1].URL != "https://eduip.cn:8443/" || out[1].Title != "带端口" {
		t.Fatalf("端口保留: %+v", out[1])
	}
	// 主页路径最短优先：无 /main.htm 时取路径最短者标题
	rs2 := []Record{
		{Provider: "bing", Domain: "a.cn", URL: "https://a.cn/x/y/z", Title: "深层"},
		{Provider: "bing", Domain: "a.cn", URL: "https://a.cn/x", Title: "浅层"},
	}
	out2 := collapseToSiteRoot(rs2)
	if len(out2) != 1 || out2[0].Title != "浅层" {
		t.Fatalf("标题选取: %+v", out2)
	}
}

// HTML 实体与标签清理
func TestHtmlClean(t *testing.T) {
	if got := htmlUnescape("a&amp;b&quot;c&#39;d"); got != `a&b"c'd` {
		t.Fatalf("实体: %q", got)
	}
	if got := stripTags("<em>杭州</em>科技<strong>学院</strong>"); got != "杭州科技学院" {
		t.Fatalf("标签: %q", got)
	}
}

func resultMust(t *testing.T, link, title, provider string) Record {
	t.Helper()
	r, ok := resultToRecord(link, title, provider)
	if !ok {
		t.Fatalf("合法结果被拒: %s", link)
	}
	return r
}
