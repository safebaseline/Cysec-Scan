package mapper

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// panSrv 伪盘他：记录每次请求的 filter 参数，按脚本返回
func panSrv(t *testing.T, filters *[]string, responses map[string]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		*filters = append(*filters, q.Get("filter"))
		mu.Unlock()
		if q.Get("keyword") == "" {
			t.Error("缺少 keyword 参数")
		}
		resp, ok := responses[q.Get("filter")]
		if !ok {
			resp = responses["*"]
		}
		w.Write([]byte(resp))
	}))
}

// TestPanSearchParse 成功解析：编码转名/去高亮/实体还原/大小/时间/文件夹/文件列表截断
func TestPanSearchParse(t *testing.T) {
	var filters []string
	respJSON := `{"code":0,"total":57,"page":2,"data":[` +
		`{"title":"<em>内部</em>资料合集 &amp; 会议录音","server":"4","category":"6","dir":"1","size":1073741824,"stime":1730000000,"password":"","link":"/resource/abc","list":"财务表.xlsx\n合同扫描件.pdf\n` +
		strings.TrimSuffix(strings.Repeat(`f.txt\n`, 12), `\n`) + `"},` +
		`{"title":"软件安装包.zip","server":"1","category":"5","dir":"0","size":524288,"stime":0,"password":"8x2k","link":"/resource/def","list":""}]}`
	srv := panSrv(t, &filters, map[string]string{"*": respJSON})
	defer srv.Close()

	items, total, page, fallback, err := panSearch(srv.URL, PanSearchParams{Keyword: "内部资料", Server: "quark", Page: 2})
	if err != nil {
		t.Fatal(err)
	}
	if total != 57 || page != 2 || len(items) != 2 || fallback != "" {
		t.Fatalf("total=%d page=%d len=%d fallback=%q", total, page, len(items), fallback)
	}
	a := items[0]
	if a.Title != "内部资料合集 & 会议录音" {
		t.Fatalf("标题应去高亮并还原实体: %q", a.Title)
	}
	if a.Netdisk != "夸克网盘" || !a.IsFolder || a.Category != "文件夹" {
		t.Fatalf("编码转名/文件夹异常: %+v", a)
	}
	if a.SizeHuman != "1.00GB" {
		t.Fatalf("大小格式异常: %q", a.SizeHuman)
	}
	if a.ShareTime == "" || len(a.ShareTime) != 19 {
		t.Fatalf("分享时间格式异常: %q", a.ShareTime)
	}
	if a.DetailURL != "https://www.panothers.com/resource/abc" {
		t.Fatalf("详情链接异常: %q", a.DetailURL)
	}
	if len(a.FileList) != 10 {
		t.Fatalf("文件列表应截断至 10 项，实际 %d", len(a.FileList))
	}
	if a.FileList[0] != "财务表.xlsx" {
		t.Fatalf("文件列表首项异常: %q", a.FileList[0])
	}
	b := items[1]
	if b.Netdisk != "百度网盘" || b.Category != "软件" || b.IsFolder || b.Password != "8x2k" || b.ShareTime != "" {
		t.Fatalf("第二条解析异常: %+v", b)
	}
}

// TestPanSearchFallback 精确 0 结果自动降级模糊搜索（第二次请求 filter=fuzzy）
func TestPanSearchFallback(t *testing.T) {
	var filters []string
	empty := `{"code":0,"total":0,"data":[]}`
	hit := `{"code":0,"total":3,"page":1,"data":[{"title":"模糊命中","server":"3","category":"4","dir":"0","size":2048,"stime":1,"link":"/resource/x","list":""}]}`
	srv := panSrv(t, &filters, map[string]string{"exact": empty, "fuzzy": hit})
	defer srv.Close()

	items, _, _, fallback, err := panSearch(srv.URL, PanSearchParams{Keyword: "冷门词"})
	if err != nil {
		t.Fatal(err)
	}
	if len(filters) != 2 || filters[0] != "exact" || filters[1] != "fuzzy" {
		t.Fatalf("应依次请求 exact→fuzzy，实际 %v", filters)
	}
	if fallback == "" || len(items) != 1 || items[0].Netdisk != "阿里云盘" {
		t.Fatalf("降级结果异常: fallback=%q items=%v", fallback, items)
	}
}

// TestPanSearchValidate 枚举与必填校验；API 错误路径
func TestPanSearchValidate(t *testing.T) {
	var filters []string
	srv := panSrv(t, &filters, map[string]string{"*": `{}`})
	defer srv.Close()
	if _, _, _, _, err := panSearch(srv.URL, PanSearchParams{Keyword: "  "}); err == nil || !strings.Contains(err.Error(), "keyword") {
		t.Fatalf("空关键词应报错: %v", err)
	}
	if _, _, _, _, err := panSearch(srv.URL, PanSearchParams{Keyword: "x", Server: "baidu1"}); err == nil || !strings.Contains(err.Error(), "server 取值无效") {
		t.Fatalf("非法 server 应报错: %v", err)
	}
	if _, _, _, _, err := panSearch(srv.URL, PanSearchParams{Keyword: "x", Sort: "desc2"}); err == nil || !strings.Contains(err.Error(), "有效值") {
		t.Fatalf("非法 sort 应报错: %v", err)
	}
	// API 业务错误
	srv2 := panSrv(t, &filters, map[string]string{"*": `{"code":500,"message":"接口限流"}`})
	defer srv2.Close()
	if _, _, _, _, err := panSearch(srv2.URL, PanSearchParams{Keyword: "x"}); err == nil || !strings.Contains(err.Error(), "接口限流") {
		t.Fatalf("API 错误应上抛: %v", err)
	}
}

// TestAssertPublicHTTPURL SSRF 边界：固定公网地址放行，内网/环回/非法协议拒绝
func TestAssertPublicHTTPURL(t *testing.T) {
	if err := assertPublicHTTPURL(defaultPanURL); err != nil {
		t.Fatalf("盘他官方地址应放行: %v", err)
	}
	for _, bad := range []string{
		"http://localhost/api", "http://127.0.0.1:8080/x", "http://10.1.2.3/api",
		"http://192.168.31.200:8080/", "https://intranet.internal/api",
		"https://nas.local/api", "ftp://www.panothers.com/x", "https:///path",
	} {
		if err := assertPublicHTTPURL(bad); err == nil {
			t.Fatalf("应拒绝 %q", bad)
		}
	}
}
