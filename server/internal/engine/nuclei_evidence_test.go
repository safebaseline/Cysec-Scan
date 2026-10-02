package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cysec/internal/config"
	"cysec/internal/store"
	"cysec/internal/vulnrule"
)

// 证据链核验：官方引擎事件缺报文且缺命中位置时不可核查——直接判不可信（此前会对
// 站点根地址补抓冒充证据，导致全站 GET / 假报文批量误报）
func TestNucleiEvidence(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := New(db, &config.Config{})

	// 1) 事件携带完整报文 → 原样可用
	req, resp, ok := e.nucleiEvidence(vulnrule.NucleiFinding{
		Type: "http", MatchedAt: "http://x/y", Request: "GET /y", Response: "HTTP/1.1 200",
	}, 3)
	if !ok || req != "GET /y" || resp != "HTTP/1.1 200" {
		t.Fatalf("完整报文应原样返回: ok=%v req=%q resp=%q", ok, req, resp)
	}

	// 2) 无报文无命中位置（http）→ 不可信（线上 7467 条假证据的复现条件）
	_, _, ok = e.nucleiEvidence(vulnrule.NucleiFinding{Type: "http", URL: "http://x/"}, 3)
	if ok {
		t.Fatal("无报文且无命中位置的 http 检出应判不可信")
	}

	// 3) 类型为空默认 http → 同样不可信
	_, _, ok = e.nucleiEvidence(vulnrule.NucleiFinding{URL: "http://x/"}, 3)
	if ok {
		t.Fatal("类型缺失（默认 http）无证据检出应判不可信")
	}

	// 4) 非 HTTP 协议（dns 等）无报文语义 → 放行
	_, _, ok = e.nucleiEvidence(vulnrule.NucleiFinding{Type: "dns", Host: "x.example"}, 3)
	if !ok {
		t.Fatal("dns 检出无报文语义应放行")
	}

	// 5) 有命中位置但缺报文 → 对命中地址补抓真实报文（本机靶站验证补抓链路）
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("leaked-secret-content"))
	}))
	defer srv.Close()
	req, resp, ok = e.nucleiEvidence(vulnrule.NucleiFinding{Type: "http", MatchedAt: srv.URL + "/panel"}, 3)
	if !ok {
		t.Fatal("有命中位置的检出应可核查")
	}
	if !strings.Contains(req, "GET /panel") || !strings.Contains(req, "[注]") {
		t.Fatalf("补抓请求应为命中地址并附注: %q", req)
	}
	if !strings.Contains(resp, "leaked-secret-content") {
		t.Fatalf("补抓响应应为命中地址真实响应: %q", resp)
	}
}

// 全站 403/404 拦截站点：基准不限 200，命中与基准同状态同正文即抑制（无路径区分度）
func TestSoft404Non200Baseline(t *testing.T) {
	ResetSoftBaselineCache()
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte("<html>403 Forbidden by WAF</html>"))
	}))
	defer waf.Close()

	b := baselineOf(waf.URL, 3)
	if !b.ok || b.status != 403 {
		t.Fatalf("WAF 站基准应为 403: %+v", b)
	}
	same := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html>403 Forbidden by WAF</html>"
	if !isSoft404Response(same, b) {
		t.Fatal("全站 403 站点：与基准一致的命中响应应抑制")
	}
	diffBody := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html>real vuln page</html>"
	if isSoft404Response(diffBody, b) {
		t.Fatal("同状态但正文不同（真实漏洞响应）不应抑制")
	}
	other := "HTTP/1.1 200 OK\r\n\r\n<html>another page</html>"
	if isSoft404Response(other, b) {
		t.Fatal("状态码不同的响应不应抑制")
	}
}

// 状态行解析边界
func TestStatusOfRaw(t *testing.T) {
	if statusOfRaw("HTTP/1.1 403 Forbidden") != 403 {
		t.Fatal("403 解析")
	}
	if statusOfRaw("HTTP/1.1 200 OK\r") != 200 {
		t.Fatal("200 解析（带 CR）")
	}
	if statusOfRaw("garbage") != 0 {
		t.Fatal("非法行返回 0")
	}
	if statusOfRaw("HTTP/1.1 abc") != 0 {
		t.Fatal("非数字状态返回 0")
	}
}
