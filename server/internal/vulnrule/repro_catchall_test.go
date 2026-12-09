package vulnrule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 回归：真实模板（fork-installer）命中时官方事件必须携带 MatchedAt/Request/Response
// （线上曾出现事件三字段全空，导致补抓根页面冒充证据、单站 7000+ 条假证据误报）
func TestRealTemplateEventPackets(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		w.Write([]byte("<html><body>Install Fork CMS — Settings page</body></html>"))
	}))
	defer srv.Close()

	// 指向真实模板库（仓库 dist/data/poc/nuclei）
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "dist", "data", "poc", "nuclei"))
	if err != nil {
		t.Fatal(err)
	}
	old := nucleiTemplateRoot
	SetNucleiTemplateRoot(filepath.ToSlash(root))
	defer SetNucleiTemplateRoot(old)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	findings, err := RunNucleiBatch(ctx, []string{srv.URL}, []string{"fork-installer"}, 5, nil)
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	t.Logf("findings=%d", len(findings))
	for _, f := range findings {
		t.Logf("id=%s MatchedAt=%q reqLen=%d respLen=%d", f.TemplateID, f.MatchedAt, len(f.Request), len(f.Response))
		t.Logf("req head=%q", truncateForLog(f.Request, 100))
		t.Logf("resp head=%q", truncateForLog(f.Response, 100))
		if strings.TrimSpace(f.Request) == "" || strings.TrimSpace(f.Response) == "" || strings.TrimSpace(f.MatchedAt) == "" {
			t.Errorf("事件报文字段为空（线上复现）: MatchedAt=%q reqLen=%d respLen=%d", f.MatchedAt, len(f.Request), len(f.Response))
		}
	}
}

// 全站 403 统一页站点：状态码+关键词类模板会真实命中（引擎层面），
// 平台侧由 403 基准抑制（softbaseline）——此测试证明"命中会发生"，确保抑制路径被真实覆盖
func TestUniform403SiteStillMatches(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte("<html><body>403 Forbidden by WAF</body></html>"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	tpl := `id: cysec-uniform-403-test
info:
  name: Cysec Uniform 403 Test
  author: cysec-e2e
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin/login"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "Forbidden"
      - type: status
        status:
          - 403
`
	if err := os.WriteFile(filepath.Join(dir, "cysec-uniform-403-test.yaml"), []byte(tpl), 0o644); err != nil {
		t.Fatal(err)
	}
	old := nucleiTemplateRoot
	SetNucleiTemplateRoot(filepath.ToSlash(dir))
	defer SetNucleiTemplateRoot(old)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	findings, err := RunNucleiBatch(ctx, []string{srv.URL}, []string{"cysec-uniform-403-test"}, 5, nil)
	if err != nil {
		t.Fatalf("执行失败: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("统一 403 站点应命中状态码+关键词模板（用于覆盖 403 基准抑制路径）")
	}
	f := findings[0]
	if !strings.Contains(f.Response, "403 Forbidden by WAF") {
		t.Fatalf("事件响应应为 403 页面: %q", truncateForLog(f.Response, 120))
	}
}
