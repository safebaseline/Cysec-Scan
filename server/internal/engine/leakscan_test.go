package engine

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cysec/internal/mapper"
	"cysec/internal/model"
	"cysec/internal/store"
)

func readBody(r *http.Request, v any) {
	b, _ := io.ReadAll(r.Body)
	json.Unmarshal(b, v)
}

// TestRawKeywords 网盘检索关键词：原样取传入公司名/域名（不归一根域名），去空去重带上限
func TestRawKeywords(t *testing.T) {
	kws, trimmed := rawKeywords([]string{"某公司", " 某公司 ", ""}, []string{"a.example.com", "a.example.com", "b.com"})
	if len(kws) != 3 || kws[0] != "某公司" || kws[1] != "a.example.com" || kws[2] != "b.com" {
		t.Fatalf("应原样保留传入词: %v", kws)
	}
	if trimmed {
		t.Fatal("未超限不应截断")
	}
	// 超限：3 公司 + 5 域名封顶
	orgs := []string{"c1", "c2", "c3", "c4"}
	domains := []string{"d1.com", "d2.com", "d3.com", "d4.com", "d5.com", "d6.com"}
	kws2, trimmed2 := rawKeywords(orgs, domains)
	if len(kws2) != 8 || !trimmed2 {
		t.Fatalf("应封顶 8 个关键词: %d trimmed=%v", len(kws2), trimmed2)
	}
	if _, tr := rawKeywords(nil, nil); tr {
		t.Fatal("空输入不应截断")
	}
}

// TestRawOrgsDomains 分组原样检索词：公司名/域名原样（不归一根域名），去空去重分组上限
func TestRawOrgsDomains(t *testing.T) {
	o, d, trimmed := rawOrgsDomains(
		[]string{"公司A", " 公司A ", "", "公司B", "公司C", "公司D"},
		[]string{"a.b.example.com", "a.b.example.com", "portal.x.gov.cn", "d1.com", "d2.com", "d3.com", "d4.com"})
	if len(o) != 3 || o[0] != "公司A" || o[2] != "公司C" {
		t.Fatalf("公司名应去重截前 3: %v", o)
	}
	// 域名原样保留：a.b.example.com 不被归一为 example.com
	if len(d) != 5 || d[0] != "a.b.example.com" || d[1] != "portal.x.gov.cn" {
		t.Fatalf("域名应原样截前 5: %v", d)
	}
	if !trimmed {
		t.Fatal("双侧超限应置截断标记")
	}
	if o2, d2, tr2 := rawOrgsDomains(nil, []string{"", " "}); len(o2) != 0 || len(d2) != 0 || tr2 {
		t.Fatal("空/纯空白输入应返回空且不截断")
	}
}

// TestCodeLeakToWeakness 构造器字段映射（手动入库与任务阶段共用）
func TestCodeLeakToWeakness(t *testing.T) {
	it := mapper.CodeLeak{Name: "config.yml", Source: "github.com", URL: "https://github.com/x/y",
		Tags: "配置文件", FileExtension: "yml", Score: 85, CodeDetail: "jdbc:...",
		Keyword: "jdbc", DetailParsing: map[string]any{"email_list": []any{"a@b.c"}}}
	w := CodeLeakToWeakness(7, 42, it)
	if w.ProjectID != 7 || w.TaskID != 42 || w.Type != "codeleak" || w.WebURL != "github.com" ||
		w.PageTitle != "config.yml" || w.Anchor != "配置文件" || w.Severity != "high" ||
		w.Evidence != "jdbc:..." || !strings.Contains(w.Context, "jdbc") || !strings.Contains(w.Detail, "后缀 yml") {
		t.Fatalf("映射异常: %+v", w)
	}
	// TaskID=0（手动入库语义）
	if w2 := CodeLeakToWeakness(7, 0, it); w2.TaskID != 0 {
		t.Fatal("手动入库 TaskID 应为 0")
	}
	if LeakSeverity(40) != "medium" || LeakSeverity(39) != "low" || LeakSeverity(80) != "high" {
		t.Fatal("严重级粗分异常")
	}
}

// TestPanToWeakness 网盘构造器（空网盘名兜底）
func TestPanToWeakness(t *testing.T) {
	it := mapper.PanResource{Title: "资料", Netdisk: "", Category: "文件夹", SizeHuman: "1.00GB",
		ShareTime: "2026-01-02 03:04:05", DetailURL: "https://www.panothers.com/r/x", FileList: []string{"a.xlsx"}}
	w := PanToWeakness(7, 9, it)
	if w.Type != "panleak" || w.WebURL != "未知网盘" || w.Severity != "low" || w.TaskID != 9 ||
		w.Evidence != "a.xlsx" || !strings.Contains(w.Context, "is_folder") {
		t.Fatalf("映射异常: %+v", w)
	}
}

// newLeakTestEngine 开临时库的引擎（阶段函数只依赖 store 日志与弱点入库）
func newLeakTestEngine(t *testing.T) (*Engine, int64) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &Engine{store: st}
	pid, err := st.CreateProject(&model.Project{Name: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	return e, pid
}

// TestRunPanLeakPhase 网盘泄露阶段：httptest 伪盘他 → 入库 panleak 弱点（TaskID 正确）
func TestRunPanLeakPhase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("keyword"), "示例科技") {
			w.Write([]byte(`{"code":0,"total":1,"data":[{"title":"示例科技内部资料","server":"2","category":"8","dir":"1","size":2048,"stime":1730000000,"password":"","link":"/resource/t1","list":"a.pdf\nb.docx"}]}`))
			return
		}
		w.Write([]byte(`{"code":0,"total":0,"data":[]}`))
	}))
	defer srv.Close()
	old := mapper.PanBaseURLForTest(srv.URL)
	defer mapper.PanBaseURLForTest(old)

	e, pid := newLeakTestEngine(t)
	task := &model.ScanTask{ID: 77, ProjectID: pid}
	e.runPanLeakPhase(task, []string{"示例科技有限公司"}, nil)

	rows, total, err := e.store.ListWeaknessesPaged(pid, "", "panleak", "", 50, 0)
	if err != nil || total != 1 {
		t.Fatalf("应入库 1 条 panleak: total=%d err=%v", total, err)
	}
	if rows[0]["task_id"].(int64) != 77 || rows[0]["web_url"] != "蓝奏云盘" {
		t.Fatalf("TaskID/网盘名异常: %v", rows[0])
	}
}

// TestRunCodeLeakPhaseSkipNoKey 未配置 Key：跳过并记日志，不入库
func TestRunCodeLeakPhaseSkipNoKey(t *testing.T) {
	mapper.Configure(mapper.Config{}) // 无 Key
	e, pid := newLeakTestEngine(t)
	task := &model.ScanTask{ID: 88, ProjectID: pid}
	e.runCodeLeakPhase(task, []string{"某公司"}, nil)
	if _, total, _ := e.store.ListWeaknessesPaged(pid, "", "codeleak", "", 50, 0); total != 0 {
		t.Fatalf("未配置 Key 不应入库: %d", total)
	}
}

// TestRunCodeLeakPhase 代码泄露阶段成功路径：httptest 伪 0.zone → 入库 codeleak（TaskID 正确）
func TestRunCodeLeakPhase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		readBody(r, &body)
		if body["query_type"] != "code" {
			t.Errorf("query_type 应为 code: %v", body["query_type"])
		}
		if q, _ := body["query"].(string); strings.Contains(q, "示例科技") {
			w.Write([]byte(`{"code":0,"total":1,"data":[{"name":"部署手册.docx","url":"https://gitee.com/d/r/blob/master/m.docx","source":"gitee.com","tags":"文档","score":55,"code_detail":"内网拓扑截图…"}]}`))
			return
		}
		w.Write([]byte(`{"code":0,"total":0,"data":[]}`))
	}))
	defer srv.Close()
	mapper.Configure(mapper.Config{ZeroZoneKeyID: "k-test", ZeroZoneBaseURL: srv.URL, IntervalMs: 1, Size: 10})
	t.Cleanup(func() { mapper.Configure(mapper.Config{}) })

	e, pid := newLeakTestEngine(t)
	task := &model.ScanTask{ID: 99, ProjectID: pid}
	e.runCodeLeakPhase(task, []string{"示例科技有限公司"}, nil)

	rows, total, err := e.store.ListWeaknessesPaged(pid, "", "codeleak", "", 50, 0)
	if err != nil || total != 1 {
		t.Fatalf("应入库 1 条 codeleak: total=%d err=%v", total, err)
	}
	if rows[0]["task_id"].(int64) != 99 || rows[0]["severity"] != "medium" || rows[0]["web_url"] != "gitee.com" {
		t.Fatalf("映射异常: %v", rows[0])
	}
}
