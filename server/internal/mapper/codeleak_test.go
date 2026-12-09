package mapper

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// codeLeakSrv 伪 0.zone：校验请求体（query_type=code / zone_key_id / query）并返回样例
func codeLeakSrv(t *testing.T, calls *int32, resp string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("请求体解析失败: %v", err)
		}
		if body["query_type"] != "code" {
			t.Errorf("query_type 应为 code，实际 %v", body["query_type"])
		}
		if body["zone_key_id"] == "" {
			t.Error("缺少 zone_key_id")
		}
		w.Write([]byte(resp))
	}))
}

// TestQueryCodeLeaksParse 成功路径：字段解析（含 tags 数组拼接、score、code_detail 截断、total）
func TestQueryCodeLeaksParse(t *testing.T) {
	var calls int32
	detail := make([]byte, 1200)
	for i := range detail {
		detail[i] = 'a'
	}
	resp := `{"code":0,"message":"ok","total":42,"data":[
		{"_id":"abc123","name":"config.py","path":"deploy/config.py","url":"https://github.com/x/y/blob/main/config.py",
		 "sha":"deadbeef","keyword":"password","tags":["配置文件","Github"],"file_extension":"py","source":"github.com",
		 "score":85,"timestamp":"2026-01-02 03:04:05","timestamp_update":"2026-02-03 04:05:06",
		 "code_detail":"` + string(detail) + `",
		 "detail_parsing":{"domain_list":["example.com"],"email_list":["a@163.com"],"ip_list":[]},
		 "repository":{"name":"y","url":"https://github.com/x/y"},"owner":{"login":"x"}}]}`
	srv := codeLeakSrv(t, &calls, resp)
	defer srv.Close()

	cfg := Config{ZeroZoneEnable: true, ZeroZoneKeyID: "k1", ZeroZoneBaseURL: srv.URL, IntervalMs: 1}
	items, total, err := QueryCodeLeaks(cfg, "tags=配置文件", 100, 1)
	if err != nil {
		t.Fatal(err)
	}
	if total != 42 || len(items) != 1 {
		t.Fatalf("total=%d items=%d", total, len(items))
	}
	it := items[0]
	if it.Name != "config.py" || it.Source != "github.com" || it.Score != 85 || it.FileExtension != "py" {
		t.Fatalf("基础字段解析异常: %+v", it)
	}
	if it.Tags != "配置文件,Github" {
		t.Fatalf("tags 应逗号拼接: %q", it.Tags)
	}
	if len(it.CodeDetail) != 1000 {
		t.Fatalf("code_detail 应截断至 1000，实际 %d", len(it.CodeDetail))
	}
	if it.DetailParsing == nil || it.Repository == nil || it.Owner == nil {
		t.Fatalf("对象字段解析异常: %+v", it)
	}
}

// TestQueryCodeLeaksErrors 错误路径：API 业务错误、空语句、超长语句、未配置 Key、total 为字符串
func TestQueryCodeLeaksErrors(t *testing.T) {
	var calls int32
	srv := codeLeakSrv(t, &calls, `{"code":40100,"message":"key 无效或非 VIP"}`)
	defer srv.Close()

	cfg := Config{ZeroZoneEnable: true, ZeroZoneKeyID: "k1", ZeroZoneBaseURL: srv.URL, IntervalMs: 1}
	if _, _, err := QueryCodeLeaks(cfg, "password", 100, 2); err == nil || err.Error() != "0.zone API(40100): key 无效或非 VIP" {
		t.Fatalf("业务错误应上抛: %v", err)
	}
	if _, _, err := QueryCodeLeaks(cfg, "  ", 100, 1); err == nil {
		t.Fatal("空语句应报错")
	}
	if _, _, err := QueryCodeLeaks(cfg, strings.Repeat("a", 501), 100, 1); err == nil {
		t.Fatal("超长语句应报错")
	}
	noKey := Config{ZeroZoneEnable: true, ZeroZoneBaseURL: srv.URL}
	if _, _, err := QueryCodeLeaks(noKey, "password", 100, 1); err == nil {
		t.Fatal("未配置 Key 应报错")
	}
	// total 为字符串 "N/A" 容错：不报错、total 记 0
	srv2 := codeLeakSrv(t, &calls, `{"code":0,"message":"total 字符串容错","total":"N/A","data":[]}`)
	defer srv2.Close()
	cfg2 := Config{ZeroZoneEnable: true, ZeroZoneKeyID: "k1", ZeroZoneBaseURL: srv2.URL, IntervalMs: 1}
	if _, total, err := QueryCodeLeaks(cfg2, "password", 100, 1); err != nil || total != 0 {
		t.Fatalf("字符串 total 应容错: total=%d err=%v", total, err)
	}
	if _, _, err := QueryCodeLeaks(cfg2, "password", 100, 0); err != nil {
		t.Fatalf("page≤0 应归一为 1 不报错: %v", err)
	}
}
