package ai

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPIBases(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"https://api.openai.com", []string{"https://api.openai.com/v1", "https://api.openai.com"}},
		{"https://api.openai.com/", []string{"https://api.openai.com/v1", "https://api.openai.com"}},
		{"https://api.openai.com/v1", []string{"https://api.openai.com/v1"}},
		{"https://api.openai.com/v1/", []string{"https://api.openai.com/v1"}},
		{"http://localhost:11434", []string{"http://localhost:11434/v1", "http://localhost:11434"}},
		{"https://gate.example.com/v2", []string{"https://gate.example.com/v2"}},
		{"https://api.example.com/v1/chat/completions", []string{"https://api.example.com/v1"}},
		{"  https://api.x.com  ", []string{"https://api.x.com/v1", "https://api.x.com"}},
	}
	for _, c := range cases {
		got := apiBases(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("apiBases(%q) = %v, want %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("apiBases(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

// TestListModelsMock 三种 base_url 写法都能拿到模型列表（补 /v1、已带 /v1、404 回退裸路径）
func TestListModelsMock(t *testing.T) {
	mk := func(paths map[string]string) *httptest.Server {
		mux := http.NewServeMux()
		for p, resp := range paths {
			resp := resp
			mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
				if resp == "404" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if r.Header.Get("Authorization") != "Bearer sk-test" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(resp))
			})
		}
		return httptest.NewServer(mux)
	}
	v1Body := `{"data":[{"id":"gpt-4o-mini"},{"id":"gpt-4o"}]}`
	cases := []struct {
		name   string
		paths  map[string]string
		withV1 bool
	}{
		{"补v1", map[string]string{"/v1/models": v1Body}, false},
		{"已带v1", map[string]string{"/v1/models": v1Body}, true},
		{"404回退裸路径", map[string]string{"/models": `{"data":[{"id":"qwen-plus"}]}`, "/v1/models": "404"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := mk(tc.paths)
			defer srv.Close()
			base := srv.URL
			if tc.withV1 {
				base += "/v1"
			}
			models, err := ListModels(Config{BaseURL: base, APIKey: "sk-test"})
			if err != nil {
				t.Fatalf("获取模型失败: %v", err)
			}
			if len(models) == 0 {
				t.Fatal("模型列表为空")
			}
			t.Logf("模型: %v", models)
		})
	}
}

func TestParseVerdict(t *testing.T) {
	ok := `{"mark":"confirmed","confidence":"high","reasoning":"报文证据充分"}`
	cases := []struct {
		name string
		in   string
		mark string
	}{
		{"纯JSON", ok, "confirmed"},
		{"前后带文字", "研判结果如下：\n" + ok + "\n以上。", "confirmed"},
		{"围栏", "```json\n" + ok + "\n```", "confirmed"},
		{"think闭合", "<think>让我分析一下报文……</think>" + ok, "confirmed"},
		{"think未闭合(截断)", "<think>正在分析请求报文与响应报文，逐项对比", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseVerdict(tc.in)
			if tc.mark == "" {
				if err == nil {
					t.Fatal("应返回错误")
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if v.Mark != tc.mark {
				t.Fatalf("mark = %s", v.Mark)
			}
		})
	}
}

// 修复回归：模型回复夹散文/多个大括号片段时旧实现切出非法 JSON
// （线上报 "AI JSON 解析失败: invalid character 'w'"）
func TestParseVerdictRobust(t *testing.T) {
	ok := `{"mark":"confirmed","confidence":"high","reasoning":"证据充分"}`
	fp := `{"mark":"false_positive","confidence":"medium","reasoning":"泛匹配"}`
	cases := []struct {
		name string
		in   string
		mark string
	}{
		{"散文包裹多括号", "根据规则 {参见第一条} 与上下文，结论：\n" + ok + "\n（完）", "confirmed"},
		{"前有坏片段后有有效JSON", "{wrong 片段}\n" + ok, "confirmed"},
		{"字符串值内含大括号", `{"mark":"confirmed","reasoning":"包含 } 与 { 的说明"}`, "confirmed"},
		{"中文标记实报", `{"mark":"实报","confidence":"high","reasoning":"报文吻合"}`, "confirmed"},
		{"中文标记误报", `{"mark":"误报","confidence":"low","reasoning":"词库泛匹配"}`, "false_positive"},
		{"英文别名true_positive", `{"mark":"true_positive","confidence":"high","reasoning":"x"}`, "confirmed"},
		{"多候选取有效者", "{bad}\n{also bad}\n" + fp, "false_positive"},
		{"围栏内前后散文", "```json\n结论如下 " + ok + " 请查收\n```", "confirmed"},
		{"未闭合大括号", "研判 {mark: 未闭合", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseVerdict(tc.in)
			if tc.mark == "" {
				if err == nil {
					t.Fatal("应返回错误")
				}
				return
			}
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if v.Mark != tc.mark {
				t.Fatalf("mark = %s", v.Mark)
			}
		})
	}
}

// 修复回归（线上真实失败样例）：reasoning 内含未转义双引号——
// JSON 字符串在第一个内层 " 处提前闭合，报 invalid character 'X' after object key:value pair
func TestParseVerdictUnescapedQuotes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		mark string
	}{
		{"内层中文引号", `{"mark":"false_positive","confidence":"high","reasoning":"命中词「发情」系"发扬连续作战精神"中"发"与"情"跨字拼接，属正常表述"}`, "false_positive"},
		{"引号后接数字", `{"mark":"false_positive","confidence":"high","reasoning":"命中词「9学」系日期"2019"与"学生"跨词拼接而成"}`, "false_positive"},
		{"引号后接全角标点", `{"mark":"confirmed","confidence":"high","reasoning":"页面标题"登录后台"与正文一致"，证据充分"}`, "confirmed"},
		{"已正确转义不受影响", `{"mark":"confirmed","confidence":"high","reasoning":"规范 \"转义\" 保留"}`, "confirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := parseVerdict(tc.in)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if v.Mark != tc.mark {
				t.Fatalf("mark = %s", v.Mark)
			}
		})
	}
}
