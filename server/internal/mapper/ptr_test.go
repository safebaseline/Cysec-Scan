package mapper

import "testing"

// TestPTRInconsistent IP 反查门禁判定：反查主机名主域互不一致（多租户共享 IP）时
// 判不一致，应连同反查域名一并丢弃
func TestPTRInconsistent(t *testing.T) {
	cases := []struct {
		name  string
		hosts []string
		want  bool
	}{
		{"单条 PTR 无法判定：放行", []string{"www.meili86.com"}, false},
		{"多条 PTR 主域一致：放行", []string{"a.meili86.com", "b.meili86.com"}, false},
		{"多条 PTR 主域一致（含子域层级）：放行", []string{"x.y.shsmu.edu.cn", "z.shsmu.edu.cn"}, false},
		{"主域互不一致：丢弃", []string{"x.meili86.com", "y.2free.cn"}, true},
		{"主域互不一致（三主体）：丢弃", []string{"a.1.com", "b.2.org", "c.3.net"}, true},
		{"第三方 CDN 命名单独存在：无法判定，放行", []string{"edge.akamai.net"}, false},
		{"无 PTR：放行", nil, false},
		{"第三方命名与不一致主体混合：丢弃", []string{"edge.akamai.net", "a.meili86.com", "b.2free.cn"}, true},
	}
	for _, c := range cases {
		if got := PTRInconsistent(c.hosts); got != c.want {
			t.Fatalf("%s: PTRInconsistent=%v want %v", c.name, got, c.want)
		}
	}
}

// TestApexRootOf 主域提取：常规末两标签、双段后缀取末三
func TestApexRootOf(t *testing.T) {
	cases := []struct{ in, want string }{
		{"www.shsmu.edu.cn", "shsmu.edu.cn"},
		{"a.b.meili86.com", "meili86.com"},
		{"x.edu.cn", "x.edu.cn"},
		{"2free.cn", "2free.cn"},
		{"topic.weixin.qq.com", "qq.com"},
	}
	for _, c := range cases {
		if got := ApexRootOf(c.in); got != c.want {
			t.Fatalf("ApexRootOf(%s)=%s want %s", c.in, got, c.want)
		}
	}
}

// TestThirdPartyInfrastructure 第三方共享基础设施判定（下沉共用后回归）
func TestThirdPartyInfrastructure(t *testing.T) {
	hits := []string{"x.cloudflare.net", "cdn.akamai.net", "foo.amazonaws.com", "ip-10-0-0-1"}
	for _, h := range hits {
		if !ThirdPartyInfrastructure(h) {
			t.Fatalf("%s 应判为第三方基础设施", h)
		}
	}
	miss := []string{"www.shsmu.edu.cn", "renji.com"}
	for _, h := range miss {
		if ThirdPartyInfrastructure(h) {
			t.Fatalf("%s 不应判为第三方基础设施", h)
		}
	}
}
