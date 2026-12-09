package engine

import "testing"

// 内联扫描去重键：同一站点的多种 URL 形态必须收敛为同一键（曾因形态不一致导致同站重复全站爬取）；
// 非默认端口保留（同 host 不同端口是不同站点）；端口扫描阶段按 IP 原键不动
func TestAssetScanKey(t *testing.T) {
	cases := []struct {
		phase, asset, want string
	}{
		{"weak", "https://www.shsmu.edu.cn", "www.shsmu.edu.cn"},
		{"weak", "https://www.shsmu.edu.cn/", "www.shsmu.edu.cn"},   // 根斜杠形态（补扫列表 CanonicalURL）
		{"weak", "http://www.shsmu.edu.cn", "www.shsmu.edu.cn"},     // http 变体（scheme 循环探测）
		{"weak", "https://www.shsmu.edu.cn:443", "www.shsmu.edu.cn"} /*默认端口剥除*/,
		{"vuln", "http://x.example.cn:80/path", "x.example.cn"},
		{"weak", "http://x.example.cn:8080", "x.example.cn:8080"},  // 非默认端口保留
		{"weak", "https://x.example.cn:8443", "x.example.cn:8443"}, // 与 8080、默认端口互不混同
		{"portscan", "192.0.2.9", "192.0.2.9"},                     // 端口扫描键不受影响
		{"portscan", "http://1.2.3.4", "http://1.2.3.4"},           // 非弱/漏阶段不做 host 收敛
	}
	for _, c := range cases {
		if got := assetScanKey(c.phase, c.asset); got != c.want {
			t.Errorf("%s %q: got %q want %q", c.phase, c.asset, got, c.want)
		}
	}
	// 关键失配场景复现：inline 标记与补扫列表形态不同，修复前判重失配
	marked := assetScanKey("weak", "https://www.shsmu.edu.cn")   // inline 探测形态
	listed := assetScanKey("weak", "https://www.shsmu.edu.cn/")  // 补扫列表形态
	variant := assetScanKey("weak", "http://www.shsmu.edu.cn")   // scheme 循环形态
	if marked != listed || marked != variant {
		t.Fatalf("同站多形态键应一致: %q vs %q vs %q", marked, listed, variant)
	}
}
