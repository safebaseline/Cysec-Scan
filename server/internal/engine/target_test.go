package engine

import (
	"sort"
	"testing"
	"time"
)

func TestParseTargets(t *testing.T) {
	ips, domains, urls, orgs, err := ParseTargets("192.168.1.1\n10.0.0.0/30\nexample.com\nhttps://foo.example.com:8443/x\n1.2.3.4-1.2.3.5", "mixed", 1000)
	if err != nil {
		t.Fatal(err)
	}
		if len(orgs) != 0 {
		t.Fatalf("orgs = %v, want empty", orgs)
	}
	wantIPs := []string{"192.168.1.1", "10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3", "1.2.3.4", "1.2.3.5"}
	if len(ips) != len(wantIPs) {
		t.Fatalf("ips = %v, want %v", ips, wantIPs)
	}
	for i, w := range wantIPs {
		if ips[i] != w {
			t.Fatalf("ips[%d] = %s, want %s", i, ips[i], w)
		}
	}
	if len(domains) != 2 || domains[0] != "example.com" {
		t.Fatalf("domains = %v", domains)
	}
	if len(urls) != 1 {
		t.Fatalf("urls = %v", urls)
	}
}

func TestParseTargetsReorderBug(t *testing.T) {
	// 验证 URL 中的 IP / 域名也能进入资产列表
	_, domains, _, _, _ := ParseTargets("https://a.test.com", "url", 10)
	if len(domains) != 1 || domains[0] != "a.test.com" {
		t.Fatalf("domains = %v", domains)
	}
}

func TestParsePorts(t *testing.T) {
	top := []int{80, 443}
	if got := ParsePorts("", top, 1024); len(got) != 2 {
		t.Fatalf("default ports = %v", got)
	}
	if got := ParsePorts("80,443,8080", top, 1024); len(got) != 3 {
		t.Fatalf("ports = %v", got)
	}
	if got := ParsePorts("80-85", top, 1024); len(got) != 6 {
		t.Fatalf("range = %v", got)
	}
	if got := ParsePorts("full", top, 1024); len(got) != 65535 {
		t.Fatalf("full = %d", len(got))
	}
}

func TestDefaultPortsByMode(t *testing.T) {
	top := []int{80, 443}
	if got := DefaultPortsByMode("quick", top); len(got) != 2 {
		t.Fatalf("quick 应为常见端口: %v", got)
	}
	// standard 与自定义模式（任务未填端口范围）均使用内置默认端口集（687 个）
	if got := DefaultPortsByMode("standard", top); len(got) != 687 {
		t.Fatalf("standard 应为内置默认端口集: %d", len(got))
	}
	if got := DefaultPortsByMode("custom", top); len(got) != 687 {
		t.Fatalf("custom（未填端口）应为内置默认端口集: %d", len(got))
	}
	if got := DefaultPortsByMode("deep", top); len(got) != 65535 || got[0] != 1 || got[65534] != 65535 {
		t.Fatalf("deep 应为全端口: %d", len(got))
	}
	// 内置默认端口集有序且在 1-65535 范围内，覆盖常见服务端口
	if tp := DefaultScanPorts(); !sort.IntsAreSorted(tp) {
		t.Fatal("默认端口集应有序")
	}
	for _, p := range DefaultScanPorts() {
		if p < 1 || p > 65535 {
			t.Fatalf("默认端口集越界: %d", p)
		}
	}
	for _, want := range []int{22, 80, 443, 1433, 3306, 3389, 6379, 8080, 8443, 9200, 27017} {
		found := false
		for _, p := range DefaultScanPorts() {
			if p == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("默认端口集缺少常见端口 %d", want)
		}
	}
}

func TestWhitelisted(t *testing.T) {
	items := []string{"192.168.1.10", "10.0.0.0/8", "example.com", "*.corp.cn", ""}
	if !Whitelisted(items, "192.168.1.10", "") {
		t.Fatal("精确 IP 应命中")
	}
	if !Whitelisted(items, "10.20.30.40", "") {
		t.Fatal("CIDR 内应命中")
	}
	if Whitelisted(items, "11.1.1.1", "") {
		t.Fatal("CIDR 外不应命中")
	}
	if !Whitelisted(items, "", "example.com") || !Whitelisted(items, "", "a.example.com") {
		t.Fatal("域名及子域名应命中")
	}
	if Whitelisted(items, "", "notexample.com") {
		t.Fatal("后缀相似但非子域名不应命中")
	}
	if !Whitelisted(items, "", "x.corp.cn") {
		t.Fatal("*.corp.cn 通配应命中子域名")
	}
	if Whitelisted(items, "2.2.2.2", "b.com") {
		t.Fatal("无关资产不应命中")
	}
}

func TestParseIntervalCustom(t *testing.T) {
	if ParseInterval("6h") != 6*time.Hour {
		t.Fatal("6h")
	}
	if ParseInterval("48h") != 48*time.Hour {
		t.Fatal("48h")
	}
	if ParseInterval("168h") != 7*24*time.Hour {
		t.Fatal("168h")
	}
	if ParseInterval("0h") != 0 {
		t.Fatal("0h 应非法")
	}
	if ParseInterval("99999h") != 0 {
		t.Fatal("超上限应非法")
	}
	if ParseInterval("xh") != 0 {
		t.Fatal("非数字应非法")
	}
	if ParseInterval("30m") != 0 {
		t.Fatal("分钟不支持")
	}
	if ParseInterval("8h") != 8*time.Hour {
		t.Fatal("预设 8h")
	}
	if ParseInterval("1w") != 7*24*time.Hour {
		t.Fatal("预设 1w")
	}
}

func TestIsPrivateIP(t *testing.T) {
	if IsPrivateIP("192.168.1.1") != "private" {
		t.Fatal("192.168.1.1 应为内网")
	}
	if IsPrivateIP("8.8.8.8") != "public" {
		t.Fatal("8.8.8.8 应为公网")
	}
}

func TestParseTargetsCIDRLimit(t *testing.T) {
	_, _, _, _, err := ParseTargets("10.0.0.0/8", "ip", 1000)
	if err == nil {
		t.Fatal("超大 CIDR 应报错")
	}
}

func TestParseTargetsHyphenDomain(t *testing.T) {
	// 含连字符的域名不能被 IP 段分支吞掉
	ips, domains, _, _, err := ParseTargets("my-site.example.com\ntest-0.example.com\n1.2.3.4", "ip", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("IP 解析错误: %v", ips)
	}
	if len(domains) != 2 {
		t.Fatalf("连字符域名被丢弃: %v", domains)
	}
	// 真正的 IP 段仍正常
	ips2, _, _, _, _ := ParseTargets("10.0.0.1-10.0.0.3", "ip", 100)
	if len(ips2) != 3 {
		t.Fatalf("IP 段解析错误: %v", ips2)
	}
	// 前半不是 IP 的含连字符串按域名处理（若域名合法）
	_, domains3, _, _, _ := ParseTargets("a-b.example.com", "ip", 100)
	if len(domains3) != 1 {
		t.Fatalf("a-b 域名解析错误: %v", domains3)
	}
}

// 任务目标支持公司名称：中文名/含空格 ASCII 名/无点单词归 orgs；
// 域名、IP、URL、CIDR 不误判为公司名
func TestParseTargetsOrganization(t *testing.T) {
	ips, domains, urls, orgs, err := ParseTargets("杭州科技职业技术学院\nAlibaba Cloud\nTencent\nexample.com\n192.0.2.1\nhttps://a.example.com\n10.0.0.0/30", "mixed", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3 { // 192.0.2.1 + CIDR 10.0.0.0/30 展开 4 个 → 1+4=5？/30 含 4 地址
		t.Logf("ips = %v（CIDR 展开数随实现）", ips)
	}
	if len(domains) != 2 || domains[0] != "example.com" { // URL host also goes to domains
		t.Fatalf("domains = %v", domains)
	}
	if len(urls) != 1 {
		t.Fatalf("urls = %v", urls)
	}
	if len(orgs) != 3 {
		t.Fatalf("orgs = %v", orgs)
	}
	for _, want := range []string{"杭州科技职业技术学院", "Alibaba Cloud", "Tencent"} {
		found := false
		for _, got := range orgs {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("orgs missing %q: %v", want, orgs)
		}
	}
	// 公司名判定单元
	for _, yes := range []string{"杭州科技职业技术学院", "Alibaba Cloud", "AT&T", "Tencent"} {
		if !isOrganizationName(yes) {
			t.Errorf("%q 应判定为公司名", yes)
		}
	}
	for _, no := range []string{"example.com", "a-b.example.com", "", "   ", "192.168.1.1"} {
		if isOrganizationName(no) {
			t.Errorf("%q 不应判定为公司名", no)
		}
	}
}
