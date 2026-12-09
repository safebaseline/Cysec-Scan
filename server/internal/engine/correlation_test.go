package engine

import (
	"testing"

	"cysec/internal/config"
	"cysec/internal/mapper"
	"cysec/internal/model"
	"cysec/internal/plugins"
	"cysec/internal/store"
)

// 第三方共享基础设施过滤：CDN/云/公共解析域名命中，目标组织域名放行，
// 单标签主机名与空值过滤
func TestThirdPartyInfrastructure(t *testing.T) {
	thirdParty := []string{
		"server.api.cloudflare.com",
		"cdn.jsdelivr.net",
		"example.cdnhwc1.com",
		"img.alicdn.com",
		"bucket.oss-cn-hangzhou.aliyuncs.com",
		"lb1-1592515027.ap-northeast-1.elb.amazonaws.com",
		"xxx.w.kunlunca.com",
		"vpce-123.cache.amazonaws.com",
		"s3.amazonaws.com",
		"dualstack.xxx.ap-northeast-1.elb.amazonaws.com.",
		"ecs-123.myhuaweicloud.com",
	}
	for _, h := range thirdParty {
		if !mapper.ThirdPartyInfrastructure(h) {
			t.Errorf("第三方基础设施应命中过滤: %s", h)
		}
	}
	own := []string{
		"www.hzpt.edu.cn",
		"mail.example-corp.com",
		"oa.somecompany.cn",
	}
	for _, h := range own {
		if mapper.ThirdPartyInfrastructure(h) {
			t.Errorf("目标域名不应被过滤: %s", h)
		}
	}
	filtered := []string{"", "   ", "ip-10-0-0-1", "localhost", "www."}
	for _, h := range filtered {
		if !mapper.ThirdPartyInfrastructure(h) {
			t.Errorf("空值/单标签应过滤: %q", h)
		}
	}
}

// 证书 SAN 入库：有效域名入库、第三方过滤、通配符取基域名
func TestCertSANCollect(t *testing.T) {
	db, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := New(db, &config.Config{})
	task := &model.ScanTask{ProjectID: 1, Mode: "custom"}
	w := &plugins.WebResult{URL: "https://www.test-corp.example.edu.cn", IP: "192.0.2.10", CertSANs: []string{
		"www.test-corp.example.edu.cn",
		"*.test-corp.example.edu.cn",
		"vpn.test-corp.example.edu.cn",
		"assets.alicdn.com",           // 第三方：过滤
		"s3.amazonaws.com",            // 第三方：过滤
	}}
	e.certSANCollect(task, w)
	rows, _ := db.QueryPage("asset_domains", 1, "", nil, "domain ASC", 50, 0)
	got := map[string]bool{}
	for _, r := range rows {
		got[r["domain"].(string)] = true
		if r["source"] != "cert-san" {
			t.Errorf("来源应为 cert-san: %v", r)
		}
	}
	for _, want := range []string{"www.test-corp.example.edu.cn", "test-corp.example.edu.cn", "vpn.test-corp.example.edu.cn"} {
		if !got[want] {
			t.Errorf("SAN 域名应入库: %s（实际 %v）", want, got)
		}
	}
	if got["assets.alicdn.com"] || got["s3.amazonaws.com"] {
		t.Error("第三方 SAN 不应入库")
	}
}
