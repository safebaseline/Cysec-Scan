package mapper

import "strings"

// thirdPartySuffixes 第三方共享基础设施后缀：这些域名属于 CDN/云厂商/公共服务商，
// 出现在 PTR/SAN/CNAME 中只说明目标使用了第三方设施，不构成资产归属线索。
// （原 engine/correlation.go 内部表下沉至此，测绘入库与关联发现两侧共用）
var thirdPartySuffixes = []string{
	// CDN
	"cdn.cloudflare.net", "cloudflare.com", "cloudflare.net", "cloudflareinsights.com",
	"akamaiedge.net", "akamai.net", "edgekey.net", "edgesuite.net",
	"fastly.net", "fastlylb.net",
	"cdnhwc1.com", "cdnhwc2.com", "hwclouds.com", "myhuaweicloud.com",
	"cdngslb.com", "dnsv1.com", "dnsv2.com", "qcloud.com", "tencentcloud.com", "tencentcs.com", "myqcloud.com",
	"alikunlun.com", "alicdn.com", "aliyuncs.com", "kunlunca.com", "aliyun.com", "tbcdn.cn", "aliexpress.com",
	"cdn.dnsv1.com", "cdntip.com", "qiniudns.com", "qiniucdn.com", "qbox.me",
	"volccdn.com", "volces.com", "bytecdn.cn", "bytecdnapi.com", "zjcdn.com",
	"wangsu.com", "wscdns.com", "cdn20.com", "cdngslb.net", "ourwebpic.com",
	"cdntips.com", "cdnhwc.net", "bsclinux.cn", "cfcdn.cc.", "ccgslb.net", "cdn20.com",
	"cdn111.com", "kunlun.com", "tlvcdn.com", "cdn.txcdn.com", "ourdvs.com",
	"jsdelivr.net", "unpkg.com", "cdnjs.com", "bootcdn.net", "bdstatic.com", "bdimg.com",
	"cdn.staticfile.org", "staticfile.org",
	// 云厂商公共设施（对象存储/负载均衡/网关）
	"amazonaws.com", "awsdns", "elb.amazonaws.com", "cloudfront.net",
	"azureedge.net", "azurewebsites.net", "azure.com", "trafficmanager.net",
	"googleusercontent.com", "gstatic.com", "appspot.com",
	"herokuapp.com", "vercel.app", "netlify.app", "netlify.com", "github.io", "gitlab.io", "pages.dev",
	"wpengine.com", "cloudwaysapps.com",
	// 公共解析/PTR 基础设施
	"google.com", "googledns.com", "opendns.com", "dnspod.com", "dns-pod.com",
}

// ThirdPartyInfrastructure 判断主机名是否命中第三方共享基础设施后缀（含子域）。
// 线性扫描：表规模 ~60、调用频率为每线索一次，足够快；命中后用于过滤与标注
func ThirdPartyInfrastructure(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || !strings.Contains(h, ".") {
		return true // 单标签主机名（如 "ip-10-0-0-1"）不是可用的域名线索，视同过滤
	}
	for _, suf := range thirdPartySuffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}
