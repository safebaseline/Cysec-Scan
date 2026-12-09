// seeddemo 演示数据播种：向 SQLite 库写入一套完整虚构演示数据（TEST-NET 文档地址段
// 203.0.113.x / 198.51.100.x + xingchen.example.com 保留域名），用于 README 截图与本地
// 体验。不含任何真实资产/凭据；任务只播 done/canceled 状态（pending/running 会被引擎
// 自动执行，虚构目标会触发真实出站探测）。全部经 store 公共 API 写入（SQL 参数化）。
package main

import (
	"flag"
	"fmt"
	"os"

	"cysec/internal/model"
	"cysec/internal/store"
)

func must(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "播种失败[%s]: %v\n", what, err)
		os.Exit(1)
	}
}

func main() {
	dbPath := flag.String("db", "", "SQLite 数据库路径（须与 cysec 服务配置一致）")
	flag.Parse()
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "用法: seeddemo -db <path-to-sqlite>")
		os.Exit(1)
	}
	s, err := store.Open(*dbPath)
	must(err, "打开数据库")
	defer s.Close()

	pid, err := s.CreateProject(&model.Project{
		Name:        "星辰科技 · 互联网暴露面",
		Description: "演示项目（虚构数据，用于 README 截图与功能体验）",
	})
	must(err, "创建项目")

	// ---------- IP 资产 ----------
	ips := []model.AssetIP{
		{ProjectID: pid, IP: "203.0.113.10", Network: "public", Alive: true, ProbeMethod: "icmp", LatencyMs: 12, RiskScore: 35, Source: "子域名解析"},
		{ProjectID: pid, IP: "203.0.113.11", Network: "public", Alive: true, ProbeMethod: "icmp", LatencyMs: 25, RiskScore: 72, Source: "空间测绘"},
		{ProjectID: pid, IP: "203.0.113.12", Network: "public", Alive: true, ProbeMethod: "tcp", LatencyMs: 18, RiskScore: 58, Source: "空间测绘"},
		{ProjectID: pid, IP: "203.0.113.13", Network: "public", Alive: true, ProbeMethod: "icmp", LatencyMs: 40, RiskScore: 90, Source: "端口扫描"},
		{ProjectID: pid, IP: "198.51.100.20", Network: "public", Alive: true, ProbeMethod: "icmp", LatencyMs: 31, RiskScore: 24, Source: "子域名解析"},
		{ProjectID: pid, IP: "192.0.2.5", Network: "public", Alive: true, ProbeMethod: "tcp", LatencyMs: 9, RiskScore: 15, Source: "搜索引擎"},
	}
	for _, ip := range ips {
		_, err := s.UpsertIP(ip)
		must(err, "IP "+ip.IP)
	}

	// ---------- 域名资产 ----------
	domains := []model.AssetDomain{
		{ProjectID: pid, Domain: "xingchen.example.com", IP: "203.0.113.10", Source: "任务输入"},
		{ProjectID: pid, Domain: "www.xingchen.example.com", CNAME: "cdn.xingchen-cdn.example.net", IP: "203.0.113.10", Source: "子域名爆破"},
		{ProjectID: pid, Domain: "oa.xingchen.example.com", IP: "203.0.113.11", Source: "子域名爆破"},
		{ProjectID: pid, Domain: "mail.xingchen.example.com", IP: "198.51.100.20", Source: "证书透明度"},
		{ProjectID: pid, Domain: "vpn.xingchen.example.com", IP: "203.0.113.13", Source: "空间测绘"},
		{ProjectID: pid, Domain: "test.xingchen.example.com", IP: "203.0.113.12", Source: "搜索引擎"},
	}
	for _, d := range domains {
		_, err := s.UpsertDomain(d)
		must(err, "域名 "+d.Domain)
	}

	// ---------- 端口资产 ----------
	ports := []model.AssetPort{
		{ProjectID: pid, IP: "203.0.113.10", Port: 443, Protocol: "tcp", State: "open", Service: "https", Version: "nginx 1.24.0", Banner: "nginx", Category: "Web 服务器", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.10", Port: 22, Protocol: "tcp", State: "open", Service: "ssh", Version: "OpenSSH 9.6", Category: "远程接入", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.11", Port: 443, Protocol: "tcp", State: "open", Service: "https", Version: "Apache httpd 2.4.49", Category: "Web 服务器", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.11", Port: 8080, Protocol: "tcp", State: "open", Service: "http", Version: "Apache Tomcat 8.5.61", Category: "开发测试", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.12", Port: 3306, Protocol: "tcp", State: "open", Service: "mysql", Version: "MySQL 5.7.44", Banner: "MySQL Community Server (GPL)", Category: "数据库", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.12", Port: 6379, Protocol: "tcp", State: "open", Service: "redis", Version: "Redis 6.2.6", Category: "数据库", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.13", Port: 443, Protocol: "tcp", State: "open", Service: "https", Version: "", Category: "VPN 网关", Source: "端口扫描"},
		{ProjectID: pid, IP: "203.0.113.13", Port: 3389, Protocol: "tcp", State: "open", Service: "rdp", Version: "", Category: "远程接入", Source: "端口扫描"},
		{ProjectID: pid, IP: "198.51.100.20", Port: 25, Protocol: "tcp", State: "open", Service: "smtp", Version: "Postfix", Category: "邮件服务", Source: "端口扫描"},
		{ProjectID: pid, IP: "192.0.2.5", Port: 443, Protocol: "tcp", State: "open", Service: "https", Version: "nginx 1.20.1", Category: "Web 服务器", Source: "端口扫描"},
	}
	for _, p := range ports {
		_, err := s.UpsertPort(p)
		must(err, "端口")
	}

	// ---------- Web 资产 ----------
	webs := []model.AssetWeb{
		{ProjectID: pid, URL: "https://www.xingchen.example.com/", IP: "203.0.113.10", Domain: "www.xingchen.example.com", Port: 443, Protocol: "https", StatusCode: 200, Title: "星辰科技集团 - 官方门户", Server: "nginx", ContentType: "text/html", RespSize: 52318, Tech: "Nginx,Vue", Source: "Web探测"},
		{ProjectID: pid, URL: "https://oa.xingchen.example.com/", IP: "203.0.113.11", Domain: "oa.xingchen.example.com", Port: 443, Protocol: "https", StatusCode: 200, Title: "星辰协同办公平台 - 登录", Server: "Apache-Coyote/1.1", ContentType: "text/html", RespSize: 8122, Tech: "JSP,Shiro 1.2.4", Source: "Web探测"},
		{ProjectID: pid, URL: "https://mail.xingchen.example.com/", IP: "198.51.100.20", Domain: "mail.xingchen.example.com", Port: 443, Protocol: "https", StatusCode: 200, Title: "星辰企业邮箱", Server: "nginx", ContentType: "text/html", RespSize: 15403, Tech: "PHP 7.4", Source: "Web探测"},
		{ProjectID: pid, URL: "https://vpn.xingchen.example.com/", IP: "203.0.113.13", Domain: "vpn.xingchen.example.com", Port: 443, Protocol: "https", StatusCode: 200, Title: "SSL VPN - 资源访问入口", Server: "", ContentType: "text/html", RespSize: 4301, Tech: "", Source: "Web探测"},
		{ProjectID: pid, URL: "http://test.xingchen.example.com:8080/", IP: "203.0.113.12", Domain: "test.xingchen.example.com", Port: 8080, Protocol: "http", StatusCode: 200, Title: "接口文档（Swagger UI）- 测试环境", Server: "Apache-Coyote/1.1", ContentType: "text/html", RespSize: 27650, Tech: "Swagger,Tomcat", Source: "Web探测"},
	}
	for _, w := range webs {
		_, _, err := s.UpsertWeb(w)
		must(err, "Web "+w.URL)
	}

	// ---------- 技术指纹 ----------
	fps := []model.AssetFingerprint{
		{ProjectID: pid, WebURL: "https://www.xingchen.example.com/", Category: "web_server", Name: "Nginx", Detail: "1.24.0"},
		{ProjectID: pid, WebURL: "https://www.xingchen.example.com/", Category: "frontend", Name: "Vue.js", Detail: "3.x"},
		{ProjectID: pid, WebURL: "https://oa.xingchen.example.com/", Category: "framework", Name: "Apache Shiro", Detail: "1.2.4（rememberMe）"},
		{ProjectID: pid, WebURL: "https://oa.xingchen.example.com/", Category: "web_server", Name: "Tomcat", Detail: "8.5.61"},
		{ProjectID: pid, WebURL: "https://mail.xingchen.example.com/", Category: "web_server", Name: "PHP", Detail: "7.4.29"},
		{ProjectID: pid, WebURL: "http://test.xingchen.example.com:8080/", Category: "cms", Name: "Swagger UI", Detail: "3.52.5"},
	}
	for _, f := range fps {
		must(s.UpsertFingerprint(f), "指纹 "+f.Name)
	}

	// ---------- 漏洞（含请求/响应报文演示）----------
	reqOA := "GET /oa/;rememberMe=deleteMe HTTP/1.1\r\nHost: oa.xingchen.example.com\r\nUser-Agent: CysecScan/1.0 (authorized-scan)\r\nCookie: rememberMe=PHN0cmVhbT4...\r\n\r\n"
	respOA := "HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\nSet-Cookie: rememberMe=deleteMe; Path=/oa\r\nContent-Type: text/html\r\n\r\n<html><body>登录</body></html>"
	vulns := []model.Vulnerability{
		{ProjectID: pid, VulnID: "CVE-2021-44228", Name: "Apache Log4j2 远程代码执行（JNDI 注入）", Severity: "critical", IP: "203.0.113.11", Domain: "oa.xingchen.example.com", Port: 443, URL: "https://oa.xingchen.example.com/oa/", Service: "https", Component: "Log4j 2.14.1", Description: "Log4j2 JNDI Lookup 功能可被远程攻击者利用执行任意代码，影响全部使用 log4j-core < 2.15.0 的应用。", Solution: "升级 log4j-core 至 2.17.1 及以上；或移除 JndiLookup 类。", Evidence: "https://oa.xingchen.example.com/oa/", Request: reqOA, Response: respOA, Scanner: "nuclei-engine"},
		{ProjectID: pid, VulnID: "CVE-2016-4437", Name: "Apache Shiro 反序列化（rememberMe AES 密钥）", Severity: "high", IP: "203.0.113.11", Domain: "oa.xingchen.example.com", Port: 443, URL: "https://oa.xingchen.example.com/oa/", Service: "https", Component: "Shiro 1.2.4", Description: "Shiro 1.2.4 默认 AES-CBC 密钥（kPH+bIxk5D2deZiIxcaaaA==）公开，rememberMe Cookie 可被构造反序列化 payload。", Solution: "升级 Shiro 至 1.4.2+ 并更换自定义密钥。", Evidence: "https://oa.xingchen.example.com/oa/", Request: reqOA, Response: respOA, Scanner: "nuclei-engine"},
		{ProjectID: pid, VulnID: "CVE-2022-22965", Name: "Spring Framework 远程代码执行（Spring4Shell）", Severity: "high", IP: "203.0.113.12", Domain: "test.xingchen.example.com", Port: 8080, URL: "http://test.xingchen.example.com:8080/api/", Service: "http", Component: "Spring 5.3.16", Description: "Spring MVC 数据绑定可写入 ClassLoader 属性，JDK9+ 环境下可导致远程代码执行。", Solution: "升级 Spring 至 5.3.18+ / 5.2.20+，或升级 Tomcat。", Evidence: "http://test.xingchen.example.com:8080/api/", Request: "GET /api/?class.module.classLoader.URLs HTTP/1.1\r\nHost: test.xingchen.example.com:8080\r\n\r\n", Response: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[\"file:/opt/app/classes/\"]", Scanner: "nuclei-engine"},
		{ProjectID: pid, VulnID: "swagger-api-unauthenticated", Name: "Swagger API 文档未授权访问", Severity: "medium", IP: "203.0.113.12", Domain: "test.xingchen.example.com", Port: 8080, URL: "http://test.xingchen.example.com:8080/v2/api-docs", Service: "http", Component: "Swagger UI 3.52.5", Description: "API 文档接口未鉴权即对外暴露，攻击者可枚举全部接口与参数，扩大攻击面。", Solution: "生产/测试环境关闭 Swagger，或加访问鉴权。", Evidence: "http://test.xingchen.example.com:8080/v2/api-docs", Request: "GET /v2/api-docs HTTP/1.1\r\nHost: test.xingchen.example.com:8080\r\n\r\n", Response: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"swagger\":\"2.0\",\"paths\":{\"/api/user/list\":{...}}}", Scanner: "nuclei-engine"},
		{ProjectID: pid, VulnID: "missing-cookie-samesite-strict", Name: "Cookie 缺少 SameSite 属性", Severity: "low", IP: "203.0.113.10", Domain: "www.xingchen.example.com", Port: 443, URL: "https://www.xingchen.example.com/", Service: "https", Component: "Nginx 1.24.0", Description: "会话 Cookie 未设置 SameSite=Strict，存在 CSRF 风险。", Solution: "为会话 Cookie 增加 SameSite=Strict 与 HttpOnly。", Evidence: "https://www.xingchen.example.com/", Request: "GET / HTTP/1.1\r\nHost: www.xingchen.example.com\r\n\r\n", Response: "HTTP/1.1 200 OK\r\nSet-Cookie: session=eyJhbGci...; Path=/\r\n\r\n<html>...</html>", Scanner: "nuclei-engine"},
		{ProjectID: pid, VulnID: "nginx-version-disclosure", Name: "Nginx 版本信息暴露", Severity: "info", IP: "203.0.113.13", Domain: "vpn.xingchen.example.com", Port: 443, URL: "https://vpn.xingchen.example.com/", Service: "https", Component: "Nginx 1.20.1", Description: "响应头 Server 字段暴露精确版本，便于攻击者匹配已知漏洞。", Solution: "server_tokens off;", Evidence: "https://vpn.xingchen.example.com/", Request: "GET / HTTP/1.1\r\nHost: vpn.xingchen.example.com\r\n\r\n", Response: "HTTP/1.1 200 OK\r\nServer: nginx/1.20.1\r\n\r\n<html>...</html>", Scanner: "nuclei-engine"},
	}
	for i, v := range vulns {
		id, _, err := s.UpsertVuln(v)
		must(err, "漏洞 "+v.VulnID)
		// 标记演示：首条实报、末条误报、其余未标记
		if i == 0 {
			must(s.SetVulnMark(id, "confirmed"), "标记实报")
		}
		if i == len(vulns)-1 {
			must(s.SetVulnMark(id, "false_positive"), "标记误报")
		}
	}

	// ---------- 弱点 ----------
	weaknesses := []model.Weakness{
		{ProjectID: pid, WebURL: "https://oa.xingchen.example.com/", PageURL: "https://oa.xingchen.example.com/news/1042.html", PageTitle: "公司新闻", Type: "darklink", URL: "https://win-example.example.net/casino", Anchor: "热门娱乐城", StatusCode: 200, Detail: "页面被植入指向赌博站点的暗链（隐藏锚文本）", Severity: "high", Context: "<div style=\"display:none\"><a href=\"...\">热门娱乐城</a></div>", CreatedAt: "2026-11-18 10:22:31"},
		{ProjectID: pid, WebURL: "http://test.xingchen.example.com:8080/", PageURL: "http://test.xingchen.example.com:8080/docs/", PageTitle: "帮助文档", Type: "brokenlink", URL: "http://test.xingchen.example.com:8080/docs/v1/index.html", Anchor: "旧版接口文档", StatusCode: 404, Detail: "链接目标返回 404", Severity: "low", Context: "<a href=\"/docs/v1/index.html\">旧版接口文档</a>", CreatedAt: "2026-11-18 10:23:05"},
		{ProjectID: pid, WebURL: "https://www.xingchen.example.com/", PageURL: "https://www.xingchen.example.com/about/hr.html", PageTitle: "人才招聘", Type: "sensword", URL: "https://www.xingchen.example.com/", Anchor: "", StatusCode: 200, Detail: "命中敏感词：内部系统（招聘页面提及内网系统名称）", Severity: "medium", Evidence: "…接入 内部系统 career-portal 即可查询面试进度…", CreatedAt: "2026-11-18 10:24:12"},
		{ProjectID: pid, WebURL: "https://mail.xingchen.example.com/", PageURL: "https://mail.xingchen.example.com/help/config.html", PageTitle: "客户端配置指引", Type: "wih", URL: "https://mail.xingchen.example.com/help/config.html", Anchor: "", StatusCode: 200, Detail: "Web 信息猎人命中邮箱账号泄露特征", Severity: "medium", Evidence: "备用收发账号：it_backup@xingchen.example.com / 口令见附件", Context: "<code>it_backup@xingchen.example.com</code>", CreatedAt: "2026-11-18 10:25:40"},
	}
	for _, w := range weaknesses {
		_, err := s.UpsertWeakness(w)
		must(err, "弱点 "+w.Type)
	}

	// ---------- 扫描任务（仅 done/canceled，避免引擎自动执行）----------
	t1, err := s.CreateTask(&model.ScanTask{ProjectID: pid, Name: "全网暴露面测绘 · 周期", Mode: "deep", Targets: "xingchen.example.com", TargetType: "domain", Ports: "", Concurrency: 8, TimeoutSec: 6, Priority: 5, ScanInterval: "24h", Phases: "collect,portscan,vulnscan,weakness", CreatedBy: "admin"})
	must(err, "任务1")
	must(s.UpdateTask(t1, map[string]any{"status": "done", "progress": 100, "started_at": "2026-11-23 02:00:00", "ended_at": "2026-11-23 04:12:47"}), "任务1状态")
	for _, line := range []string{
		"任务开始：目标 xingchen.example.com（深度模式）",
		"子域名爆破：发现 6 个子域名，新增 4 个解析 IP",
		"端口扫描：5 台存活主机，发现 10 个开放端口",
		"漏洞检测：nuclei 引擎 548 条规则，检出 6 个漏洞",
		"弱点检测：暗链 1 · 失效链接 1 · 敏感词 1 · WIH 1",
		"任务完成：耗时 2h12m47s",
	} {
		s.LogTask(t1, "info", line)
	}
	t2, err := s.CreateTask(&model.ScanTask{ProjectID: pid, Name: "OA 系统专项检测", Mode: "standard", Targets: "https://oa.xingchen.example.com", TargetType: "url", Ports: "", Concurrency: 8, TimeoutSec: 6, Priority: 8, Phases: "vulnscan,weakness", CreatedBy: "admin"})
	must(err, "任务2")
	must(s.UpdateTask(t2, map[string]any{"status": "done", "progress": 100, "started_at": "2026-11-21 22:30:00", "ended_at": "2026-11-21 22:51:18"}), "任务2状态")
	for _, line := range []string{
		"任务开始：目标 https://oa.xingchen.example.com",
		"Web 指纹：Tomcat 8.5.61 · Shiro 1.2.4",
		"检出 CVE-2021-44228（critical）",
		"检出 CVE-2016-4437（high）",
		"任务完成：耗时 21m18s",
	} {
		s.LogTask(t2, "info", line)
	}
	t3, err := s.CreateTask(&model.ScanTask{ProjectID: pid, Name: "测试环境域名收集", Mode: "quick", Targets: "test.xingchen.example.com", TargetType: "domain", Ports: "", Concurrency: 8, TimeoutSec: 5, Priority: 3, Phases: "collect", CreatedBy: "operator"})
	must(err, "任务3")
	must(s.UpdateTask(t3, map[string]any{"status": "canceled", "progress": 30, "started_at": "2026-11-22 09:10:00", "ended_at": "2026-11-22 09:14:02"}), "任务3状态")
	s.LogTask(t3, "info", "任务开始：目标 test.xingchen.example.com")
	s.LogTask(t3, "warn", "用户手动取消任务")

	// ---------- 资产变化 ----------
	changes := []model.AssetChange{
		{ProjectID: pid, TaskID: t1, AssetType: "domain", Asset: "vpn.xingchen.example.com", Change: "新增", Detail: "空间测绘新发现"},
		{ProjectID: pid, TaskID: t1, AssetType: "port", Asset: "203.0.113.12:6379", Change: "新增", Detail: "Redis 6.2.6 首次发现开放"},
		{ProjectID: pid, TaskID: t1, AssetType: "web", Asset: "https://test.xingchen.example.com:8080/", Change: "新增", Detail: "测试环境接口文档暴露"},
		{ProjectID: pid, TaskID: t2, AssetType: "vuln", Asset: "CVE-2021-44228", Change: "新增", Detail: "OA 系统 Log4j2 RCE"},
		{ProjectID: pid, TaskID: t2, AssetType: "web", Asset: "https://old.xingchen.example.com/", Change: "移除", Detail: "连续 3 次探测无响应"},
	}
	for _, c := range changes {
		s.AddChange(c)
	}

	// ---------- 控制台日志 ----------
	s.InsertConsoleLogs([]string{
		"[测绘] fofa 查询 domain=\"xingchen.example.com\" 返回 23 条",
		"[测绘] quake 查询 domain:\"xingchen.example.com\" 返回 41 条",
		"[子域名] 爆破词表 5000 条，发现 6 个有效子域名",
		"[存活] 203.0.113.0/24 探测完成，6 台存活",
		"[端口] 203.0.113.12:6379 → Redis 6.2.6",
		"[Web] https://oa.xingchen.example.com/ → 200 星辰协同办公平台 - 登录",
		"[nuclei] 检出 CRITICAL CVE-2021-44228 oa.xingchen.example.com",
		"[nuclei] soft-404 误报抑制：vpn 站点基准响应一致，丢弃 2 条",
		"[弱点] WIH 命中：mail 站点配置页泄露备用邮箱账号",
		"[任务] #1 全网暴露面测绘 · 周期 完成（2h12m47s）",
	})

	fmt.Printf("演示数据播种完成：项目 ID=%d\n", pid)
}
