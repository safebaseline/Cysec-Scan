package mapper

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cysec/internal/charset"
	"cysec/internal/model"
	"cysec/internal/netproxy"
	"cysec/internal/store"
	"cysec/plugins/builtin"
)

// sharedIPApexThreshold 多租户共享 IP 判定阈值：同一 IP 绑定的不同主体主域数达到该值，
// 判为虚拟主机/CDN 回源等共享基础设施，整 IP 的测绘记录不入库（IP/端口/域名/Web）。
// 单主体多子域（www/mail/sftp 同主域）不受影响
const sharedIPApexThreshold = 5

// urlTrimRootDot 剥离 URL host 段的 DNS 根点（https://www.x.edu.cn./ → https://www.x.edu.cn/）
func urlTrimRootDot(u string) string {
	u = strings.TrimSpace(u)
	scheme := ""
	for _, sp := range []string{"https://", "http://"} {
		if strings.HasPrefix(u, sp) {
			scheme, u = sp, u[len(sp):]
			break
		}
	}
	host, path := u, ""
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		host, path = u[:i], u[i:]
	}
	if host = strings.TrimSuffix(host, "."); host != "" {
		return scheme + host + path
	}
	return u // host 被剥空（异常形态）原样返回
}

// Import 将测绘记录归一化写入资产库（自动去重），返回新增统计。
// 这是「IP 进入空间测绘后自动扩展出 Domain/Port/Service/URL/Web」的核心落库逻辑。
// roots 非空时做域名一致性校验：测绘带回的杂域名（如 IP 上绑定的其他单位域名）不入库，
// 其 IP/端口维度资产保留；URL host 为杂域名时该 Web 资产同样丢弃。
// scope 非空时做资产范围过滤：IP 不在范围（IP/CIDR）整条跳过；域名/URL host 不在范围
// （域名根）仅丢域名维度，IP 维度资产保留——与误报配置（命中即弃）口径相反。
// ImportSharedGate 共享 IP 门禁判定结果（Import 同源判定，供引擎侧过滤流水线回填，
// 避免共享 IP 的租户资产不入库却仍进子域爆破/端口扫描流水线白白消耗配额）
type ImportSharedGate struct {
	SharedIPs map[string]bool // 判定为共享/多租户基础设施的 IP
}

// ImportWithGate 判定 + 入库一体化：与 Import 完全同口径，额外返回共享 IP 门禁结果
func ImportWithGate(st *store.Store, projectID, taskID int64, recs []Record, roots []string, fpIgnored, fpServers, fpTechs, scope []string) (newIPs, newDomains, newPorts, newWebs int, gate ImportSharedGate) {
	newIPs, newDomains, newPorts, newWebs, gate.SharedIPs = importShared(st, projectID, taskID, recs, roots, fpIgnored, fpServers, fpTechs, scope)
	return
}

func Import(st *store.Store, projectID, taskID int64, recs []Record, roots []string, fpIgnored, fpServers, fpTechs, scope []string) (newIPs, newDomains, newPorts, newWebs int) {
	newIPs, newDomains, newPorts, newWebs, _ = importShared(st, projectID, taskID, recs, roots, fpIgnored, fpServers, fpTechs, scope)
	return
}

// importShared 原 Import 全量逻辑 + 共享 IP 判定结果外带
func importShared(st *store.Store, projectID, taskID int64, recs []Record, roots []string, fpIgnored, fpServers, fpTechs, scope []string) (newIPs, newDomains, newPorts, newWebs int, sharedOut map[string]bool) {
	rejected := map[string]bool{}

	// DNS 根点归一：quake 等测绘引擎的 host 字段偶发携带全限定名根点（www.x.edu.cn.），
	// 与常规形态视为同一资产——域名与 URL host 统一剥根点，防止重复资产。
	// 同轮修复标题乱码：测绘引擎偶发把 UTF-8 标题按 CP1252 双重编码
	//（"万业储能"→"ä¸‡ä¸šå‚¨èƒ½"），逆向还原后再入库
	for i := range recs {
		if recs[i].Domain != "" {
			recs[i].Domain = strings.TrimSuffix(recs[i].Domain, ".")
		}
		if recs[i].URL != "" {
			recs[i].URL = urlTrimRootDot(recs[i].URL)
		}
		recs[i].Title = charset.FixMojibake(recs[i].Title)
	}
	// TLS 端口误标 http 归一：测绘引擎记录的 http://host:非80端口 URL，端口实为 TLS
	// 监听的情况极常见（引擎索引里 scheme 标错/网关同时收两种请求）——对非标端口的
	// http URL 做 TLS 握手探测，是 TLS 则切 https 后入库，避免与本地探测的 https 行
	// 形成双行并存（http 行不清除会一直被测绘重新写入）。80 端口不探测（真 http 为主，
	// 逐一握手开销大；ProbeWeb 探测路径已有 400 特征页重试兜底）
	tlsFixed := map[string]string{} // host:port → https URL（同批去重，探测一次）
	for i := range recs {
		u := recs[i].URL
		if !strings.HasPrefix(u, "http://") || recs[i].Port == 0 || recs[i].Port == 80 {
			continue
		}
		hp := net.JoinHostPort(hostOnly(u2host(u)), fmt.Sprint(recs[i].Port))
		if fixed, ok := tlsFixed[hp]; ok {
			if fixed != "" {
				recs[i].URL = fixed
			}
			continue
		}
		if !probeTLS(hp, recs[i].Port) {
			tlsFixed[hp] = "" // 非 TLS：缓存否定结果，同批不再探测
			continue
		}
		fixed := "https://" + u[len("http://"):]
		tlsFixed[hp] = fixed
		recs[i].URL = fixed
	}

	// ── Pass 1：IP 判定（并发 PTR 反查 + 多租户聚合）──
	// ipApex 汇总每个 IP 绑定的主体主域（来自记录的域名/URL host）
	ipApex := map[string]map[string]bool{}
	for _, r := range recs {
		if r.IP == "" || !validIPValue(r.IP) {
			continue
		}
		if ipApex[r.IP] == nil {
			ipApex[r.IP] = map[string]bool{}
		}
		d := r.Domain
		if d == "" && r.URL != "" {
			d = hostOnly(u2host(r.URL))
		}
		if d != "" && !store.IsIPStr(d) {
			ipApex[r.IP][ApexRootOf(d)] = true
		}
	}
	// PTR 反查（并发 10，每 IP 一次；同一批测绘记录常指向同一共享 IP）
	ptrHosts := map[string][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for ip := range ipApex {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			hosts := PTRLookupHosts(ip)
			mu.Lock()
			ptrHosts[ip] = hosts
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	// 判定共享 IP：① PTR 主机名主域互不一致（多主体 PTR）；② 同 IP 绑定 ≥5 个不同
	// 主体主域（单 PTR 的虚拟主机/邮件网关多租户，PTR 判不了时靠聚合兜底）
	sharedIP := map[string]bool{}
	gateLog := []string{}
	for ip, hosts := range ptrHosts {
		if PTRInconsistent(hosts) {
			sharedIP[ip] = true
			gateLog = append(gateLog, ip+"(PTR互不一致:"+strings.Join(hosts, ",")+")")
		}
	}
	for ip, apexes := range ipApex {
		if sharedIP[ip] {
			continue
		}
		if len(apexes) >= sharedIPApexThreshold {
			sharedIP[ip] = true
			ex := make([]string, 0, len(apexes))
			for k := range apexes {
				ex = append(ex, k)
			}
			sort.Strings(ex)
			if len(ex) > 3 {
				ex = ex[:3]
			}
			gateLog = append(gateLog, ip+"(多租户:"+strings.Join(ex, ",")+"…)")
		}
	}

	// ── Pass 2：逐条过滤入库 ──
	for _, r := range recs {
		if r.IP == "" && r.URL == "" && r.Domain == "" {
			continue
		}
		// 误报资产配置：IP/域名/URL 命中即整条跳过（不再入库）
		if r.IP != "" && store.FPAssetIgnored(fpIgnored, "ip", r.IP) {
			continue
		}
		if r.Domain != "" && store.FPAssetIgnored(fpIgnored, "domain", r.Domain) {
			continue
		}
		if r.URL != "" && store.FPAssetIgnored(fpIgnored, "web", r.URL) {
			continue
		}
		// 域名维度 IP 形态占位：测绘引擎（quake/fofa 的 host 字段）偶发返回裸 IP——
		// IP 归 IP 维度资产，域名表不收 IP 形态值
		if r.Domain != "" && store.IsIPStr(r.Domain) {
			if r.IP == "" {
				r.IP = r.Domain // IP 形态「域名」即 IP 本身，转正到 IP 维度
			}
			r.Domain = ""
		}
		// 资产范围过滤：IP 不在收录范围则整条跳过（其端口/Web 均随 IP 越界）
		if r.IP != "" && !store.InAssetScope(scope, "ip", r.IP) {
			continue
		}
		// 无效 IP：测绘平台（FOFA 域名型记录）对无直接绑定的资产用 0.0.0.0/:: 占位——
		// 丢弃 IP/端口维度，保留域名/URL 维度（host 同为占位地址的 URL 一并丢弃）
		if r.IP != "" && !validIPValue(r.IP) {
			r.IP = ""
		}
		if r.URL != "" && isUnspecifiedHost(u2host(r.URL)) {
			r.URL = ""
		}
		// 共享 IP 门禁：PTR 主域互不一致，或同 IP 绑定 ≥5 个不同主体主域（虚拟主机/
		// 邮件网关/CDN 回源多租户）→ 该 IP 判为共享基础设施：
		//   · 无基准根任务（公司名等，无一致性校验兜底）：IP/端口与域名/Web 维度一并丢弃
		//     ——租户域名会随共享 IP 涌入资产库，此处一并无视
		//   · 有基准根任务：域名维度已由一致性校验把关（命中的真实子域保留），仅丢 IP 维度
		if sharedIP[r.IP] {
			if len(roots) == 0 {
				r.URL, r.Domain = "", ""
			} else if r.URL != "" && u2host(r.URL) == r.IP {
				r.URL = "" // 挂在被丢弃 IP 上的 IP 形态 Web 一并丢弃
			}
			r.IP = ""
		}
		// 服务器类型/技术栈过滤：Web 的 Server 头或技术指纹命中配置类型则该 Web 不入库（含合成路径）
		serverBlocked := store.FPServerIgnored(fpServers, r.Server) || store.FPTechIgnored(fpTechs, r.Fingerprint)
		// 域名一致性校验（从后往前逐标签比对；roots 空则放行）
		if r.Domain != "" && !store.DomainMatchesApex(r.Domain, roots) {
			rejected[r.Domain] = true
			r.Domain = ""
		}
		// 资产范围过滤：域名不在收录范围仅丢域名维度（IP 维度已按上面判定放行）
		if r.Domain != "" && !store.InAssetScope(scope, "domain", r.Domain) {
			rejected[r.Domain] = true
			r.Domain = ""
		}
		if r.URL != "" {
			if host := hostOnly(u2host(r.URL)); host != "" && !store.IsIPStr(host) && !store.DomainMatchesApex(host, roots) {
				rejected[host] = true
				r.URL = "" // 杂域名 vhost 站点不入库（后续按 IP 维度重合成）
			}
		}
		// 资产范围过滤：URL host 不在收录范围丢弃该 Web（后续按 IP 维度重合成时已由 IP 判定把关）
		if r.URL != "" && !store.InAssetScope(scope, "web", r.URL) {
			r.URL = ""
		}
		// IP 资产
		if r.IP != "" {
			isNew, err := st.UpsertIP(model.AssetIP{
				ProjectID: projectID, IP: r.IP,
				Network: networkOf(r.IP), Source: r.Provider,
			})
			if err == nil && isNew {
				newIPs++
				st.AddChange(model.AssetChange{ProjectID: projectID, TaskID: taskID, AssetType: "ip", Asset: r.IP, Change: "add", Detail: "测绘发现(" + r.Provider + ")"})
			}
		}
		// 域名资产（含解析 IP 关联）
		if r.Domain != "" {
			isNew, err := st.UpsertDomain(model.AssetDomain{
				ProjectID: projectID, Domain: r.Domain, IP: r.IP, Source: r.Provider,
			})
			if err == nil && isNew {
				newDomains++
				st.AddChange(model.AssetChange{ProjectID: projectID, TaskID: taskID, AssetType: "domain", Asset: r.Domain, Change: "add", Detail: "测绘发现(" + r.Provider + ")"})
			}
		}
		// 端口资产（含服务识别与分拣）
		if r.IP != "" && r.Port > 0 {
			service := r.Service
			if service == "" {
				service = builtin.CategoryOf(r.Port, "")
			}
			isNew, err := st.UpsertPort(model.AssetPort{
				ProjectID: projectID, IP: r.IP, Port: r.Port,
				Protocol: orDefault(r.Protocol, "tcp"), State: "open",
				Service: service, Version: "", Banner: r.Banner(),
				Category: builtin.CategoryOf(r.Port, service), Source: r.Provider,
			})
			if err == nil && isNew {
				newPorts++
				st.AddChange(model.AssetChange{ProjectID: projectID, TaskID: taskID, AssetType: "port",
					Asset: fmt.Sprintf("%s:%d", r.IP, r.Port), Change: "add", Detail: service + " (" + r.Provider + ")"})
			}
		}
		// Web 资产 + URL 资产池
		if !serverBlocked {
			if r.URL == "" {
				// 测绘记录未携带 URL（FOFA 纯 IP 记录的 host 字段为空）时按 HTTP 服务特征合成，
				// 避免"端口已入库而 Web 资产缺失"（Quake/Shodan 解析器自带拼接，此兜底覆盖全部来源）
				r.URL = synthesizeWebURL(r)
			}
			if r.URL != "" {
				r.URL = NormalizeURL(r.URL, r.Port)
				r.Title = html.UnescapeString(r.Title) // 测绘平台返回的标题常含 HTML 实体（&#8211; &amp; 等），入库前按文本语义解码
				webID, isNew, err := st.UpsertWeb(model.AssetWeb{
					ProjectID: projectID, URL: r.URL, IP: r.IP, Domain: r.Domain, Port: r.Port,
					Protocol: schemeOf(r.URL), Title: r.Title, Server: r.Server,
					Tech: r.Fingerprint, Source: r.Provider,
				})
				if err == nil && webID > 0 { // webID=0：项目级删除拉黑，跳过 URL 关联
					if isNew {
						newWebs++
						st.AddChange(model.AssetChange{ProjectID: projectID, TaskID: taskID, AssetType: "web", Asset: r.URL, Change: "add", Detail: r.Title})
						// 测绘导入的新增 Web 资产交实时漏洞扫描器异步执行
						if newWebHandler != nil {
							newWebHandler(projectID, r.URL)
						}
					}
					st.UpsertURL(model.AssetURL{ProjectID: projectID, WebID: webID, URL: r.URL, Source: r.Provider})
				}
			}
		}
	}
	if len(rejected) > 0 {
		names := make([]string, 0, len(rejected))
		for k := range rejected {
			names = append(names, k)
		}
		sort.Strings(names)
		st.LogTask(taskID, "warn", fmt.Sprintf("域名一致性拦截 %d 条（与任务域名不符）：%s", len(names), strings.Join(names, ", ")))
	}
	if len(sharedIP) > 0 {
		sort.Strings(gateLog)
		st.LogTask(taskID, "warn", fmt.Sprintf("共享 IP 门禁拦截 %d 个（多租户特征：同 IP 绑定多主体域名 / PTR 主域互不一致；IP/端口不入库，无基准根任务的域名与 Web 一并不入库）：%s",
			len(sharedIP), strings.Join(gateLog, ", ")))
	}
	sharedOut = sharedIP
	return
}

// PTRLookupHosts 反查 IP 的 PTR 主机名（小写、去尾点）；查询失败或超时（3 秒）返回空
func PTRLookupHosts(ip string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// PTRInconsistent 判断 IP 反查主机名集合的主域是否互不一致（多租户共享 IP 特征）：
// 剔除第三方基础设施命名（CDN/云厂商/公共解析的 PTR 命名不参与归属比对）后，
// 剩余主机名的主域出现两种以上即判不一致——该 IP 为共享资产，应连同反查域名一并
// 丢弃。仅 0/1 种主域、全部为第三方命名或无 PTR 时无法判定，放行
func PTRInconsistent(hosts []string) bool {
	apexSeen := map[string]bool{}
	for _, h := range hosts {
		if ThirdPartyInfrastructure(h) {
			continue
		}
		apexSeen[ApexRootOf(h)] = true
	}
	return len(apexSeen) > 1
}

// ApexRootOf 取域名主域（根域名）：常规取末两标签，双段后缀（com.cn/net.cn/edu.cn 等）
// 取末三；空串原样返回
func ApexRootOf(d string) string {
	dm := strings.Trim(strings.TrimSpace(strings.ToLower(d)), ".")
	if dm == "" {
		return ""
	}
	labels := strings.Split(dm, ".")
	if len(labels) <= 2 {
		return dm
	}
	last2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
	for _, sfx := range []string{"com.cn", "net.cn", "gov.cn", "edu.cn", "org.cn", "ac.cn"} {
		if last2 == sfx {
			return labels[len(labels)-3] + "." + last2
		}
	}
	return last2
}

// Banner 生成简短 Banner 摘要（便于溯源）
// commonWebPorts 服务识别未标注 http 时的常见 Web 端口兜底
var commonWebPorts = map[int]bool{
	80: true, 443: true, 3000: true, 5000: true, 7001: true, 8000: true, 8080: true,
	8081: true, 8088: true, 8443: true, 8888: true, 9000: true, 9090: true, 10000: true,
}

// synthesizeWebURL 记录未携带 URL 时按 HTTP 服务特征合成 URL；
// 非 HTTP 特征返回空（不生成 Web 资产）。域名优先（vhost 语义），无域名用 IP。
// 协议判定：标题/服务明确是 https（含"plain HTTP request was sent to HTTPS port"这类
// 400 特征标题）直接定 https；其余返回裸 host[:port]，交给 NormalizeURL 做 TLS 探测定协议，
// 避免 TLS 跑在非常用端口上被误落为 http。
func synthesizeWebURL(r Record) string {
	svc := strings.ToLower(r.Service)
	title := strings.ToLower(r.Title)
	titleHint := strings.Contains(title, "plain http request was sent to https port") ||
		strings.Contains(title, "client sent a http request to https server")
	// 400 特征标题本身就是 HTTP(S) 服务证据，可独立通过入口判定
	if !strings.Contains(svc, "http") && !commonWebPorts[r.Port] && !titleHint {
		return ""
	}
	httpsHint := r.Port == 443 || r.Port == 8443 || r.Port == 4433 ||
		strings.Contains(svc, "https") || titleHint
	host := r.Domain
	if host == "" {
		host = r.IP
	}
	if host == "" {
		return ""
	}
	if r.Port > 0 && r.Port != 80 && !(r.Port == 443 && httpsHint) {
		host = fmt.Sprintf("%s:%d", host, r.Port)
	}
	if httpsHint {
		return "https://" + host
	}
	return host // 裸 host[:port]：NormalizeURL 按 TLS 握手结果补协议前缀
}

func (r Record) Banner() string {
	parts := []string{}
	if r.Title != "" {
		parts = append(parts, "title: "+r.Title)
	}
	if r.Fingerprint != "" {
		parts = append(parts, "fp: "+r.Fingerprint)
	}
	return strings.Join(parts, " | ")
}

// NormalizeURL 保证 URL 以 http:// 或 https:// 开头。
// 端口为 443/8443/4433 直接判定 https；非标准端口用 TLS 握手探测（握手成功=https，失败=http），
// 探测超时 3 秒，走全局代理。
func NormalizeURL(u string, port int) string {
	u = strings.TrimSpace(u)
	if u == "" || strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return u
	}
	scheme := "http"
	if port == 443 || port == 8443 || port == 4433 || probeTLS(u, port) {
		scheme = "https"
	}
	return scheme + "://" + u
}

// probeTLS 对 host:port 做一次 TLS 握手，成功返回 true
func probeTLS(host string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	h := u2host(host)
	if i := strings.LastIndex(h, ":"); i > 0 {
		// URL 自带端口时拆掉（避免 host:port:port）；IPv6 字面量端口同样命中，裸 IPv6 无端口不匹配数字后缀不受影响
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			h = h[:i]
		}
	}
	if h == "" {
		return false
	}
	addr := net.JoinHostPort(h, fmt.Sprint(port))
	conn, err := netproxy.TLSDial(addr, 3*time.Second, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func u2host(u string) string {
	// 去掉可能存在的 scheme 前缀与路径
	u = strings.TrimPrefix(strings.TrimPrefix(u, "http://"), "https://")
	if i := strings.Index(u, "/"); i > 0 {
		u = u[:i]
	}
	return u
}

func networkOf(ip string) string {
	if n := net.ParseIP(ip); n != nil && (n.IsLoopback() || n.IsPrivate() || n.IsLinkLocalUnicast()) {
		return "private"
	}
	return "public"
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func schemeOf(u string) string {
	if strings.HasPrefix(u, "https") {
		return "https"
	}
	return "http"
}

// newWebHandler 新增 Web 资产回调：由 main 注入引擎的实时漏洞扫描入口
// （mapper 不能直接依赖 engine——engine 已依赖 mapper，反向会成环）
var newWebHandler func(projectID int64, url string)

// SetNewWebHandler 注册新增 Web 资产回调（传入 nil 表示停用）
func SetNewWebHandler(fn func(projectID int64, url string)) { newWebHandler = fn }

// hostOnly 去掉 host:port 形态的端口部分（拦截日志与判定使用纯域名）
func hostOnly(h string) string {
	if hp, _, err := net.SplitHostPort(h); err == nil {
		return hp
	}
	return h
}

// validIPValue 是否为可入库的有效单播地址（排除解析失败与 0.0.0.0/:: 未指定地址）
func validIPValue(s string) bool {
	ip := net.ParseIP(hostOnly(strings.TrimSpace(s)))
	return ip != nil && !ip.IsUnspecified()
}

// isUnspecifiedHost host 形态值（可能带端口）是否为未指定地址（0.0.0.0/::）
func isUnspecifiedHost(h string) bool {
	ip := net.ParseIP(hostOnly(h))
	return ip != nil && ip.IsUnspecified()
}
