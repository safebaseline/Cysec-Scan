// Package engine 资产关联发现：反向 DNS 与 TLS 证书 SAN 补充域名线索
//（测绘技术路线 4.2 IP→URL 流程第 3 步：反向 DNS 补充域名；2.5 证书关联分析）。
// 所有线索在入库前过滤第三方共享基础设施（CDN/云托管/公共解析），避免
// "共享证书/共享 IP 导致无关资产混入"。
package engine

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"cysec/internal/mapper"
	"cysec/internal/model"
	"cysec/internal/plugins"
	"cysec/internal/store"
)

// thirdPartySuffixes 判定已下沉 mapper.ThirdPartyInfrastructure（测绘入库与关联发现共用）

// reverseDNSCollect 反向 DNS（PTR）域名发现：对已确认 IP 做 PTR 反查，
// 主机名即该 IP 关联的域名线索（技术路线 4.2 第 3 步）。第三方基础设施
// 主机名（云厂商内部命名/公共解析）过滤，仅保留疑似目标组织域名入库。
func (e *Engine) reverseDNSCollect(task *model.ScanTask, ips []string) {
	if !phaseOn(task, "collect") || len(ips) == 0 {
		return
	}
	ctx := context.Background()
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := 0
	filtered := 0
	seen := map[string]bool{}
	for _, ip := range ips {
		if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
			continue // 仅公网 IPv4 有业务价值的 PTR（IPv6 PTR 噪声大）
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			names, err := net.DefaultResolver.LookupAddr(rctx, ip)
			if err != nil || len(names) == 0 {
				return
			}
			hosts := make([]string, 0, len(names))
			for _, n := range names {
				if n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")); n != "" {
					hosts = append(hosts, n)
				}
			}
			// IP 反查门禁（与测绘入库同口径）：反查主机名主域互不一致（多租户共享 IP）
			// 时，该 IP 的反查域名整组丢弃，IP 维度由测绘入库侧同一门禁丢弃
			if mapper.PTRInconsistent(hosts) {
				mu.Lock()
				filtered += len(hosts)
				mu.Unlock()
				return
			}
			for _, host := range hosts {
				if mapper.ThirdPartyInfrastructure(host) || store.IsIPStr(host) {
					mu.Lock()
					filtered++
					mu.Unlock()
					continue
				}
				// 主域校验：PTR 域名与任务基准根不一致时丢弃（任务含域名目标时生效）
				if !store.DomainMatchesApex(host, apexRootsOf(task)) {
					mu.Lock()
					filtered++
					mu.Unlock()
					continue
				}
				// 误报资产配置 / 资产范围配置：与子域名收集同规则（命中不入库、范围外不入库）
				if store.FPAssetIgnored(task.FPIgnores, "domain", host) || !store.InAssetScope(task.ScopeIncludes, "domain", host) {
					mu.Lock()
					filtered++
					mu.Unlock()
					continue
				}
				if _, err := e.store.UpsertDomain(model.AssetDomain{
					ProjectID: task.ProjectID, Domain: host, IP: ip, Source: "reverse-dns",
				}); err == nil {
					mu.Lock()
					found++
					mu.Unlock()
				}
				break // 每个取首个有效线索即可（多 PTR 常为同一主机）
			}
		}(ip)
	}
	wg.Wait()
	if found+filtered > 0 {
		e.store.LogTask(task.ID, "info", "反向 DNS 域名发现：解析 IP "+
			itoa(len(seen))+" 个，域名线索入库 "+itoa(found)+" 条（过滤第三方基础设施 "+itoa(filtered)+" 条）")
	}
}

// certSANCollect TLS 证书 SAN 域名发现（技术路线 2.5 证书关联）：
// 站点证书 SAN 中出现的域名与该站点由同一证书承载，是强关联线索。
// 第三方共享证书（CDN/云网关的多租户证书）过滤后入库。
func (e *Engine) certSANCollect(task *model.ScanTask, w *plugins.WebResult) {
	if len(w.CertSANs) == 0 {
		return
	}
	found, filtered := 0, 0
	for _, san := range w.CertSANs {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(san), "."))
		host = strings.TrimPrefix(host, "*.") // 通配符域取基域名
		if mapper.ThirdPartyInfrastructure(host) {
			filtered++
			continue
		}
		// 误报资产配置 / 资产范围配置：与子域名收集同规则（命中不入库、范围外不入库）
		if store.FPAssetIgnored(task.FPIgnores, "domain", host) || !store.InAssetScope(task.ScopeIncludes, "domain", host) {
			filtered++
			continue
		}
		if _, err := e.store.UpsertDomain(model.AssetDomain{
			ProjectID: task.ProjectID, Domain: host, IP: w.IP, Source: "cert-san",
		}); err == nil {
			found++
		}
	}
	if found > 0 {
		e.store.LogTask(task.ID, "info", "证书关联发现 "+w.URL+"：SAN 域名入库 "+itoa(found)+
			" 条（过滤第三方 "+itoa(filtered)+" 条），已入域名资产待后续解析验证")
	}
}

// itoa 轻量整型转字符串（避免仅为日志引入额外 import 路径）
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

var _ = store.NowLocal // 保持 store 引用（关联发现入库与既有口径一致）
