package store

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// 资产范围过滤配置（项目级）：与误报资产配置（排除）相反的收录白名单。
// 配置非空时仅收录命中的资产：IP（含 CIDR 网段）与主域名（域名根，含全部子域）；
// 配置为空=不限制。数字资产（小程序/公众号/APP）按公司维度采集，不在此范围内。

// GetScopeAssets 读取项目的资产范围配置
func (s *Store) GetScopeAssets(projectID int64) []string {
	if saved, _ := s.GetSetting(scopeKey(projectID)); saved != "" {
		var items []string
		if json.Unmarshal([]byte(saved), &items) == nil {
			return items
		}
	}
	return nil
}

// SetScopeAssets 保存项目的资产范围配置
func (s *Store) SetScopeAssets(projectID int64, items []string) error {
	data, _ := json.Marshal(items)
	return s.SetSetting(scopeKey(projectID), string(data))
}

func scopeKey(projectID int64) string { return "scope_assets:" + strconv.FormatInt(projectID, 10) }

// InAssetScope 判定资产是否在收录范围内（entries 为空=不限制，全部放行）。
// kind: ip/domain/web/url/port。条目支持：IP、CIDR（如 192.0.2.0/24）、域名根（后缀匹配，含全部子域）。
// 两个维度相互独立：IP 条目只管 IP 维度资产（IP/端口/IP 形态 Web），域名条目只管域名维度
// 资产（域名/子域/域名形态 Web）；某维度未配置条目即该维度不限制——只配域名时任务域名
// 解析出的 IP 不会被误拦，只配 IP/CIDR 时域名维度同样不受影响。
func InAssetScope(entries []string, kind, value string) bool {
	if len(entries) == 0 {
		return true
	}
	val := strings.ToLower(strings.TrimSpace(value))
	if val == "" {
		return true // 空值无判定意义：放行交给其他过滤维度
	}
	host := val
	switch kind {
	case "ip", "domain":
		host = val
	case "port":
		// 端口值形如 ip:port/proto：取冒号前 IP 部分（IPv6 字面量含冒号，先按 IP 解析短路）
		if net.ParseIP(val) != nil {
			host = val
		} else if i := strings.LastIndex(val, ":"); i > 0 {
			host = strings.Trim(val[:i], "[]")
		}
	default: // web/url：取 URL host（去 scheme/路径/端口）
		host = hostOfVal(val)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !scopeHasIPEntries(entries) {
			return true // IP 维度未配置条目：不限制
		}
		return scopeIPMatch(entries, ip)
	}
	if !scopeHasDomainEntries(entries) {
		return true // 域名维度未配置条目：不限制
	}
	return scopeDomainMatch(entries, host)
}

// scopeHasIPEntries 是否存在 IP/CIDR 形态条目
func scopeHasIPEntries(entries []string) bool {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(e); err == nil {
			return true
		}
		if net.ParseIP(e) != nil {
			return true
		}
	}
	return false
}

// scopeHasDomainEntries 是否存在域名根形态条目（非 IP/CIDR 的非空条目）
func scopeHasDomainEntries(entries []string) bool {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || net.ParseIP(e) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(e); err == nil {
			continue
		}
		return true
	}
	return false
}

// scopeIPMatch IP（或所在网段）是否命中任一条目
func scopeIPMatch(entries []string, ip net.IP) bool {
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			if ipnet.Contains(ip) {
				return true
			}
			continue
		}
		if eip := net.ParseIP(e); eip != nil && eip.Equal(ip) {
			return true
		}
	}
	return false
}

// scopeDomainMatch 域名是否等于或为某条目（域名根）的子域
func scopeDomainMatch(entries []string, domain string) bool {
	domain = strings.Trim(domain, ".")
	for _, e := range entries {
		e = strings.ToLower(strings.Trim(strings.TrimSpace(e), "."))
		if e == "" {
			continue
		}
		if domain == e || strings.HasSuffix(domain, "."+e) {
			return true
		}
	}
	return false
}

// CleanupOutOfScopeAssets 按范围配置清理项目内不在范围中的存量资产：
// IP（含其端口）、域名、Web（含其 URL 与指纹）、独立 URL。返回各类删除数。
// 分批删除口径与 CleanupFPAssets 一致（IN 占位符超 SQLite 变量上限会整批失败）。
func (s *Store) CleanupOutOfScopeAssets(projectID int64, entries []string) (ips, domains, webs, urls int64, err error) {
	if len(entries) == 0 {
		return 0, 0, 0, 0, nil
	}
	// 范围外 IP → 级联其端口
	if rows, qerr := s.queryDB(`SELECT id, ip FROM asset_ips WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		ipVals := []string{}
		for rows.Next() {
			var id int64
			var ip string
			if rows.Scan(&id, &ip) == nil && !InAssetScope(entries, "ip", ip) {
				ids = append(ids, id)
				ipVals = append(ipVals, ip)
			}
		}
		rows.Close()
		for _, ip := range ipVals {
			s.execDB(`DELETE FROM asset_ports WHERE project_id=? AND ip=?`, projectID, ip)
		}
		if n, derr := s.deleteBatch(`DELETE FROM asset_ips WHERE id IN (`, ids); derr != nil {
			return ips, domains, webs, urls, derr
		} else {
			ips = n
		}
	}
	// 范围外域名
	if rows, qerr := s.queryDB(`SELECT id, domain FROM asset_domains WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		for rows.Next() {
			var id int64
			var d string
			if rows.Scan(&id, &d) == nil && !InAssetScope(entries, "domain", d) {
				ids = append(ids, id)
			}
		}
		rows.Close()
		if n, derr := s.deleteBatch(`DELETE FROM asset_domains WHERE id IN (`, ids); derr != nil {
			return ips, domains, webs, urls, derr
		} else {
			domains = n
		}
	}
	// 范围外 Web（host 判定）→ 级联其 URL 与指纹
	if rows, qerr := s.queryDB(`SELECT id, url FROM asset_web WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		urlVals := []string{}
		for rows.Next() {
			var id int64
			var u string
			if rows.Scan(&id, &u) == nil && !InAssetScope(entries, "web", u) {
				ids = append(ids, id)
				urlVals = append(urlVals, u)
			}
		}
		rows.Close()
		for _, u := range urlVals {
			s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, projectID, u)
		}
		if len(ids) > 0 {
			for _, chunk := range chunkInt64(ids, sqlVarChunk) {
				args := make([]any, 0, len(chunk)+1)
				args = append(args, projectID)
				args = append(args, chunkToAny(chunk)...)
				if _, derr := s.execDB(`DELETE FROM asset_urls WHERE project_id=? AND web_id IN (`+phN(len(chunk))+`)`, args...); derr != nil {
					return ips, domains, webs, urls, derr
				}
			}
		}
		if n, derr := s.deleteBatch(`DELETE FROM asset_web WHERE id IN (`, ids); derr != nil {
			return ips, domains, webs, urls, derr
		} else {
			webs = n
		}
	}
	// 独立 URL（web 已删或本就独立的）
	if rows, qerr := s.queryDB(`SELECT id, url FROM asset_urls WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		for rows.Next() {
			var id int64
			var u string
			if rows.Scan(&id, &u) == nil && !InAssetScope(entries, "url", u) {
				ids = append(ids, id)
			}
		}
		rows.Close()
		if n, derr := s.deleteBatch(`DELETE FROM asset_urls WHERE id IN (`, ids); derr != nil {
			return ips, domains, webs, urls, derr
		} else {
			urls = n
		}
	}
	return ips, domains, webs, urls, nil
}
