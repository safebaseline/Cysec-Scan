package store

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// 误报资产配置（项目级）：命中的后续采集资产不再入库。
// 条目支持：域名根（后缀匹配）、IP、CIDR（如 192.0.2.0/24）、URL 前缀。

// GetFPAssets 读取项目的误报资产配置
func (s *Store) GetFPAssets(projectID int64) []string {
	if saved, _ := s.GetSetting(fpKey(projectID)); saved != "" {
		var items []string
		if json.Unmarshal([]byte(saved), &items) == nil {
			return items
		}
	}
	return nil
}

// SetFPAssets 保存项目的误报资产配置
func (s *Store) SetFPAssets(projectID int64, items []string) error {
	data, _ := json.Marshal(items)
	return s.SetSetting(fpKey(projectID), string(data))
}

func fpKey(projectID int64) string { return "fp_assets:" + strconv.FormatInt(projectID, 10) }

// ---------- 服务器类型过滤（项目级）：Web 响应 Server 头命中则不入库 ----------

// GetFPServers 读取项目的服务器类型过滤配置
func (s *Store) GetFPServers(projectID int64) []string {
	if saved, _ := s.GetSetting(fpServerKey(projectID)); saved != "" {
		var items []string
		if json.Unmarshal([]byte(saved), &items) == nil {
			return items
		}
	}
	return nil
}

// SetFPServers 保存项目的服务器类型过滤配置
func (s *Store) SetFPServers(projectID int64, items []string) error {
	data, _ := json.Marshal(items)
	return s.SetSetting(fpServerKey(projectID), string(data))
}

func fpServerKey(projectID int64) string { return "fp_servers:" + strconv.FormatInt(projectID, 10) }

// FPServerIgnored 判定 Web 的 Server 头是否命中过滤类型（大小写不敏感子串：
// 条目 "nginx" 命中 "nginx/1.22.0"；Server 为空不命中）
func FPServerIgnored(entries []string, server string) bool {
	if len(entries) == 0 || strings.TrimSpace(server) == "" {
		return false
	}
	srv := strings.ToLower(strings.TrimSpace(server))
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && strings.Contains(srv, e) {
			return true
		}
	}
	return false
}

// CleanupFPServers 按服务器类型过滤清理项目内已入库的 Web 资产
// （含其 URL 与指纹，级联口径与 CleanupFPAssets 的 Web 分支一致）。返回删除数。
// 注意 cleanupWebsByMatch 的谓词参数顺序为 (server, tech)。
func (s *Store) CleanupFPServers(projectID int64, entries []string) (webs int64, err error) {
	return s.cleanupWebsByMatch(projectID, func(srv, _ string) bool {
		return FPServerIgnored(entries, srv)
	})
}

// ---------- 技术栈过滤（项目级）：Web 技术指纹命中则不入库 ----------

// GetFPTechs 读取项目的技术栈过滤配置
func (s *Store) GetFPTechs(projectID int64) []string {
	if saved, _ := s.GetSetting(fpTechKey(projectID)); saved != "" {
		var items []string
		if json.Unmarshal([]byte(saved), &items) == nil {
			return items
		}
	}
	return nil
}

// SetFPTechs 保存项目的技术栈过滤配置
func (s *Store) SetFPTechs(projectID int64, items []string) error {
	data, _ := json.Marshal(items)
	return s.SetSetting(fpTechKey(projectID), string(data))
}

func fpTechKey(projectID int64) string { return "fp_techs:" + strconv.FormatInt(projectID, 10) }

// FPTechIgnored 判定 Web 的技术栈（逗号分隔指纹名）是否命中过滤类型
//（大小写不敏感子串：条目 "Nginx" 命中 "Nginx,jQuery"；技术栈为空不命中）
func FPTechIgnored(entries []string, tech string) bool {
	if len(entries) == 0 || strings.TrimSpace(tech) == "" {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(tech))
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && strings.Contains(t, e) {
			return true
		}
	}
	return false
}

// CleanupFPTechs 按技术栈过滤清理项目内已入库的 Web 资产（含其 URL 与指纹）。返回删除数。
func (s *Store) CleanupFPTechs(projectID int64, entries []string) (webs int64, err error) {
	return s.cleanupWebsByMatch(projectID, func(_, tech string) bool {
		return FPTechIgnored(entries, tech)
	})
}

// cleanupWebsByMatch 按 (server, tech) 谓词清理项目内 Web 资产（级联 URL 与指纹，与服务器/技术栈过滤共用）
func (s *Store) cleanupWebsByMatch(projectID int64, match func(server, tech string) bool) (webs int64, err error) {
	rows, qerr := s.queryDB(`SELECT id, url, server, coalesce(tech,'') FROM asset_web WHERE project_id=?`, projectID)
	if qerr != nil {
		return 0, qerr
	}
	ids := []int64{}
	urlVals := []string{}
	for rows.Next() {
		var id int64
		var u, srv, tech string
		if rows.Scan(&id, &u, &srv, &tech) == nil && match(srv, tech) {
			ids = append(ids, id)
			urlVals = append(urlVals, u)
		}
	}
	rows.Close()
	for _, u := range urlVals {
		s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, projectID, u)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	// 分批删除：IN 子句占位符超出 SQLite 变量上限会整批失败（曾致 1400+ 条存量清理静默无效）
	for _, chunk := range chunkInt64(ids, sqlVarChunk) {
		args := make([]any, 0, len(chunk)+1)
		args = append(args, projectID)
		args = append(args, chunkToAny(chunk)...)
		if _, err := s.execDB(`DELETE FROM asset_urls WHERE project_id=? AND web_id IN (`+phN(len(chunk))+`)`, args...); err != nil {
			return webs, err
		}
	}
	for _, chunk := range chunkInt64(ids, sqlVarChunk) {
		res, err := s.execDB(`DELETE FROM asset_web WHERE id IN (`+phN(len(chunk))+`)`, chunkToAny(chunk)...)
		if err != nil {
			return webs, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			webs += n
		}
	}
	return webs, nil
}

// sqlVarChunk 单批 SQL 变量数（保守取 500，低于 SQLite 默认变量上限）
const sqlVarChunk = 500

func chunkInt64(ids []int64, size int) [][]int64 {
	out := [][]int64{}
	for i := 0; i < len(ids); i += size {
		end := i + size
		if end > len(ids) {
			end = len(ids)
		}
		out = append(out, ids[i:end])
	}
	return out
}

func chunkToAny(ids []int64) []any {
	out := make([]any, len(ids))
	for i, v := range ids {
		out[i] = v
	}
	return out
}

// FPAssetIgnored 判定资产是否命中误报配置（kind: ip/domain/web/url）
func FPAssetIgnored(entries []string, kind, value string) bool {
	if len(entries) == 0 || strings.TrimSpace(value) == "" {
		return false
	}
	val := strings.ToLower(strings.TrimSpace(value))
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}
		// CIDR 条目：IP 命中网段即忽略（解析失败按普通条目匹配——URL 也含 "/"）
		if _, ipnet, err := net.ParseCIDR(e); err == nil {
			if ip := net.ParseIP(hostOfVal(val)); ip != nil && ipnet.Contains(ip) {
				return true
			}
			continue // 合法 CIDR 但未命中：下一条
		}
		if val == e {
			return true
		}
		switch kind {
		case "domain":
			if strings.HasSuffix(val, "."+e) {
				return true
			}
		case "web", "url":
			if strings.HasPrefix(val, e) {
				// 前缀命中后要求边界：完全相等、后跟路径 /?#，或恰好多出 scheme 边界
				if len(val) == len(e) {
					return true
				}
				if c := val[len(e)]; c == '/' || c == '?' || c == '#' {
					return true
				}
			}
			if h := hostOfVal(val); h != "" && (h == e || strings.HasSuffix(h, "."+e)) {
				return true
			}
		}
	}
	return false
}

// hostOfVal 提取 URL/host 形态值的 host 部分（去 scheme/路径/端口）
func hostOfVal(v string) string {
	s := v
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.Trim(s, ".")
}

// CleanupFPAssets 按误报配置清理项目内已入库的匹配资产：
// IP（含其端口）、域名、Web（含其 URL 与指纹）、独立 URL。返回各类删除数。
// 各类删除均分批执行（IN 占位符超出 SQLite 变量上限会整批静默失败）。
func (s *Store) CleanupFPAssets(projectID int64, entries []string) (ips, domains, webs, urls int64, err error) {
	// IP（含 CIDR 命中）→ 级联其端口
	if rows, qerr := s.queryDB(`SELECT id, ip FROM asset_ips WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		ipVals := []string{}
		for rows.Next() {
			var id int64
			var ip string
			if rows.Scan(&id, &ip) == nil && FPAssetIgnored(entries, "ip", ip) {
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
	// 域名（后缀匹配）
	if rows, qerr := s.queryDB(`SELECT id, domain FROM asset_domains WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		for rows.Next() {
			var id int64
			var d string
			if rows.Scan(&id, &d) == nil && FPAssetIgnored(entries, "domain", d) {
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
	// Web（URL/host 命中）→ 级联其 URL 与指纹
	if rows, qerr := s.queryDB(`SELECT id, url FROM asset_web WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		urlVals := []string{}
		for rows.Next() {
			var id int64
			var u string
			if rows.Scan(&id, &u) == nil && FPAssetIgnored(entries, "web", u) {
				ids = append(ids, id)
				urlVals = append(urlVals, u)
			}
		}
		rows.Close()
		for _, u := range urlVals {
			s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, projectID, u)
		}
		if len(ids) > 0 {
			// 级联其衍生 URL（按 web_id，与 DeleteWebCascade 同口径，避免悬空 web_id 孤儿）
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
	// 独立 URL（web 已删或本就独立的，按 URL 本身命中）
	if rows, qerr := s.queryDB(`SELECT id, url FROM asset_urls WHERE project_id=?`, projectID); qerr == nil {
		ids := []int64{}
		for rows.Next() {
			var id int64
			var u string
			if rows.Scan(&id, &u) == nil && FPAssetIgnored(entries, "url", u) {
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

// deleteBatch 分批执行 `DELETE FROM x WHERE id IN (...)`（前缀需以 " (" 结尾），
// 返回累计删除行数；任何一批失败即返回错误（避免静默漏删）
func (s *Store) deleteBatch(prefix string, ids []int64) (int64, error) {
	var total int64
	for _, chunk := range chunkInt64(ids, sqlVarChunk) {
		res, err := s.execDB(prefix+phN(len(chunk))+`)`, chunkToAny(chunk)...)
		if err != nil {
			return total, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			total += n
		}
	}
	return total, nil
}

// phN 生成 n 个问号占位符
func phN(n int) string {
	out := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			out += ","
		}
		out += "?"
	}
	return out
}
