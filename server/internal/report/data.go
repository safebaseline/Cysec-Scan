// 项目级报告数据汇聚：一次取全 Excel/Word 两种报告所需的项目数据
//（资产各表、数字资产、漏洞、按类型分组的弱点、统计概览），供生成器消费。
package report

import (
	"sort"
	"strings"

	"cysec/internal/store"
)

// 弱点类型 → 中文名（报告口径；Excel sheet 名不允许含 "/"，故代码/文档泄露用「代码文档泄露」）
var WeakTypeNames = map[string]string{
	"darklink": "暗链", "brokenlink": "坏链", "sensword": "敏感字",
	"wih": "敏感信息", "codeleak": "代码文档泄露", "panleak": "网盘泄露",
}

// 弱点类型展示顺序（报告 sheet 与章节顺序）
var WeakTypeOrder = []string{"darklink", "brokenlink", "sensword", "wih", "codeleak", "panleak"}

// ReportData 项目报告全量数据
type ReportData struct {
	ProjectName string
	GeneratedAt string // 2006.01.02（Word 模板日期样式）
	Stats       map[string]any

	IPs      []map[string]any // asset_ips
	Domains  []map[string]any // asset_domains
	Ports    []map[string]any // asset_ports
	Webs     []map[string]any // asset_web
	URLs     []map[string]any // asset_urls
	Digitals []map[string]any // asset_digital（三类混合，kind 列区分）

	Vulns          []map[string]any // vulnerabilities（剔除 request/response 由生成器处理）
	WeakByType     map[string][]map[string]any
}

// GatherReportData 汇聚项目全部检测数据（行数上限 10 万，与既有导出口径一致）
func GatherReportData(st *store.Store, pid int64) (*ReportData, error) {
	const max = 100000
	d := &ReportData{WeakByType: map[string][]map[string]any{}}

	if p, err := st.GetProject(pid); err == nil {
		if n, ok := p["name"].(string); ok {
			d.ProjectName = n
		}
	}
	d.GeneratedAt = toDotDate(store.NowLocal()[:10]) // yyyy-mm-dd → 模板句点日期样式

	if stats, err := st.ProjectStats(pid); err == nil {
		d.Stats = stats
	}

	var err error
	if d.IPs, err = st.QueryPage("asset_ips", pid, "", nil, "ip", max, 0); err != nil {
		return nil, err
	}
	if d.Domains, err = st.QueryPage("asset_domains", pid, "", nil, "domain", max, 0); err != nil {
		return nil, err
	}
	if d.Ports, err = st.QueryPage("asset_ports", pid, "", nil, "ip, port", max, 0); err != nil {
		return nil, err
	}
	if d.Webs, err = st.QueryPage("asset_web", pid, "", nil, "url", max, 0); err != nil {
		return nil, err
	}
	if d.URLs, err = st.QueryPage("asset_urls", pid, "", nil, "url", max, 0); err != nil {
		return nil, err
	}
	if d.Digitals, err = st.QueryPage("asset_digital", pid, "", nil, "kind, id", max, 0); err != nil {
		return nil, err
	}
	if d.Vulns, err = st.QueryPage("vulnerabilities", pid, "", nil,
		"CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, last_seen DESC",
		max, 0); err != nil {
		return nil, err
	}
	for _, t := range WeakTypeOrder {
		if rows, _, err := st.ListWeaknessesPaged(pid, "", t, "", max, 0); err != nil {
			return nil, err
		} else {
			d.WeakByType[t] = rows
		}
	}
	return d, nil
}

// RootDomains 域名表按根域名（末两标签，双段后缀取末三）去重
func (d *ReportData) RootDomains() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, r := range d.Domains {
		dm, _ := r["domain"].(string)
		root := rootDomain(dm)
		if root == "" || seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	sort.Strings(out)
	return out
}

func rootDomain(d string) string {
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

// toDotDate 2026-11-03 → 2026.11.03（模板日期样式）
func toDotDate(s string) string {
	return strings.ReplaceAll(s[:min(10, len(s))], "-", ".")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// containsAny 子串任一命中
func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// ConfirmVulns 非误报漏洞（报告口径：未标记 + 实报）
func (d *ReportData) ConfirmVulns() []map[string]any {
	out := []map[string]any{}
	for _, v := range d.Vulns {
		if m, _ := v["mark"].(string); m == "false_positive" {
			continue
		}
		out = append(out, v)
	}
	return out
}

// DocLeaks / CodeLeaks 文档/代码泄露拆分：标签含 文档/文库 归文档，其余归代码
func (d *ReportData) DocLeaks() []map[string]any  { return splitLeak(d, true) }
func (d *ReportData) CodeLeaks() []map[string]any { return splitLeak(d, false) }

func splitLeak(d *ReportData, doc bool) []map[string]any {
	out := []map[string]any{}
	for _, w := range d.WeakByType["codeleak"] {
		anchor, _ := w["anchor"].(string)
		isDoc := containsAny(anchor, "文档", "文库")
		if isDoc == doc {
			out = append(out, w)
		}
	}
	return out
}

// AliveIPs 存活主机（alive 置位；scanMaps 依驱动返回 bool 或整数，双兼容）
func (d *ReportData) AliveIPs() []map[string]any {
	out := []map[string]any{}
	for _, r := range d.IPs {
		switch v := r["alive"].(type) {
		case bool:
			if v {
				out = append(out, r)
			}
		case int64:
			if v != 0 {
				out = append(out, r)
			}
		case int:
			if v != 0 {
				out = append(out, r)
			}
		}
	}
	return out
}
