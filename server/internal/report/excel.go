// Excel 项目报告：每类检测内容一个 Sheet（概览 + 资产六类 + 漏洞 + 弱点六类）。
// 列序固定（对齐前端展示口径），表头加粗冻结，超长单元格截断，防公式注入。
package report

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/xuri/excelize/v2"
)

// cellSanitize Excel 公式注入防护：以 = + - @ 开头加单引号前缀（与 CSV 导出同口径）
func cellSanitize(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@':
		return "'" + v
	}
	return v
}

func cellOf(r map[string]any, key string) string {
	switch v := r[key].(type) {
	case nil:
		return ""
	case string:
		return sanitizeXMLText(v)
	case bool:
		if v {
			return "是"
		}
		return "否"
	default:
		return sanitizeXMLText(fmt.Sprint(v))
	}
}

// trunc rune 边界安全截断：字节硬切会把多字节中文拦腰切断产生非法 UTF-8，
// 写入 xlsx 共享字符串与 docx XML 会导致整份文件无法打开（与 mapper.truncateStr 同口径）
func trunc(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	cut := s[:n]
	for i := 0; i < 3 && len(cut) > 0 && !utf8.ValidString(cut); i++ {
		cut = cut[:len(cut)-1]
	}
	return cut + "…"
}

type sheetDef struct {
	name  string
	cols  []string
	rows  [][]string
	widths []float64
}

// BuildExcel 生成项目 Excel 报告（xlsx 字节流）
func BuildExcel(d *ReportData) ([]byte, error) {
	f := excelize.NewFile()
	defer f.Close()

	sheets := buildSheets(d)
	for i, s := range sheets {
		name := s.name
		if i == 0 {
			f.SetSheetName("Sheet1", name)
		} else {
			if _, err := f.NewSheet(name); err != nil {
				return nil, err
			}
		}
		// 表头
		for c, h := range s.cols {
			cell, _ := excelize.CoordinatesToCellName(c+1, 1)
			f.SetCellValue(name, cell, h)
		}
		style, _ := f.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#E8F0FE"}},
			Alignment: &excelize.Alignment{Vertical: "center"},
		})
		hc, _ := excelize.CoordinatesToCellName(1, 1)
		hc2, _ := excelize.CoordinatesToCellName(len(s.cols), 1)
		f.SetCellStyle(name, hc, hc2, style)
		// 数据行
		for r, row := range s.rows {
			for c, v := range row {
				cell, _ := excelize.CoordinatesToCellName(c+1, r+2)
				f.SetCellValue(name, cell, cellSanitize(v))
			}
		}
		f.SetPanes(name, &excelize.Panes{Freeze: true, Split: false, XSplit: 0, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft"})
		for c, w := range s.widths {
			col, _ := excelize.ColumnNumberToName(c + 1)
			f.SetColWidth(name, col, col, w)
		}
	}

	var buf bytes.Buffer
	if err := f.Write(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildSheets(d *ReportData) []sheetDef {
	sheets := []sheetDef{}

	// 1) 概览
	ov := [][]string{
		{"项目名称", d.ProjectName}, {"导出时间", d.GeneratedAt},
	}
	statRow := func(label, key string) {
		if d.Stats != nil {
			ov = append(ov, []string{label, fmt.Sprint(d.Stats[key])})
		}
	}
	statRow("IP 资产", "ips"); statRow("域名资产", "domains"); statRow("端口资产", "ports")
	statRow("Web 资产", "web"); statRow("URL 资产", "urls"); statRow("数字资产", "digitals")
	statRow("漏洞总数", "vulns")
	if d.Stats != nil {
		if m, ok := d.Stats["vuln_by_severity"].(map[string]any); ok {
			for _, s := range []string{"critical", "high", "medium", "low", "info"} {
				if n, ok := m[s]; ok {
					ov = append(ov, []string{"漏洞-" + sevName(s), fmt.Sprint(n)})
				}
			}
		}
	}
	for _, t := range WeakTypeOrder {
		n := 0
		if d.WeakByType != nil && d.WeakByType[t] != nil {
			n = len(d.WeakByType[t])
		}
		ov = append(ov, []string{"弱点-" + WeakTypeNames[t], fmt.Sprint(n)})
	}
	sheets = append(sheets, sheetDef{name: "概览", cols: []string{"统计项", "数量"}, rows: ov, widths: []float64{22, 16}})

	// 2) 资产各表
	sheets = append(sheets, sheetDef{name: "IP资产", cols: []string{"IP", "网络类型", "存活", "探测方式", "延迟(ms)", "风险评分", "来源", "最近探测"},
		rows: mapRows(d.IPs, func(r map[string]any) []string {
			return []string{cellOf(r, "ip"), cellOf(r, "network"), cellOf(r, "alive"), cellOf(r, "probe_method"), cellOf(r, "latency_ms"), cellOf(r, "risk_score"), cellOf(r, "source"), cellOf(r, "last_probe")}
		}), widths: []float64{16, 10, 8, 12, 10, 10, 10, 19}})

	sheets = append(sheets, sheetDef{name: "域名资产", cols: []string{"域名", "CNAME", "解析IP", "来源", "发现时间"},
		rows: mapRows(d.Domains, func(r map[string]any) []string {
			return []string{cellOf(r, "domain"), cellOf(r, "cname"), cellOf(r, "ip"), cellOf(r, "source"), cellOf(r, "first_seen")}
		}), widths: []float64{28, 20, 16, 10, 19}})

	sheets = append(sheets, sheetDef{name: "端口服务", cols: []string{"IP", "端口", "协议", "状态", "服务", "版本", "分类", "Banner"},
		rows: mapRows(d.Ports, func(r map[string]any) []string {
			return []string{cellOf(r, "ip"), cellOf(r, "port"), cellOf(r, "protocol"), cellOf(r, "state"), cellOf(r, "service"), cellOf(r, "version"), cellOf(r, "category"), trunc(cellOf(r, "banner"), 120)}
		}), widths: []float64{16, 8, 8, 8, 14, 18, 12, 40}})

	sheets = append(sheets, sheetDef{name: "Web资产", cols: []string{"URL", "IP", "端口", "状态码", "标题", "服务器", "技术栈", "发现时间"},
		rows: mapRows(d.Webs, func(r map[string]any) []string {
			return []string{cellOf(r, "url"), cellOf(r, "ip"), cellOf(r, "port"), cellOf(r, "status_code"), trunc(cellOf(r, "title"), 60), cellOf(r, "server"), cellOf(r, "tech"), cellOf(r, "first_seen")}
		}), widths: []float64{44, 16, 8, 8, 30, 14, 20, 19}})

	sheets = append(sheets, sheetDef{name: "URL资产", cols: []string{"URL", "方法", "状态码", "内容类型", "响应大小", "来源", "发现时间"},
		rows: mapRows(d.URLs, func(r map[string]any) []string {
			return []string{cellOf(r, "url"), cellOf(r, "method"), cellOf(r, "status_code"), cellOf(r, "content_type"), cellOf(r, "resp_size"), cellOf(r, "source"), cellOf(r, "first_seen")}
		}), widths: []float64{50, 8, 8, 18, 10, 10, 19}})

	sheets = append(sheets, sheetDef{name: "数字资产", cols: []string{"类别", "名称", "AppID/包名", "微信号", "平台", "主体单位", "备案号", "服务类型", "链接/下载", "来源", "备注"},
		rows: mapRows(d.Digitals, func(r map[string]any) []string {
			k := cellOf(r, "kind")
			if n, ok := map[string]string{"miniprogram": "小程序", "official_account": "公众号", "app": "APP"}[k]; ok {
				k = n
			}
			return []string{k, cellOf(r, "name"), cellOf(r, "app_id"), cellOf(r, "wechat_id"), cellOf(r, "platform"), cellOf(r, "owner"), cellOf(r, "icp"), cellOf(r, "service_type"), cellOf(r, "app_url"), cellOf(r, "source"), cellOf(r, "remark")}
		}), widths: []float64{8, 24, 22, 18, 10, 22, 20, 12, 30, 10, 20}})

	// 3) 漏洞
	sheets = append(sheets, sheetDef{name: "漏洞风险", cols: []string{"等级", "漏洞编号", "漏洞名称", "IP", "域名", "端口", "URL", "组件", "描述", "修复建议", "证据", "标记", "AI研判", "发现时间"},
		rows: mapRows(d.Vulns, func(r map[string]any) []string {
			return []string{sevName(cellOf(r, "severity")), cellOf(r, "vuln_id"), trunc(cellOf(r, "name"), 80), cellOf(r, "ip"), cellOf(r, "domain"), cellOf(r, "port"), trunc(cellOf(r, "url"), 80), cellOf(r, "component"), trunc(cellOf(r, "description"), 200), trunc(cellOf(r, "solution"), 200), trunc(cellOf(r, "evidence"), 200), markName(cellOf(r, "mark")), cellOf(r, "ai_mark"), cellOf(r, "first_seen")}
		}), widths: []float64{8, 20, 32, 16, 20, 8, 36, 14, 40, 40, 40, 8, 8, 19}})

	// 4) 弱点六类
	weakCols := []string{"发现时间", "严重级", "所属站点", "所属页面", "标题", "URL/链接", "锚文本/标签", "详情", "命中内容", "标记", "AI研判"}
	weakWidths := []float64{19, 8, 36, 36, 24, 40, 14, 36, 40, 8, 8}
	for _, t := range WeakTypeOrder {
		sheets = append(sheets, sheetDef{name: WeakTypeNames[t], cols: weakCols,
			rows: mapRows(d.WeakByType[t], func(r map[string]any) []string {
				return []string{cellOf(r, "created_at"), cellOf(r, "severity"), cellOf(r, "web_url"), cellOf(r, "page_url"), cellOf(r, "page_title"), cellOf(r, "url"), cellOf(r, "anchor"), trunc(cellOf(r, "detail"), 120), trunc(cellOf(r, "evidence"), 200), markName(cellOf(r, "mark")), cellOf(r, "ai_mark")}
			}), widths: weakWidths})
	}
	return sheets
}

func mapRows(rows []map[string]any, fn func(map[string]any) []string) [][]string {
	out := [][]string{}
	for _, r := range rows {
		out = append(out, fn(r))
	}
	return out
}

func sevName(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	}
	return "信息"
}

func markName(m string) string {
	switch m {
	case "confirmed":
		return "实报"
	case "false_positive":
		return "误报"
	}
	return "未标记"
}
