// Word 项目报告：基于内置《互联网资产测绘报告》模板（脱敏样例）渲染——
// 全局替换样例单位名/日期（w:t 文本节点内）、按样例前缀锚点重写统计引言段、
// 按文档序表索引克隆数据行填充 13 个数据表。平台未覆盖的章节（测试人员/授权范围/
// 反代网关/关联机构/邮件DNS/暗网等）保留模板样例（用户确认的口径）。
package report

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

//go:embed template/report_template.docx
var templateDOCX []byte

const wordTableRowCap = 500 // 单表行数上限（防 docx 膨胀）

// BuildWord 用项目数据渲染模板，返回 docx 字节流
func BuildWord(d *ReportData) ([]byte, error) {
	return renderTemplate(templateDOCX, d)
}

func renderTemplate(tpl []byte, d *ReportData) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(tpl), int64(len(tpl)))
	if err != nil {
		return nil, fmt.Errorf("模板解析失败: %v", err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		name := f.Name
		switch {
		case name == "word/document.xml":
			var doc string
			doc, err = renderDocument(string(data), d)
			data = []byte(doc)
		case strings.HasPrefix(name, "word/header") && strings.HasSuffix(name, ".xml"):
			data = []byte(replaceTokensInTextNodes(string(data), d)) // 页眉单位名
		}
		if err != nil {
			return nil, err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ---------- 文本节点工具 ----------

var wtRe = regexp.MustCompile(`(?s)<w:t(?:\s[^>]*)?>.*?</w:t>|<w:t(?:\s[^>]*)?/>`)

// replaceTokensInTextNodes 仅在 w:t 文本内做替换（不破坏 XML 结构），最长优先
func replaceTokensInTextNodes(xml string, d *ReportData) string {
	tokens := tokenPairs(d)
	// Pass 1：单 w:t 节点内直接替换（token 完整落在同一节点，保留段落全部样式）
	xml = wtRe.ReplaceAllStringFunc(xml, func(m string) string {
		inner := wtInner(m)
		rep := inner
		for _, p := range tokens {
			rep = strings.ReplaceAll(rep, p[0], p[1])
		}
		return replaceWtInner(m, rep)
	})
	// Pass 2：段落级跨 run 替换——token 被 Word 拆分到多个 run 时（如页眉标题），
	// 拼接文本仍含 token：把替换后的段落全文写入首个 w:t，其余 w:t 清空
	return wpRe.ReplaceAllStringFunc(xml, func(p string) string {
		full := wtConcat(p)
		rep := full
		for _, pr := range tokens {
			rep = strings.ReplaceAll(rep, pr[0], pr[1])
		}
		if rep == full {
			return p
		}
		first := true
		return wtRe.ReplaceAllStringFunc(p, func(m string) string {
			if first {
				first = false
				return replaceWtInner(m, rep)
			}
			return replaceWtInner(m, "")
		})
	})
}

func tokenPairs(d *ReportData) [][2]string {
	name := sanitizeXMLText(d.ProjectName)
	if name == "" {
		name = "（项目）"
	}
	// 长词优先（避免「示例大学医学院互联网资产测绘报告」被「示例大学医学院」截断成两段替换）
	return [][2]string{
		{"示例互联网资产暴露面检测报告", name + "互联网资产暴露面检测报告"},
		{"示例大学医学院互联网资产测绘报告", name + "互联网资产测绘报告"},
		{"示例大学医学院", name},
		{"示例医科大学", name},
		{"示例大学", name},
		{"示例医学院", name},
		{"2026.11.02", d.GeneratedAt},
	}
}

// rewriteParagraphByPrefix 按段落文本前缀定位，整段重写（模板段落为单 run 纯文本）
func rewriteParagraphByPrefix(xml, prefix, newText string) string {
	return wtRe.ReplaceAllStringFunc(xml, func(m string) string {
		inner := wtInner(m)
		if strings.HasPrefix(strings.TrimSpace(inner), prefix) {
			return replaceWtInner(m, newText)
		}
		return m
	})
}

func wtInner(tag string) string {
	i := strings.Index(tag, ">")
	j := strings.LastIndex(tag, "</w:t>")
	if i < 0 {
		return ""
	}
	if j < 0 { // 自闭合
		return ""
	}
	return tag[i+1 : j]
}

func replaceWtInner(tag, text string) string {
	i := strings.Index(tag, ">")
	j := strings.LastIndex(tag, "</w:t>")
	if i < 0 || j < 0 {
		return tag
	}
	// XML 转义（保留模板 run 属性）
	return tag[:i+1] + escapeXML(text) + tag[j:]
}

func escapeXML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(sanitizeXMLText(s))
}

// ---------- 表格填充 ----------

var tblRe = regexp.MustCompile(`(?s)<w:tbl>.*?</w:tbl>`)
var trRe = regexp.MustCompile(`(?s)<w:tr(?:\s[^>]*)?>.*?</w:tr>`)
var tcRe = regexp.MustCompile(`(?s)<w:tc>.*?</w:tc>`)
var wpRe = regexp.MustCompile(`(?s)<w:p(?:\s[^>]*)?>.*?</w:p>`)

// fillTableByHeader 按表头签名定位填充单表：表前两行单元格文本包含全部关键词即命中
func fillTableByHeader(xml string, keywords []string, rows [][]string) string {
	return fillTableByHeaderMulti(xml, keywords, [][][]string{rows})
}

// fillTableByHeaderMulti 同构表批量填充：按命中顺序把第 N 组数据填入第 N 张匹配表
//（如文档泄露/代码泄露两张同表头表——前一组数据为空时后一组仍按命中序正确落位）
func fillTableByHeaderMulti(xml string, keywords []string, groups [][][]string) string {
	hit := 0
	return tblRe.ReplaceAllStringFunc(xml, func(tbl string) string {
		if hit >= len(groups) {
			return tbl
		}
		trs := trRe.FindAllString(tbl, -1)
		if len(trs) < 2 {
			return tbl
		}
		sig := squashSpaces(wtTextAll(trs[0]) + "|" + wtTextAll(trs[1]))
		if !containsAllStrings(sig, keywords) {
			return tbl
		}
		rows := groups[hit]
		hit++
		return fillTable(tbl, rows)
	})
}

// squashSpaces 去除全部空白（模板表头在中英文间常带空格，如「IP 地址」「原始 ID」）
func squashSpaces(s string) string {
	r := strings.NewReplacer(" ", "", "\t", "", "\u00a0", "", "\u3000", "")
	return r.Replace(s)
}

func containsAllStrings(s string, subs []string) bool {
	s = squashSpaces(s)
	for _, x := range subs {
		if !strings.Contains(s, squashSpaces(x)) {
			return false
		}
	}
	return true
}

// fillTable 克隆首个数据行（第 2 行）逐格写入；无数据时清空数据行仅留表头
func fillTable(tbl string, rows [][]string) string {
	trs := trRe.FindAllString(tbl, -1)
	if len(trs) < 2 {
		return tbl // 模板异常：无数据行可克隆
	}
	header := trs[0]
	proto := trs[1] // 数据行样式模板
	newRows := []string{header}
	for _, r := range rows {
		if len(newRows)-1 >= wordTableRowCap {
			break
		}
		newRows = append(newRows, cloneRowWithCells(proto, r))
	}
	body := strings.Join(newRows, "")
	// 原表 = tblPr + tblGrid + 行；把行区域整体替换
	start := strings.Index(tbl, header)
	if start < 0 {
		return tbl
	}
	end := strings.LastIndex(tbl, "</w:tr>")
	if end < 0 {
		return tbl
	}
	end += len("</w:tr>")
	return tbl[:start] + body + tbl[end:]
}

// cloneRowWithCells 克隆模板行并按列序写单元格文本（列数不足时截断多余格、超出时忽略）。
// 按索引区间重组而非字符串替换：模板行内多个完全相同的空单元格 XML 会使逐个 Replace 定位错乱。
// 克隆行剥离 w14:paraId / w14:textId 属性——Word 2013+ 要求其在文档内唯一，
// 成批克隆产生大量重复值时 Word 严格校验会报文档损坏无法打开
func cloneRowWithCells(protoRow string, cells []string) string {
	protoRow = panRowAttrStrip.ReplaceAllString(protoRow, "")
	locs := tcRe.FindAllStringIndex(protoRow, -1)
	if len(locs) == 0 {
		return protoRow
	}
	var b strings.Builder
	last := 0
	for i, loc := range locs {
		b.WriteString(protoRow[last:loc[0]])
		var val string
		if i < len(cells) {
			val = cells[i]
		}
		b.WriteString(rewriteCell(protoRow[loc[0]:loc[1]], val))
		last = loc[1]
	}
	b.WriteString(protoRow[last:])
	return b.String()
}

// panRowAttrStrip 克隆行剥离 w14:paraId / w14:textId 属性
var panRowAttrStrip = regexp.MustCompile(` w14:(?:paraId|textId)="[^"]*"`)

// rewriteCell 单元格：首个 w:t 承载文本（无 w:t 时补 run——模板空单元格可能连 w:r 都没有）
func rewriteCell(tc, text string) string {
	if wtRe.MatchString(tc) {
		wrote := false
		out := wtRe.ReplaceAllStringFunc(tc, func(m string) string {
			if wrote {
				return replaceWtInner(m, "") // 多余 run 文本清空
			}
			wrote = true
			return replaceWtInner(m, text)
		})
		return out
	}
	run := `<w:r><w:t xml:space="preserve">` + escapeXML(text) + `</w:t></w:r>`
	if i := strings.Index(tc, "</w:r>"); i >= 0 { // 有 run 无 w:t：借用其 rPr
		return tc[:i] + `<w:t xml:space="preserve">` + escapeXML(text) + `</w:t>` + tc[i:]
	}
	if i := strings.LastIndex(tc, "</w:p>"); i >= 0 {
		// 空段落（只有 pPr 没有 run）：run 必须插在段落内——插到 </w:tc> 前会落在
		// 段落外，违反 OOXML schema（w:tc 子元素须为块级），Word 打开报错
		return tc[:i] + run + tc[i:]
	}
	if i := strings.LastIndex(tc, "</w:tc>"); i >= 0 { // 极端兜底：连段落都没有
		return tc[:i] + `<w:p>` + run + `</w:p>` + tc[i:]
	}
	return tc
}

// fillOverviewQty 概览表：按「项目」列（第 2 列）关键词更新「数量」列（第 3 列）；
// 以首数据行含 资产测绘|主域名 定位（该表无表头行）
func fillOverviewQty(xml string, qty map[string]string) string {
	return fillTableByHeaderFn(xml, []string{"资产测绘", "主域名"}, 1, func(tbl string) string {
		return trRe.ReplaceAllStringFunc(tbl, func(tr string) string {
			cells := tcRe.FindAllString(tr, -1)
			if len(cells) < 3 {
				return tr
			}
			item := wtText(cells[1]) // 项目列（第 1 列为 vMerge 类别）
			for key, val := range qty {
				if strings.Contains(squashSpaces(item), squashSpaces(key)) {
					// 按位置重组（避免相同空单元格 XML 导致 Replace 错位）
					if locs := tcRe.FindAllStringIndex(tr, -1); len(locs) >= 3 {
						return tr[:locs[2][0]] + rewriteCell(tr[locs[2][0]:locs[2][1]], val) + tr[locs[2][1]:]
					}
				}
			}
			return tr
		})
	})
}

// fillTableByHeaderFn 按表头签名定位并自定义改写
func fillTableByHeaderFn(xml string, keywords []string, occurrence int, fn func(string) string) string {
	hit := 0
	return tblRe.ReplaceAllStringFunc(xml, func(tbl string) string {
		trs := trRe.FindAllString(tbl, -1)
		if len(trs) < 2 {
			return tbl
		}
		sig := wtTextAll(trs[0]) + "|" + wtTextAll(trs[1])
		if !containsAllStrings(sig, keywords) {
			return tbl
		}
		hit++
		if hit != occurrence {
			return tbl
		}
		return fn(tbl)
	})
}

func wtText(fragment string) string {
	m := wtRe.FindString(fragment)
	if m == "" {
		return ""
	}
	return strings.TrimSpace(wtInner(m))
}

// wtTextAll 片段内全部 w:t 文本拼接（表头签名用：覆盖整行多个单元格）
func wtTextAll(fragment string) string {
	var b strings.Builder
	for _, m := range wtRe.FindAllString(fragment, -1) {
		b.WriteString(strings.TrimSpace(wtInner(m)))
		b.WriteString(" ")
	}
	return b.String()
}

// wtConcat 片段内全部 w:t 文本无缝拼接（跨 run token 匹配用）
func wtConcat(fragment string) string {
	var b strings.Builder
	for _, m := range wtRe.FindAllString(fragment, -1) {
		b.WriteString(wtInner(m))
	}
	return b.String()
}

// replaceTokensInTextNodes token 替换，两段式：
// ① 单节点内命中 → 原位替换（保留其余 run 样式）；
// ② 段落级跨 run 命中（页眉标题等被 Word 拆分为多个 run 的短语）→
//    替换后的段落全文写入首个 w:t、其余 w:t 清空。

// ---------- 文档主渲染 ----------

func renderDocument(xml string, d *ReportData) (string, error) {
	// 1) 全局 token 替换（单位名/日期）
	xml = replaceTokensInTextNodes(xml, d)

	// 2) 引言段重写（锚点前缀 → 真实统计句）
	roots := d.RootDomains()
	subDomains := len(d.Domains)
	alive := len(d.AliveIPs())
	webs := len(d.Webs)
	ports := len(d.Ports)
	docL, codeL := len(d.DocLeaks()), len(d.CodeLeaks())
	panL := len(d.WeakByType["panleak"])
	vulns := d.ConfirmVulns()
	sevCnt := map[string]int{}
	for _, v := range vulns {
		switch cellOf(v, "severity") {
		case "critical":
			sevCnt["严重"]++
		case "high":
			sevCnt["高危"]++
		case "medium":
			sevCnt["中危"]++
		case "low":
			sevCnt["低危"]++
		default:
			sevCnt["信息"]++
		}
	}
	sevPhrase := func() string {
		var ps []string
		for _, s := range []string{"严重", "高危", "中危", "低危", "信息"} {
			if n, ok := sevCnt[s]; ok && n > 0 {
				ps = append(ps, fmt.Sprintf("%d 条%s", n, s))
			}
		}
		if len(ps) == 0 {
			return "0 条"
		}
		return strings.Join(ps, "、")
	}
	leakTotal := docL + codeL + panL

	xml = rewriteParagraphByPrefix(xml, "本次服务以掌握",
		fmt.Sprintf("本次服务以掌握%s互联网资产的整体情况为目标，通过资产测绘、端口与服务识别、Web 指纹识别、数据泄露检索与漏洞验证等手段开展暴露面检测。共发现根域名 %d 个、子域名 %d 个、业务 IP %d 条、ICMP 存活主机 %d 台、公网 Web 资产 %d 个、开放端口 %d 个，梳理出数据泄露线索 %d 条、确认漏洞 %d 条（%s），外部暴露面风险等级以实际验证结果为准。具体信息如下：",
			d.ProjectName, len(roots), subDomains, len(d.IPs), alive, webs, ports, leakTotal, len(vulns), sevPhrase()))

	// 域名/IP 两段共用前缀「通过资产测绘共收集到」：必须用更长锚点区分（域名段在文档前部，IP 段在后）
	xml = rewriteParagraphByPrefix(xml, "通过资产测绘共收集到范围内的根域名",
		fmt.Sprintf("通过资产测绘共收集到范围内的根域名 %d 个、子域名 %d 个（明细 %d 条），域名内容如下：", len(roots), subDomains, subDomains))
	xml = rewriteParagraphByPrefix(xml, "通过资产测绘共收集到范围内的业务 IP",
		fmt.Sprintf("通过资产测绘共收集到范围内的业务 IP %d 条，端口为实测下限；明细如下：", len(d.IPs)))
	xml = rewriteParagraphByPrefix(xml, "TCP 探测",
		fmt.Sprintf("经多协议存活探测，实测存活主机 %d 台，明细如下：", alive))
	xml = rewriteParagraphByPrefix(xml, "范围内共收集到",
		fmt.Sprintf("范围内共识别公网 Web 资产 %d 个，资产与指纹信息如下（完整清单见附件 Excel 报告）：", webs))
	xml = rewriteParagraphByPrefix(xml, "以关键词",
		fmt.Sprintf("以单位关键词检索微信公众号与小程序等移动资产，共发现公众号 %d 个、小程序 %d 个，明细如下（0.zone 与公开渠道检索结果）：",
			len(filterKind(d.Digitals, "official_account")), len(filterKind(d.Digitals, "miniprogram"))))

	// 3) 表格填充（按表头签名定位，对模板行数变化免疫）
	// 概览表：匹配「项目」列（第 2 列）更新「数量」列（第 3 列）
	xml = fillOverviewQty(xml, map[string]string{
		"主域名":   fmt.Sprintf("%d 个", len(roots)),
		"子域名":   fmt.Sprintf("%d 条数据", subDomains),
		"IP地址":  fmt.Sprintf("%d 条数据", len(d.IPs)),
		"存活主机":  fmt.Sprintf("%d 条数据", alive),
		"Web资产": fmt.Sprintf("%d 条数据", webs),
		"公众号":   fmt.Sprintf("%d 条数据", len(filterKind(d.Digitals, "official_account"))),
		"小程序":   fmt.Sprintf("%d 条数据", len(filterKind(d.Digitals, "miniprogram"))),
		"APP":   fmt.Sprintf("%d 条数据", len(filterKind(d.Digitals, "app"))),
		"开放端口":  fmt.Sprintf("%d 条数据", ports),
		"文档泄露":  fmt.Sprintf("%d 条数据", len(d.DocLeaks())),
		"代码泄露":  fmt.Sprintf("%d 条数据", len(d.CodeLeaks())),
		"网盘泄露":  fmt.Sprintf("%d 条数据", panL),
		"已确认漏洞": fmt.Sprintf("%d 条数据（%s）", len(vulns), sevPhrase()),
	})

	// 根域名表：序号|根域名|公司|备案
	rootRows := [][]string{}
	for i, r := range roots {
		rootRows = append(rootRows, []string{strconv.Itoa(i + 1), r, "—", "—"})
	}
	xml = fillTableByHeader(xml, []string{"根域名"}, rootRows)

	// IP 资产表：序号|IP地址|用途/主机名|关联域名(FQDN)；关联域名取该 IP 的首条域名记录
	ipDomain := map[string]string{}
	for _, r := range d.Domains {
		ip := cellOf(r, "ip")
		if ip != "" && ipDomain[ip] == "" {
			ipDomain[ip] = cellOf(r, "domain")
		}
	}
	ipRows := [][]string{}
	for i, r := range d.IPs {
		ip := cellOf(r, "ip")
		net := "公网"
		if cellOf(r, "network") == "private" {
			net = "私网"
		}
		ipRows = append(ipRows, []string{strconv.Itoa(i + 1), ip, net, orDash(ipDomain[ip])})
	}
	xml = fillTableByHeader(xml, []string{"IP地址", "关联域名"}, ipRows)

	// 存活主机表：序号|IP地址|所属网段|存活判定
	alRows := [][]string{}
	for i, r := range d.AliveIPs() {
		net := "公网"
		if cellOf(r, "network") == "private" {
			net = "私网"
		}
		alRows = append(alRows, []string{strconv.Itoa(i + 1), cellOf(r, "ip"), net, "ICMP/TCP 探测存活"})
	}
	xml = fillTableByHeader(xml, []string{"存活判定"}, alRows)

	// T12 WEB（idx12）
	webRows := [][]string{}
	for _, r := range d.Webs {
		u := strings.ToLower(cellOf(r, "url") + cellOf(r, "title"))
		valType := "信息展示"
		if containsAny(u, "login", "登录", "admin", "sso", "passport") {
			valType = "登录入口"
		}
		webRows = append(webRows, []string{orDash(cellOf(r, "title")), cellOf(r, "url"), orDash(cellOf(r, "tech")), valType})
	}
	xml = fillTableByHeader(xml, []string{"访问地址", "指纹信息"}, webRows)

	// T13 端口（idx13）
	portRows := [][]string{}
	for _, r := range d.Ports {
		portRows = append(portRows, []string{cellOf(r, "ip"), cellOf(r, "port"), orDash(cellOf(r, "service")), trunc(cellOf(r, "banner"), 80)})
	}
	xml = fillTableByHeader(xml, []string{"风险说明"}, portRows)

	// T15 公众号（idx15）：序号|名称|原始ID|微信号
	oaRows := [][]string{}
	for i, r := range filterKind(d.Digitals, "official_account") {
		oaRows = append(oaRows, []string{strconv.Itoa(i + 1), cellOf(r, "name"), orDash(cellOf(r, "fake_id")), orDash(cellOf(r, "wechat_id"))})
	}
	xml = fillTableByHeader(xml, []string{"原始ID"}, oaRows)

	// T16 小程序（idx16）：序号|名称|AppID|主页
	mpRows := [][]string{}
	for i, r := range filterKind(d.Digitals, "miniprogram") {
		mpRows = append(mpRows, []string{strconv.Itoa(i + 1), cellOf(r, "name"), orDash(cellOf(r, "app_id")), orDash(cellOf(r, "app_url"))})
	}
	xml = fillTableByHeader(xml, []string{"小程序名称"}, mpRows)

	// T19 文档泄露（idx19）：序号|文件标题|来源|文件地址
	docRows := [][]string{}
	for i, w := range d.DocLeaks() {
		docRows = append(docRows, []string{strconv.Itoa(i + 1), cellOf(w, "page_title"), cellOf(w, "web_url"), cellOf(w, "url")})
	}

	// T20 代码泄露（idx20）
	codeRows := [][]string{}
	for i, w := range d.CodeLeaks() {
		codeRows = append(codeRows, []string{strconv.Itoa(i + 1), cellOf(w, "page_title"), cellOf(w, "web_url"), cellOf(w, "url")})
	}
	xml = fillTableByHeaderMulti(xml, []string{"文件标题", "文件地址"}, [][][]string{docRows, codeRows})

	// T21 网盘泄露（idx21）：7 列
	panRows := [][]string{}
	for i, w := range d.WeakByType["panleak"] {
		meta := map[string]any{}
		json.Unmarshal([]byte(cellOf(w, "context")), &meta)
		panRows = append(panRows, []string{
			strconv.Itoa(i + 1), cellOf(w, "page_title"), cellOf(w, "web_url"),
			orDash(humanSize(strOfAny(cellOfMeta(meta, "size_bytes")))), orDash(strOfAny(cellOfMeta(meta, "share_time"))),
			orDash(strOfAny(cellOfMeta(meta, "password"))), cellOf(w, "url"),
		})
	}
	xml = fillTableByHeader(xml, []string{"网盘类型"}, panRows)

	// 漏洞清单表：漏洞名称|漏洞类型|漏洞等级|受影响资产|站点标题|处置等级
	vRows := [][]string{}
	for _, v := range vulns {
		target := cellOf(v, "ip")
		typ := "主机漏洞"
		if u := cellOf(v, "url"); u != "" {
			target = u
			typ = "Web漏洞"
		}
		sev := cellOf(v, "severity")
		dispose := "P3"
		switch sev {
		case "critical", "high":
			dispose = "P1"
		case "medium":
			dispose = "P2"
		}
		vRows = append(vRows, []string{
			trunc(cellOf(v, "name"), 80), typ, sevName(sev),
			target, orDash(cellOf(v, "domain")), dispose,
		})
	}
	xml = fillTableByHeader(xml, []string{"漏洞名称", "漏洞等级"}, vRows)

	return xml, nil
}

func filterKind(rows []map[string]any, kind string) []map[string]any {
	out := []map[string]any{}
	for _, r := range rows {
		if cellOf(r, "kind") == kind {
			out = append(out, r)
		}
	}
	return out
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func cellOfMeta(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func strOfAny(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

// humanSize 字节数（JSON 数字）→ 可读大小
func humanSize(s string) string {
	if s == "" || s == "0" {
		return s
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n <= 0 {
		return s
	}
	switch {
	case n < 1024:
		return fmt.Sprintf("%.0fB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.2fKB", n/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.2fMB", n/1024/1024)
	}
	return fmt.Sprintf("%.2fGB", n/1024/1024/1024)
}
