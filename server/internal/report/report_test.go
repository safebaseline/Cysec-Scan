package report

import (
	"archive/zip"
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/xuri/excelize/v2"

	"cysec/internal/model"
	"cysec/internal/store"
)

// seedReportProject 造一个含各类检测数据的项目
func seedReportProject(t *testing.T) (*store.Store, int64) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	pid, err := st.CreateProject(&model.Project{Name: "测试大学"})
	if err != nil {
		t.Fatal(err)
	}
	// 资产
	st.UpsertIP(model.AssetIP{ProjectID: pid, IP: "192.0.2.10", Network: "public", Source: "手工"})
	st.UpsertIP(model.AssetIP{ProjectID: pid, IP: "192.0.2.11", Network: "public", Source: "手工"})
	st.UpdateIPAlive("192.0.2.10", pid, true, "icmp", 12)
	st.Exec(`INSERT OR IGNORE INTO asset_domains(project_id,domain,ip,source,first_seen) VALUES(?,?,?,?,?)`, pid, "a.test.edu.cn", "192.0.2.10", "测绘", store.NowLocal())
	st.Exec(`INSERT OR IGNORE INTO asset_ports(project_id,ip,port,protocol,service,version,source,first_seen) VALUES(?,?,?,?,?,?,?,?)`, pid, "192.0.2.10", 443, "tcp", "https", "nginx", "端口扫描", store.NowLocal())
	st.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://portal.test.edu.cn/", IP: "192.0.2.10", Title: "统一身份认证登录", Tech: "Nginx"})
	st.UpsertWeb(model.AssetWeb{ProjectID: pid, URL: "https://www.test.edu.cn/", IP: "192.0.2.11", Title: "官网门户"})
	// 数字资产
	st.UpsertDigital(model.AssetDigital{ProjectID: pid, Kind: "official_account", Name: "测试大学服务号", WechatID: "gh_test_0001", FakeID: "fakeid1"})
	st.UpsertDigital(model.AssetDigital{ProjectID: pid, Kind: "miniprogram", Name: "测试大学小程序", AppID: "wx1111222233334444"})
	// 漏洞（一条实报中危、一条误报不计）
	st.Exec(`INSERT OR IGNORE INTO vulnerabilities(project_id,vuln_id,name,severity,ip,url,description,solution,evidence,mark,first_seen,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, pid, "TEST-001", "测试漏洞-标题", "medium", "192.0.2.10", "https://portal.test.edu.cn/", "描述", "升级修复", "证据内容", "confirmed", store.NowLocal(), store.NowLocal())
	st.Exec(`INSERT OR IGNORE INTO vulnerabilities(project_id,vuln_id,name,severity,ip,url,description,solution,evidence,mark,first_seen,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, pid, "TEST-002", "误报漏洞", "high", "192.0.2.11", "https://www.test.edu.cn/", "描述", "—", "证据", "false_positive", store.NowLocal(), store.NowLocal())
	// 弱点：文档泄露/代码泄露/网盘泄露/暗链
	st.UpsertWeaknessBatch([]model.Weakness{
		{ProjectID: pid, Type: "codeleak", WebURL: "wenku.baidu.com", PageTitle: "管理制度汇编", URL: "https://wenku.baidu.com/view/xxx", Anchor: "文档", Detail: "d"},
		{ProjectID: pid, Type: "codeleak", WebURL: "github.com", PageTitle: "config.py", URL: "https://github.com/t/r/b/c.py", Anchor: "Github,配置文件", Detail: "d"},
		{ProjectID: pid, Type: "panleak", WebURL: "百度网盘", PageTitle: "内部资料合集", URL: "https://pan.baidu.com/s/abc",
			Detail: "内部资料合集（百度网盘，1.00GB，分享于 2026-01-02 03:04:05）",
			Context: `{"password":"8x2k","size_bytes":1073741824,"share_time":"2026-01-02 03:04:05","file_list":["a.xlsx"]}`},
		{ProjectID: pid, Type: "darklink", WebURL: "https://www.test.edu.cn/", URL: "https://bad.example/", Anchor: "博彩", Severity: "high"},
	})
	return st, pid
}

// TestBuildExcelSheets Excel：sheet 全集、行数与单元格值
func TestBuildExcelSheets(t *testing.T) {
	st, pid := seedReportProject(t)
	d, err := GatherReportData(st, pid)
	if err != nil {
		t.Fatal(err)
	}
	if d.ProjectName != "测试大学" {
		t.Fatalf("项目名: %q", d.ProjectName)
	}
	if len(d.ConfirmVulns()) != 1 {
		t.Fatalf("非误报漏洞应 1 条，实际 %d", len(d.ConfirmVulns()))
	}
	if len(d.DocLeaks()) != 1 || len(d.CodeLeaks()) != 1 {
		t.Fatalf("文档/代码泄露拆分异常: %d/%d", len(d.DocLeaks()), len(d.CodeLeaks()))
	}
	b, err := BuildExcel(d)
	if err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sheets := f.GetSheetList()
	if len(sheets) != 14 {
		t.Fatalf("应 14 个 sheet，实际 %d: %v", len(sheets), sheets)
	}
	for _, want := range []string{"概览", "IP资产", "域名资产", "端口服务", "Web资产", "URL资产", "数字资产", "漏洞风险", "暗链", "坏链", "敏感字", "敏感信息", "代码文档泄露", "网盘泄露"} {
		found := false
		for _, s := range sheets {
			if s == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("缺少 sheet: %s", want)
		}
	}
	// IP sheet 应 2 行数据；首行 IP
	if rows, _ := f.GetRows("IP资产"); len(rows) != 3 || rows[1][0] != "192.0.2.10" {
		t.Fatalf("IP资产行数/内容异常: %v", rows)
	}
	// 漏洞 sheet：全部 2 条（含误报行，标记列区分；Word 报告才剔除误报）
	if rows, _ := f.GetRows("漏洞风险"); len(rows) != 3 {
		t.Fatalf("漏洞行数应 3（表头+2），实际 %d", len(rows))
	}
	// 网盘泄露 sheet 首行含提取码与大小
	if rows, _ := f.GetRows("网盘泄露"); len(rows) != 2 {
		t.Fatalf("网盘泄露行数应 2，实际 %d", len(rows))
	}
}

// TestBuildWordTemplate Word：zip 可解析、token 替换、表格填充、页眉替换
func TestBuildWordTemplate(t *testing.T) {
	st, pid := seedReportProject(t)
	d, err := GatherReportData(st, pid)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildWord(d)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("生成的 docx 无法解析: %v", err)
	}
	readPart := func(name string) string {
		for _, f := range zr.File {
			if f.Name == name {
				rc, _ := f.Open()
				defer rc.Close()
				data, _ := io.ReadAll(rc)
				return string(data)
			}
		}
		return ""
	}
	doc := readPart("word/document.xml")
	if doc == "" {
		t.Fatal("缺少 document.xml")
	}
	if strings.Contains(doc, "示例大学医学院") {
		t.Fatal("正文仍含样例单位名")
	}
	if !strings.Contains(doc, "测试大学") {
		t.Fatal("正文未含项目名")
	}
	if !strings.Contains(doc, "a.test.edu.cn") || !strings.Contains(doc, "192.0.2.10") {
		t.Fatal("正文未含资产数据")
	}
	if !strings.Contains(doc, "统一身份认证登录") || !strings.Contains(doc, "登录入口") {
		t.Fatal("WEB 表未填充或价值类型判定失败")
	}
	if !strings.Contains(doc, "测试漏洞-标题") || !strings.Contains(doc, "中危") || !strings.Contains(doc, "P2") {
		t.Fatal("漏洞表未填充（名称/等级/处置等级）")
	}
	if !strings.Contains(doc, "内部资料合集") || !strings.Contains(doc, "1.00GB") || !strings.Contains(doc, "8x2k") {
		t.Fatal("网盘表未填充（名称/大小/提取码）")
	}
	// 概述统计段已重写（含真实数字）+ 概览表数量列已更新
	if !strings.Contains(doc, "根域名 1 个") || !strings.Contains(doc, "存活主机 1 台") {
		t.Fatal("概述统计段未重写")
	}
	if !strings.Contains(doc, "1 条数据（1 条中危）") || !strings.Contains(doc, "1 条数据") {
		t.Fatal("概览表数量列未更新")
	}
	// 误报漏洞不出现
	if strings.Contains(doc, "误报漏洞") {
		t.Fatal("误报漏洞不应出现在报告")
	}
	// 页眉替换（任一 header 含项目名）
	headerOK := false
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "word/header") && strings.HasSuffix(f.Name, ".xml") {
			rc, _ := f.Open()
			data, _ := io.ReadAll(rc)
			rc.Close()
			if strings.Contains(string(data), "测试大学") {
				headerOK = true
			}
		}
	}
	if !headerOK {
		t.Fatal("页眉未替换单位名")
	}
	// 表格结构完整：填充后的表仍为合法 <w:tbl>…</w:tbl> 且行数合理（子域名表 = 表头+1）
	tbls := tblRe.FindAllString(doc, -1)
	if len(tbls) != 21 {
		t.Fatalf("模板表数应保持 21，实际 %d", len(tbls))
	}
	// IP 资产表（表头含 关联域名）：表头 + 2 台 IP = 3 行
	ipTbl := ""
	for _, tb := range tbls {
		if trs := trRe.FindAllString(tb, -1); len(trs) > 0 && strings.Contains(wtTextAll(trs[0]), "关联域名") {
			ipTbl = tb
			break
		}
	}
	if ipTbl == "" {
		t.Fatal("未找到 IP 资产表")
	}
	if n := len(trRe.FindAllString(ipTbl, -1)); n != 3 {
		t.Fatalf("IP 资产表应 3 行（表头+2），实际 %d", n)
	}
}

// TestRootDomainHelper 根域名推导
func TestRootDomainHelper(t *testing.T) {
	for in, want := range map[string]string{
		"a.test.edu.cn": "test.edu.cn", "x.gov.cn": "x.gov.cn", "deep.a.example.com": "example.com", "example.com": "example.com", "": "",
	} {
		if got := rootDomain(in); got != want {
			t.Errorf("rootDomain(%q)=%q want %q", in, got, want)
		}
	}
}

var _ = regexp.MustCompile // 保持引用一致性（若未用到则移除）
