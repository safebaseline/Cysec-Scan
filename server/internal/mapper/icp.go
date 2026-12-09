package mapper

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ICP 备案校验：搜索引擎采集到的域名，查询其备案主体单位（0.zone site 数据的
// company 数组——0.zone 数据源自工信部备案库，主体名称即备案名称），与任务输入的
// 公司名称比对，一致才入库并进入空间测绘精确查询；不一致或无备案记录的域名丢弃，
// 不入库也不测绘。

// ICPOrgOfDomain 查询域名（按主域）的备案主体单位集合：0.zone site 查询
// url=="域名"，从返回行中提取 company 数组并集。引擎未启用/未配置 Key 时报错，
// 调用方按「查询失败放行」策略处理（保可用性，不因配额/网络问题瘫痪采集）
func ICPOrgOfDomain(cfg Config, domain string) ([]string, error) {
	if !cfg.ZeroZoneEnable || strings.TrimSpace(cfg.ZeroZoneKeyID) == "" {
		return nil, fmt.Errorf("未配置 0.zone Key（系统设置→空间测绘→0.zone），无法查询 ICP 备案主体")
	}
	body, err := providerPostMax("0.zone", effectiveInterval("0.zone", cfg),
		endpointURL(cfg.ZeroZoneBaseURL, defaultZeroZoneURL), map[string]any{
			"query": fmt.Sprintf("url==%q", domain), "query_type": "site", "zone_key_id": cfg.ZeroZoneKeyID,
			"page": 1, "pagesize": 3,
		}, nil, 10<<20)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Code    jsonCode         `json:"code"`
		Message string           `json:"message"`
		Data    []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("响应解析失败: %v", err)
	}
	if resp.Code != "0" {
		return nil, fmt.Errorf("0.zone API(%s): %s", resp.Code, resp.Message)
	}
	companies := map[string]bool{}
	for _, row := range resp.Data {
		for _, c := range companyOfRow(row) {
			companies[c] = true
		}
	}
	out := make([]string, 0, len(companies))
	for c := range companies {
		out = append(out, c)
	}
	return out, nil
}

// companyOfRow 从 0.zone site 行提取主体单位：company 数组元素（备案号 beian 键不是
// 名称，不参与比对）；大小写归一、去空
func companyOfRow(row map[string]any) []string {
	out := []string{}
	if arr, ok := row["company"].([]any); ok {
		for _, v := range arr {
			if s := strings.TrimSpace(fmt.Sprint(v)); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// icpNormalize 归一：小写、去空白/全角半角括号/引号/分隔符（比对用）
func icpNormalize(s string) string {
	return strings.ToLower(strings.NewReplacer(
		" ", "", "　", "", "（", "", "）", "", "(", "", ")", "",
		"“", "", "”", "", "\"", "", "、", "", ",", "", "，", "", "。", "", ".", "",
	).Replace(s))
}

// ICPMatchCompany 备案主体与公司名一致性比对：
//   - loose=false（默认，强匹配）：归一化后全等才算一致。刻意不做包含/简称匹配——
//     上级单位（「上海交通大学」是「上海交通大学医学院」的子串）与本部资产
//     （sjtu.edu.cn）会借子串关系混入医学院项目的资产库
//   - loose=true（宽松包含）：双向包含即一致——附属机构（主体含公司名）与
//     简称场景也能入库，代价是上级单位资产可能一并混入
func ICPMatchCompany(icpName string, orgs []string, loose bool) bool {
	n := icpNormalize(icpName)
	if n == "" {
		return false
	}
	for _, o := range orgs {
		o = icpNormalize(o)
		if o == "" {
			continue
		}
		if n == o || (loose && (strings.Contains(n, o) || strings.Contains(o, n))) {
			return true
		}
	}
	return false
}

// ICPCheckDomain 入库前校验一个域名（按主域查询）的备案主体是否与公司名一致：
//   - verdict=true  = 一致（或 ICP 查询失败放行），域名可入库并进入测绘关联
//   - verdict=false = 明确不一致或无备案记录，丢弃（不入库、不测绘）
//
// loose=true 时改用宽松包含匹配（见 ICPMatchCompany）。
// err 非 nil 表示查询失败（网络/配额），verdict 为放行但调用方应记日志
func ICPCheckDomain(cfg Config, domain string, orgs []string, loose bool) (verdict bool, icpName string, err error) {
	companies, err := ICPOrgOfDomain(cfg, domain)
	if err != nil {
		return true, "", err
	}
	for _, c := range companies {
		if ICPMatchCompany(c, orgs, loose) {
			return true, c, nil
		}
	}
	if len(companies) == 0 {
		return false, "", fmt.Errorf("无备案记录")
	}
	names := strings.Join(companies, "/")
	return false, names, fmt.Errorf("备案主体「%s」与公司名不一致", names)
}
