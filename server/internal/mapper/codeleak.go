// 代码/文档泄露检测（0.zone query_type=code）：检索互联网上泄露或公开的代码与文档
//（Github/Gitlab/Gitee/配置文件/文库/论坛等来源）。与站点测绘共用端点、节流与 429 退避；
// Key 复用 0.zone Key ID（站点查询与代码检索同一 Key，代码检索需账户开通对应权限）。
package mapper

import (
	"encoding/json"
	"fmt"
	"strings"
)

// CodeLeak 代码/文档泄露检索结果（json 直出前端预览）。
// CodeDetail 截断至 1000 字符，防止超长源文撑爆响应（入库亦按此长度存 evidence）。
type CodeLeak struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Path            string         `json:"path"`
	URL             string         `json:"url"`
	SHA             string         `json:"sha"`
	Keyword         string         `json:"keyword"`
	Tags            string         `json:"tags"`
	FileExtension   string         `json:"file_extension"`
	Source          string         `json:"source"`
	Score           int            `json:"score"`
	CodeDetail      string         `json:"code_detail"`
	Timestamp       string         `json:"timestamp"`
	TimestampUpdate string         `json:"timestamp_update"`
	DetailParsing   map[string]any `json:"detail_parsing"`
	Repository      map[string]any `json:"repository"`
	Owner           map[string]any `json:"owner"`
}

// QueryCodeLeaks 按 0.zone 代码/文档语法查询（如 password、tags=配置文件、related_company==公司名、
// code_detail==jdbc:mysql&&suffix=properties），返回当页结果与总命中数；pagesize 上限 100，
// page 从 1 计（≤0 归一为 1）——大机构命中数千条时由调用方翻页（任务阶段受 ZeroZoneCodePages
// 上限保护配额）。
func QueryCodeLeaks(cfg Config, expr string, pagesize int, page int) ([]CodeLeak, int, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, 0, fmt.Errorf("查询语句为空")
	}
	if len(expr) > 500 {
		return nil, 0, fmt.Errorf("查询语句长度 %d 字符，不可超过 500", len(expr))
	}
	if pagesize <= 0 || pagesize > 100 {
		pagesize = 100
	}
	if page <= 0 {
		page = 1
	}
	key := strings.TrimSpace(cfg.ZeroZoneKeyID)
	if key == "" {
		return nil, 0, fmt.Errorf("未配置 0.zone Key ID（系统设置→空间测绘→0.zone）")
	}
	// 代码检索 100 条含完整源文实测可达 13MB+，响应上限放宽到 64MB（默认 10MB 会截断 JSON）
	body, err := providerPostMax("0.zone", effectiveInterval("0.zone", cfg),
		endpointURL(cfg.ZeroZoneBaseURL, defaultZeroZoneURL), map[string]any{
			"query": expr, "query_type": "code", "zone_key_id": key,
			"page": page, "pagesize": pagesize,
		}, nil, 64<<20)
	if err != nil {
		return nil, 0, err
	}
	var resp struct {
		Code    jsonCode         `json:"code"` // 实测为数字 0；宽容字符串形态与站点查询同防
		Message string           `json:"message"`
		Total   any              `json:"total"` // 容错字符串 "N/A" 等形态
		Data    []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("响应解析失败: %v", err)
	}
	if resp.Code != "0" {
		return nil, 0, fmt.Errorf("0.zone API(%s): %s", resp.Code, resp.Message)
	}
	items := []CodeLeak{}
	for _, d := range resp.Data {
		items = append(items, CodeLeak{
			ID: firstStr(d["_id"]), Name: firstStr(d["name"]), Path: firstStr(d["path"]),
			URL: firstStr(d["url"]), SHA: firstStr(d["sha"]), Keyword: firstStr(d["keyword"]),
			Tags: joinAny(d["tags"]), FileExtension: firstStr(d["file_extension"]),
			Source: firstStr(d["source"]), Score: firstInt(d["score"]),
			CodeDetail:      truncateStr(firstStr(d["code_detail"]), 1000),
			Timestamp:       firstStr(d["timestamp"]),
			TimestampUpdate: firstStr(d["timestamp_update"]),
			DetailParsing:   asMap(d["detail_parsing"]),
			Repository:      asMap(d["repository"]),
			Owner:           asMap(d["owner"]),
		})
	}
	return items, firstInt(resp.Total), nil
}

// joinAny 标签类字段容错拼接：字符串原样，数组逗号连接
func joinAny(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			if s := firstStr(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}

// asMap 对象类字段容错转换：非对象一律 nil
func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}
