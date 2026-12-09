// 移动资产发现（0.zone query_type=app）：按公司名检索微信公众号/微信小程序/安卓APK/iOS，
// 返回可直接入库 model.AssetDigital 的记录（identifier 由 store 层推导：app_id→wechat_id→name）。
// 与代码检索共用 0.zone 端点、节流与 429 退避；仅 VIP 账户可用。
package mapper

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"cysec/internal/model"
)

// invalidXMLCharsRe XML 1.0 不允许的控制字符（0.zone 原文可能携带 NUL/退格等）
var invalidXMLCharsRe = regexp.MustCompile(`[\x{0}-\x{8}\x{B}\x{C}\x{E}-\x{1F}\x{7F}-\x{9F}\x{FFFE}\x{FFFF}]`)

// sanitizeXMLText 剥离字符串中的非法 XML 控制字符（docx/xlsx 写入前统一净化）
func sanitizeXMLText(s string) string {
	return invalidXMLCharsRe.ReplaceAllString(s, "")
}

// appKindOf 0.zone 应用类型 → 数字资产 kind 与平台
func appKindOf(t string) (string, string) {
	switch t {
	case "微信公众号":
		return "official_account", ""
	case "微信小程序":
		return "miniprogram", ""
	case "安卓APK", "iOS":
		return "app", t
	}
	return "app", t
}

// firstOr 取 m[key] 的字符串值，为空时回退 fallback
func firstOr(m map[string]any, key string, fallback any) string {
	if s := firstStr(m[key]); s != "" {
		return s
	}
	return firstStr(fallback)
}

// firstObj 取子对象，缺失/类型不符返回 nil
func firstObj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// QueryAppAssets 按 0.zone app 查询语法检索移动端应用资产
//（如 related_company=="公司名"、type=微信小程序），返回当页结果与总命中数。
func QueryAppAssets(cfg Config, expr string, pagesize int) ([]model.AssetDigital, int, error) {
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
	if strings.TrimSpace(cfg.ZeroZoneKeyID) == "" {
		return nil, 0, fmt.Errorf("未配置 0.zone Key ID（系统设置→空间测绘→0.zone）")
	}
	body, err := providerPost("0.zone", effectiveInterval("0.zone", cfg),
		endpointURL(cfg.ZeroZoneBaseURL, defaultZeroZoneURL), map[string]any{
			"query": expr, "query_type": "app", "zone_key_id": cfg.ZeroZoneKeyID,
			"page": 1, "pagesize": pagesize,
		}, nil)
	if err != nil {
		return nil, 0, err
	}
	var resp struct {
		Code    jsonCode         `json:"code"`
		Message string           `json:"message"`
		Total   int              `json:"total"`
		Data    []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("响应解析失败: %v", err)
	}
	if resp.Code != "0" {
		return nil, 0, fmt.Errorf("0.zone API(%s): %s", resp.Code, resp.Message)
	}
	items := []model.AssetDigital{}
	for _, d := range resp.Data {
		typ := firstStr(d["type"])
		kind, platform := appKindOf(typ)
		// msg 子对象承载标识与详情字段；缺失时退回顶层
		msg := firstObj(d["msg"])
		name := firstStr(d["title"])
		if name == "" {
			name = firstStr(d["name"])
		}
		items = append(items, model.AssetDigital{
			Kind:         kind,
			Name:         name,
			AppID:        firstOr(msg, "app_id", d["app_id"]),
			WechatID:     firstOr(msg, "wechat_id", d["wechat_id"]),
			FakeID:       firstOr(msg, "wechat_fakeid", d["wechat_fakeid"]),
			Platform:     platform,
			Owner:        firstOr(msg, "company", d["company"]),
			ICP:          firstStr(d["icp"]),
			ServiceType:  firstOr(msg, "service_type", d["service_type"]),
			Code:         firstOr(msg, "code", d["code"]),
			IconURL:      firstOr(msg, "iconUrl", d["icon_url"]),
			AppURL:       firstOr(msg, "app_url", d["app_url"]),
			Description:  sanitizeXMLText(firstOr(msg, "introduction", d["introduction"])),
			ExtInfo:      firstOr(msg, "ext_information", d["ext_information"]),
			Source:       "0.zone",
		})
	}
	return items, resp.Total, nil
}