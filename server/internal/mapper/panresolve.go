// 真实网盘地址解析：盘他详情页（panothers.com/resource/xxx）仅对登录用户返回
// 真实分享链接（站内积分制）。用户在系统设置填写认证头（Authorization: Bearer …），
// 入库/补全时逐条换取真实网盘地址（server 前缀 + link + ?pwd=提取码，与盘他前端
// "链接直达"同款拼装）。未配置认证头或解析失败时保底使用盘他详情页地址，不阻断入库。
package mapper

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// server 编码 → 真实网盘分享链接前缀
var panServerPrefix = map[string]string{
	"1": "https://pan.baidu.com/s/1",
	"2": "https://www.lanzoui.com/",
	"3": "https://www.aliyundrive.com/s/",
	"4": "https://pan.quark.cn/s/",
	"5": "https://cloud.189.cn/t/",
	"6": "https://pan.xunlei.com/s/",
}

// panAPIBase 详情 API 基址（包级变量便于测试注入 httptest）
var panAPIBase = panSite + "/api"

// panResolveCache 详情页 → 真实地址解析缓存（避免重复消耗站内积分）
var (
	panResolveMu    sync.Mutex
	panResolveCache = map[string]panResolveEntry{}
)

type panResolveEntry struct {
	real string
	at   int64
}

const panResolveTTL = 6 * 3600 // 6 小时

// panAuthHeader 归一认证头：用户可填完整 "Bearer xxx" 或仅 token，统一补 Bearer 前缀
func panAuthHeader(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(v), "bearer ") {
		return v
	}
	return "Bearer " + v
}

// ResolvePanRealURLCached 带缓存的解析（同详情页 6 小时内只请求一次）
func ResolvePanRealURLCached(cfg Config, detailURL string) (string, bool, error) {
	panResolveMu.Lock()
	if e, ok := panResolveCache[detailURL]; ok && time.Now().Unix()-e.at < panResolveTTL {
		panResolveMu.Unlock()
		return e.real, e.real != "", nil
	}
	panResolveMu.Unlock()
	real, ok, err := ResolvePanRealURL(cfg, detailURL)
	if ok {
		panResolveMu.Lock()
		panResolveCache[detailURL] = panResolveEntry{real: real, at: time.Now().Unix()}
		panResolveMu.Unlock()
	}
	return real, ok, err
}

// ResolvePanRealURL 解析盘他详情页对应的真实网盘分享地址。
// 返回 (真实地址, 是否成功, 错误)：未配置认证头返回 (false, nil)；失败不阻断入库。
func ResolvePanRealURL(cfg Config, detailURL string) (string, bool, error) {
	auth := panAuthHeader(cfg.PanAuth)
	if auth == "" {
		return "", false, nil // 未配置认证头：不解析，调用方保底详情页地址
	}
	// SSRF 白名单：详情页仅允许盘他官方域
	u, err := url.Parse(detailURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", false, fmt.Errorf("非法详情页地址")
	}
	host := strings.ToLower(u.Hostname())
	if host != "www.panothers.com" && host != "panothers.com" {
		return "", false, fmt.Errorf("详情页地址域非法: %s", host)
	}
	key := strings.TrimPrefix(u.Path, "/resource/")
	if key == "" || key == u.Path {
		return "", false, fmt.Errorf("详情页地址缺少资源标识")
	}
	throttle("panothers", 1000)
	req, err := http.NewRequest("GET", panAPIBase+"/resources/"+url.PathEscape(key), nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("User-Agent", searchUA)
	resp, err := httpClient().Do(req)
	if err != nil {
		return "", false, fmt.Errorf("盘他详情获取失败: %s", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return "", false, fmt.Errorf("认证头无效或已过期（HTTP %d），请在系统设置更新 Authorization", resp.StatusCode)
	}
	if resp.StatusCode != 200 {
		return "", false, fmt.Errorf("盘他详情获取失败: HTTP %d: %s", resp.StatusCode, truncateStr(string(body), 120))
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return "", false, fmt.Errorf("盘他详情响应解析失败: %v", err)
	}
	// 响应可能包在 {"data":{...}} 中：优先取 data 对象，缺失时退回顶层
	obj := m
	if d, ok := m["data"].(map[string]any); ok {
		obj = d
	}
	link, _ := obj["link"].(string)
	if link == "" {
		// 业务拒绝（如"积分不足，无法查看资源"）：带回明确原因，便于界面提示
		if msg, _ := m["message"].(string); msg != "" {
			return "", false, fmt.Errorf("%s", msg)
		}
		if msg, _ := obj["message"].(string); msg != "" {
			return "", false, fmt.Errorf("%s", msg)
		}
		return "", false, nil // 未返回链接且无提示（多为积分不足）
	}
	server, _ := obj["server"].(string)
	prefix := panServerPrefix[server] // 未知编码时前缀为空，直接用 link 原文
	real := prefix + strings.TrimPrefix(link, "/")
	if pwd, _ := obj["password"].(string); pwd != "" {
		real += "?pwd=" + pwd
	}
	return real, true, nil
}