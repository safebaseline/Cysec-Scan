// Package mapper 空间测绘数据源（Provider）注册中心。
// 对接 FOFA / Quake / Shodan / 0.zone(零零信安) / ZoomEye 五个网络空间测绘引擎，
// 统一输入目标（IP 或域名），统一输出归一化的测绘记录（IP/Domain/Port/Service/URL/Title/指纹）。
// 出站请求统一走 netproxy（受全局代理配置控制）。
package mapper

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"cysec/internal/netproxy"
)

// Config 空间测绘配置（config.yaml 可给默认值，界面可运行时修改并持久化）
type Config struct {
	Enabled    bool `yaml:"enabled" json:"enabled"`         // 总开关
	Size       int  `yaml:"size" json:"size"`               // 每个引擎单次查询条数（默认100）
	IntervalMs int  `yaml:"interval_ms" json:"interval_ms"` // 全局：每引擎两次请求最小间隔毫秒（0=用内置默认，防 429 限流）

	FOFAEnable     bool   `yaml:"fofa_enable" json:"fofa_enable"`
	FOFAKey        string `yaml:"fofa_key" json:"fofa_key"`
	FOFABaseURL    string `yaml:"fofa_base_url" json:"fofa_base_url"`
	FOFAIntervalMs int    `yaml:"fofa_interval_ms" json:"fofa_interval_ms"` // 引擎级请求间隔（优先于全局）

	QuakeEnable     bool   `yaml:"quake_enable" json:"quake_enable"`
	QuakeKey        string `yaml:"quake_key" json:"quake_key"`
	QuakeBaseURL    string `yaml:"quake_base_url" json:"quake_base_url"`
	QuakeIntervalMs int    `yaml:"quake_interval_ms" json:"quake_interval_ms"`

	ShodanEnable     bool   `yaml:"shodan_enable" json:"shodan_enable"`
	ShodanKey        string `yaml:"shodan_key" json:"shodan_key"`
	ShodanBaseURL    string `yaml:"shodan_base_url" json:"shodan_base_url"`
	ShodanIntervalMs int    `yaml:"shodan_interval_ms" json:"shodan_interval_ms"`

	ZeroZoneEnable     bool   `yaml:"zerozone_enable" json:"zerozone_enable"`
	ZeroZoneKeyID      string `yaml:"zerozone_key_id" json:"zerozone_key_id"`
	ZeroZoneBaseURL    string `yaml:"zerozone_base_url" json:"zerozone_base_url"`
	ZeroZoneIntervalMs int    `yaml:"zerozone_interval_ms" json:"zerozone_interval_ms"`
	// ZeroZoneCodePages 代码/文档检索翻页上限（每检索词最多取几页，每页 100 条）。
	// 每页一次调用消耗一份 0.zone 每日配额，默认 10 页（1000 条）防大机构全量拉取烧穿配额
	ZeroZoneCodePages int `yaml:"zerozone_code_pages" json:"zerozone_code_pages"`
	// ZeroZonePages 0.zone 站点资产检索翻页上限（每检索词最多取几页，每页 ≤100 条）
	ZeroZonePages int `yaml:"zerozone_pages" json:"zerozone_pages"`

	// ShodanPages Shodan 检索翻页上限（每检索词最多取几页，每页 100 条由服务端默认）
	ShodanPages int `yaml:"shodan_pages" json:"shodan_pages"`
	// ZoomEyePages ZoomEye 检索翻页上限（每检索词最多取几页，每页 ≤100 条）
	ZoomEyePages int `yaml:"zoomeye_pages" json:"zoomeye_pages"`
	// 页码制引擎每页一次调用消耗对应平台配额/积分，默认 10 页防大机构全量拉取烧穿配额；
	// FOFA/Quake 单次可拉 Size≤1000 不参与翻页

	ZoomEyeEnable     bool   `yaml:"zoomeye_enable" json:"zoomeye_enable"`
	ZoomEyeKey        string `yaml:"zoomeye_key" json:"zoomeye_key"`
	ZoomEyeBaseURL    string `yaml:"zoomeye_base_url" json:"zoomeye_base_url"`
	ZoomEyeIntervalMs int    `yaml:"zoomeye_interval_ms" json:"zoomeye_interval_ms"`

	PanAuth string `yaml:"pan_auth" json:"pan_auth"` // 盘他认证头（Authorization: Bearer …；网盘检测解析真实分享地址，查看消耗站内积分）

	// OrgQueryDisable 停用「公司名 → 空间测绘组织维度查询」通道：公司资产收集改走
	// 纯搜索引擎。组织关联查询常带回共享 IP 上的无关租户资产（同 IP 多主体域名），
	// 对主体域名边界清晰的目标可停用以保资产纯净（零值 false=启用，兼容存量配置）
	OrgQueryDisable bool `yaml:"org_query_disable" json:"org_query_disable"`

	// SearchMapDisable 停用「搜索引擎域名 → 空间测绘精确查询」通道：搜索引擎采集到的
	// 公司相关域名，逐个带入测绘引擎按域名/IP 精确查询关联资产（非组织维度关联，
	// 不带回共享 IP 租户）。零值 false=启用，兼容存量配置
	SearchMapDisable bool `yaml:"search_map_disable" json:"search_map_disable"`

	// IcpCheckDisable 停用「搜索引擎域名 ICP 备案校验」：默认启用——搜索采集域名按
	// 主域查询 0.zone 备案主体，与任务公司名一致才入库并进入测绘关联；不一致或无
	// 备案记录丢弃（ICP 查询失败放行）。关闭后搜索域名不校验直接入库
	IcpCheckDisable bool `yaml:"icp_check_disable" json:"icp_check_disable"`

	// IcpLooseMatch ICP 备案主体改用宽松包含匹配（双向包含即一致）：默认 false=
	// 强匹配（归一化全等），上级单位（「上海交通大学」⊂「上海交通大学医学院」）
	// 与附属机构等子串关系不成立，防关联主体资产混入；勾选后附属机构/简称场景
	// 也能入库，代价是上级单位资产可能一并混入
	IcpLooseMatch bool `yaml:"icp_loose_match" json:"icp_loose_match"`
}

// Record 归一化测绘记录（对应需求文档 6.3 统一输出）
type Record struct {
	Provider    string
	IP          string
	Domain      string
	Port        int
	Protocol    string
	Service     string
	URL         string
	Title       string
	Server      string
	Fingerprint string
	// Company 资产归属主体单位（0.zone site 数据的 company 数组；ICP 备案校验用，
	// 其余引擎无此字段为空）
	Company []string
}

// Provider 测绘引擎适配器接口
type Provider interface {
	Name() string
	// Query target 为 IP 或域名；isDomain 指示是否按域名查询
	Query(cfg Config, target string, isDomain bool) ([]Record, error)
	// QueryByExpr 按引擎原生查询表达式查询（公司组织等高级语法）；nil 表示该引擎不支持
	QueryByExpr(cfg Config, expr string) ([]Record, error)
	// Ready 该引擎当前是否已配置启用
	Ready(cfg Config) bool
}

// orgExprs 各引擎按公司名称的查询表达式（多表达式按序尝试，前者无结果自动降级用下一个）。
// 实测国内高校/事业单位在测绘引擎组织库（org/icp）收录极少，而站点标题通常含机构全称，
// sanitizeOrgQuery 清理公司名中会破坏各引擎查询语法的字符：
// 双引号会提前闭合 FOFA/Quake 的引号包裹值（值注入）、反斜杠可能转义引号、
// 单引号对部分引擎同样是分隔符；统一剔除后再拼表达式（0.zone 值不加引号，同样受益）。
func sanitizeOrgQuery(org string) string {
	r := strings.NewReplacer(`"`, "", `'`, "", `\`, "")
	return strings.TrimSpace(r.Replace(org))
}

// 因此 FOFA/Quake 以 title= 为主表达式、org= 为兜底；Shodan 保留 org；0.zone 用站点标题。
// 公司名统一双引号包裹（先经 sanitizeOrgQuery 剔除引号/反斜杠），含空格的公司名不会被当语法切分。
var orgExprs = map[string][]func(org string) string{
	"fofa": {
		func(org string) string { return fmt.Sprintf(`title="%s"`, sanitizeOrgQuery(org)) },
		func(org string) string { return fmt.Sprintf(`org="%s"`, sanitizeOrgQuery(org)) },
	},
	"quake": {
		func(org string) string { return fmt.Sprintf(`title:"%s"`, sanitizeOrgQuery(org)) },
		func(org string) string { return fmt.Sprintf(`org:"%s"`, sanitizeOrgQuery(org)) },
	},
	"shodan": {
		func(org string) string { return fmt.Sprintf(`org:"%s"`, sanitizeOrgQuery(org)) },
	},
	"zerozone": {
		func(org string) string { return fmt.Sprintf("site.web_title=%s", sanitizeOrgQuery(org)) },
	},
}

// QueryAllOrg 按公司名称查询其互联网资产：向支持组织维度的已启用引擎发起查询
//（FOFA title=/org=、Quake title:/org:、Shodan org:、0.zone 站点标题），聚合去重。
// 返回记录与各引擎错误信息。
func QueryAllOrg(org string) ([]Record, map[string]string) {
	return QueryAllOrgWith(Current(), org)
}

// QueryAllOrgWith 指定配置的公司资产查询（QueryAll 的组织维度版本）。
// 每引擎多表达式按序尝试：前者 0 结果且无错时自动降级下一表达式（org 库对国内机构
// 收录少，title 兜底能实际拿到数据），任一表达式出错记录错误并跳到下一引擎。
func QueryAllOrgWith(cfg Config, org string) ([]Record, map[string]string) {
	if !cfg.Enabled || strings.TrimSpace(org) == "" {
		return nil, nil
	}
	records := []Record{}
	errs := map[string]string{}
	for _, p := range Providers() {
		builds, ok := orgExprs[p.Name()]
		if !ok || !p.Ready(cfg) {
			continue
		}
		for _, build := range builds {
			recs, err := p.QueryByExpr(cfg, build(org))
			if err != nil {
				errs[p.Name()] = err.Error()
				break // 引擎级错误（配额/鉴权）换表达式也无济于事，跳到下一引擎
			}
			if len(recs) == 0 {
				continue // 该维度无收录，降级下一表达式
			}
			for i := range recs {
				recs[i].Provider = p.Name()
			}
			records = append(records, recs...)
			break // 已有结果，不再尝试兜底表达式
		}
	}
	return records, errs
}

var (
	mu       sync.RWMutex
	current  = Config{Size: 100, ZeroZoneCodePages: 10, ZeroZonePages: 10, ShodanPages: 10, ZoomEyePages: 10}
	registed = []Provider{}
)

func init() {
	Register(&fofaProvider{}, &quakeProvider{}, &shodanProvider{}, &zeroZoneProvider{}, &zoomEyeProvider{})
}

// Register 注册测绘引擎适配器
func Register(ps ...Provider) {
	mu.Lock()
	registed = append(registed, ps...)
	mu.Unlock()
}

// Configure 设置当前生效配置（运行时热更新）
func Configure(c Config) {
	if c.Size <= 0 {
		c.Size = 100
	}
	if c.Size > 1000 {
		c.Size = 1000
	}
	if c.ZeroZoneCodePages <= 0 {
		c.ZeroZoneCodePages = 10 // 默认每检索词最多 10 页（1000 条）
	}
	if c.ZeroZoneCodePages > 50 {
		c.ZeroZoneCodePages = 50 // 配额保护硬上限（50 页 = 5000 条/检索词）
	}
	for _, p := range []*int{&c.ZeroZonePages, &c.ShodanPages, &c.ZoomEyePages} {
		if *p <= 0 {
			*p = 10 // 页码制引擎默认每检索词最多 10 页
		}
		if *p > 50 {
			*p = 50 // 配额保护硬上限
		}
	}
	// Quake 域名自愈：旧地址 quake.360.cn 已 308 永久重定向到 quake.360.net（Go 跟随
	// 链路下会拿到空响应，日志表现为「响应解析失败: unexpected end of JSON input」），
	// 存量配置里的旧值自动归一到真实地址
	if strings.Contains(c.QuakeBaseURL, "quake.360.cn") {
		c.QuakeBaseURL = strings.Replace(c.QuakeBaseURL, "quake.360.cn", "quake.360.net", 1)
	}
	mu.Lock()
	current = c
	mu.Unlock()
}

// Current 当前生效配置
func Current() Config {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Providers 已注册引擎列表
func Providers() []Provider {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Provider, len(registed))
	copy(out, registed)
	return out
}

// QueryAll 用当前配置查询所有已启用引擎；返回记录与各引擎错误信息
func QueryAll(target string) ([]Record, map[string]string) {
	return QueryAllWith(Current(), target)
}

// QueryAllWith 指定配置查询（用于未保存的配置测试）
func QueryAllWith(cfg Config, target string) ([]Record, map[string]string) {
	if !cfg.Enabled || target == "" {
		return nil, nil
	}
	isDomain := net.ParseIP(target) == nil
	records := []Record{}
	errs := map[string]string{}
	for _, p := range Providers() {
		if !p.Ready(cfg) {
			continue
		}
		recs, err := p.Query(cfg, target, isDomain)
		if err != nil {
			errs[p.Name()] = err.Error()
			continue
		}
		for i := range recs {
			recs[i].Provider = p.Name()
		}
		records = append(records, recs...)
	}
	return records, errs
}

// httpClient 测绘引擎 API 出站直连，不走全局代理（即使配置了代理）
func httpClient() *http.Client { return netproxy.NewDirectHTTPClient(30, 0) }

// Describe 状态描述
func Describe() string {
	cfg := Current()
	if !cfg.Enabled {
		return "disabled"
	}
	on := []string{}
	for _, p := range Providers() {
		if p.Ready(cfg) {
			on = append(on, p.Name())
		}
	}
	if len(on) == 0 {
		return "enabled（未配置任何数据源）"
	}
	return "enabled: " + strings.Join(on, ", ")
}
