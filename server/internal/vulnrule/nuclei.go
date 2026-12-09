// 官方 nuclei 引擎嵌入（github.com/projectdiscovery/nuclei/v3/lib，MIT）。
// 用于 source=nuclei 规则的真实语义执行——自研简化执行器对官方模板的
// 匹配器语义覆盖不全（unsupported matcher 近似、软 404 未识别等），误报率高；
// 官方引擎保证模板执行结果与 nuclei CLI 完全一致。
package vulnrule

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"cysec/internal/netproxy"
	"cysec/internal/ua"

	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	nucleiCfg "github.com/projectdiscovery/nuclei/v3/pkg/catalog/config"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// disableUpdateOnce 进程级关闭 nuclei 内置的版本检查与模板自动更新
// （模板由平台模板源管理；否则引擎初始化会外联 GitHub 下载官方模板库，直连环境直接超时失败）
var disableUpdateOnce sync.Once

// NucleiFinding 官方引擎检出结果（对齐平台漏洞模型）
type NucleiFinding struct {
	TemplateID  string
	Name        string
	Severity    string
	Description string
	Tags        string
	Host        string
	Port        string
	Scheme      string
	URL         string // 目标基础 URL
	MatchedAt   string // 命中位置
	MatcherName string
	Type        string // 协议类型（http/dns/network/...；非 HTTP 协议无报文语义）
	Request     string
	Response    string
}

// nucleiTemplateRoot nuclei 模板根目录（data/poc/nuclei，含克隆的模板仓库与导入的模板）
var nucleiTemplateRoot string

// SetNucleiTemplateRoot 设置模板根目录（main 启动时接线）
func SetNucleiTemplateRoot(p string) { nucleiTemplateRoot = p }

// NucleiTemplateRoot 返回当前模板根目录（未设置返回空串）
func NucleiTemplateRoot() string { return nucleiTemplateRoot }

// RunNucleiBatch 用官方 nuclei 引擎对一批目标执行指定的 nuclei 模板（按模板 ID 过滤）。
// 出站遵循全局代理配置；超时按任务参数；附带全局出站请求头（含 UA）；ctx 取消即中止扫描。
// onLog 非 nil 时引擎内部日志（warning 及以上：扫描启动/错误/目标失败等）实时转发给调用方
//（任务日志实时显示引擎执行状态）；nil 时引擎日志静默。
func RunNucleiBatch(ctx context.Context, targets, templateIDs []string, timeoutSec int, onLog func(msg string)) ([]NucleiFinding, error) {
	if len(targets) == 0 || len(templateIDs) == 0 || nucleiTemplateRoot == "" {
		return nil, nil
	}
	if timeoutSec <= 0 {
		timeoutSec = 8
	}
	disableUpdateOnce.Do(func() { nucleiCfg.DefaultConfig.DisableUpdateCheck() })

	var mu sync.Mutex
	findings := []NucleiFinding{}

	opts := []nucleilib.NucleiSDKOptions{
		nucleilib.WithTemplatesOrWorkflows(nucleilib.TemplateSources{
			Templates: []string{nucleiTemplateRoot},
		}),
		nucleilib.WithTemplateFilters(nucleilib.TemplateFilters{IDs: templateIDs}),
		nucleilib.WithNetworkConfig(nucleilib.NetworkConfig{
			Timeout: timeoutSec, Retries: 1, MaxHostError: 30, SystemResolvers: true,
		}),
		nucleilib.WithConcurrency(nucleilib.Concurrency{
			TemplateConcurrency: 25, HostConcurrency: 10, TemplatePayloadConcurrency: 10,
			HeadlessHostConcurrency: 5, HeadlessTemplateConcurrency: 5, JavascriptTemplateConcurrency: 10,
			ProbeConcurrency: 25,
		}),
		// 模板由平台自身的模板源管理，禁用引擎内置的模板自动升级/下载（避免初始化时外联 GitHub 超时）
		nucleilib.WithTemplateUpdateCallback(true, nil),
		nucleilib.WithResultCallback(func(event *output.ResultEvent) {
			f := NucleiFinding{
				TemplateID:  event.TemplateID,
				Name:        event.Info.Name,
				Severity:    event.Info.SeverityHolder.Severity.String(),
				Description: event.Info.Description,
				Tags:        event.Info.Tags.String(),
				Host:        event.Host,
				Port:        event.Port,
				Scheme:      event.Scheme,
				URL:         event.URL,
				MatchedAt:   event.Matched,
				MatcherName: event.MatcherName,
				Type:        event.Type,
				Request:     event.Request,
				Response:    event.Response,
			}
			if f.Severity == "" || f.Severity == "unknown" {
				f.Severity = "info"
			}
			mu.Lock()
			findings = append(findings, f)
			mu.Unlock()
		}),
	}
	// 全局出站代理（Web/漏洞层走代理的分流策略）
	if p := netproxy.Current(); p.Enable && p.Type != "" && p.Type != "none" {
		host := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
		px := p.Type + "://" + host
		if p.Username != "" || p.Password != "" {
			px = p.Type + "://" + p.Username + ":" + p.Password + "@" + host
		}
		opts = append(opts, nucleilib.WithProxy([]string{px}, false))
	}
	// 全局出站请求头（User-Agent 为全局 UA，其余为扫描引擎附加头）
	var hdrs []string
	for k, v := range ua.CurrentHeaders() {
		hdrs = append(hdrs, k+": "+v)
	}
	if len(hdrs) > 0 {
		opts = append(opts, nucleilib.WithHeaders(hdrs))
	}
	// 引擎内部日志：每次引擎实例独立 logger，多 worker 并行互不干扰。
	// ⚠ 必须无条件 WithLogger：SDK DefaultOptions 的 Logger 是零值 gologger（nil writer），
	// 不注入时「全局代理连通」路径 loadProxyServers 会调 options.Logger.Verbose() →
	// nil 解引用导致整个进程 panic（代理异常切直连期间不触发，属潜伏崩溃）
	lg := &gologger.Logger{}
	if onLog != nil {
		// 自定义 writer（info 及以上，含 verbose 引擎输出——逐目标/逐模板执行细节）
		// 实时交给调用方（任务日志展示）；调用方自行限流防刷屏
		lg.SetWriter(&forwardWriter{fn: onLog})
		lg.SetMaxLevel(levels.LevelInfo)
		opts = append(opts, nucleilib.WithVerbosity(verbosity(true)))
	} else {
		lg.SetWriter(discardWriter{}) // 静默丢弃：引擎日志不出
		lg.SetMaxLevel(levels.LevelSilent)
		opts = append(opts, nucleilib.WithVerbosity(verbosity(false)))
	}
	opts = append(opts, nucleilib.WithLogger(lg))

	ne, err := nucleilib.NewNucleiEngine(opts...)
	if err != nil {
		return nil, fmt.Errorf("nuclei 引擎初始化失败: %w", err)
	}
	defer ne.Close()
	ne.LoadTargets(targets, false)
	if err := ne.ExecuteCallbackWithCtx(ctx); err != nil {
		return findings, fmt.Errorf("nuclei 执行失败: %w", err)
	}
	return findings, nil
}

// discardWriter 静默 writer：无日志回调时注入引擎，避免零值 Logger 的 nil writer
// 在代理连通路径（loadProxyServers→Logger.Verbose()）触发进程级 panic
type discardWriter struct{}

func (discardWriter) Write(_ []byte, _ levels.Level) {}

// forwardWriter gologger writer 桥：引擎内部日志（info+，verbose 引擎输出）转发给回调。
// 清洗 ANSI 颜色码、多行拆分、空行丢弃
type forwardWriter struct {
	fn func(msg string)
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

func (w *forwardWriter) Write(data []byte, level levels.Level) {
	if w == nil || w.fn == nil {
		return
	}
	clean := ansiRe.ReplaceAllString(strings.TrimSpace(string(data)), "")
	for _, line := range strings.Split(clean, "\n") {
		if line = strings.TrimRight(line, "\r"); strings.TrimSpace(line) != "" {
			w.fn(line)
		}
	}
}

// verbosity 输出级别：带日志回调的批次启用 verbose（引擎逐目标/逐模板执行细节）；
// NUCLEI_DEBUG=1 时输出调试（请求/响应报文）；否则静默
func verbosity(verbose bool) nucleilib.VerbosityOptions {
	if os.Getenv("NUCLEI_DEBUG") == "1" {
		return nucleilib.VerbosityOptions{Verbose: true, Debug: true, DebugRequest: true, DebugResponse: true}
	}
	if verbose {
		return nucleilib.VerbosityOptions{Verbose: true}
	}
	return nucleilib.VerbosityOptions{Silent: true}
}
