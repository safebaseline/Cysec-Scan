package engine

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"cysec/internal/ai"
	"cysec/internal/config"
	"cysec/internal/events"
	"cysec/internal/mapper"
	"cysec/internal/model"
	"cysec/internal/netproxy"
	"cysec/internal/plugins"
	"cysec/internal/store"
	"cysec/internal/subdomain"

	_ "cysec/plugins/builtin" // 注册内置插件
)

// Engine 任务调度器 + 扫描流水线
type Engine struct {
	store *store.Store
	cfg   *config.Config

	mu              sync.Mutex
	running         map[int64]*taskRun // taskID -> 运行状态
	stopPoll        chan struct{}
	autoScanQueue   chan autoScanJob  // 新增 Web 资产实时漏洞扫描队列（nil 表示未启用）
	aiQueue         chan aiAnalyzeJob // 新增漏洞实时 AI 研判队列（nil 表示未启用）
	nucleiScanQueue chan autoScanJob  // 新 Web 资产官方 nuclei 引擎实时扫描队列（nil 表示未启用）

	sensMu    sync.Mutex   // 敏感字/暗链订阅词表内存缓存
	sensWords []string     // 生效敏感字词表（nil = 未加载）
	sensDark  []string     // 生效暗链关键词订阅部分（nil = 未加载）
	subUpdMu  sync.Mutex   // 订阅拉取串行化（手动/自动并发触发）

	// nucleiTaskMu / nucleiPending / nucleiEnded / nucleiTotal 任务级 nuclei 引擎
	// 扫描跟踪：vulnscan 阶段提交的站点在共享队列异步执行，任务保持运行态直至
	// 本任务提交的扫描全部完成，由消费侧回调收尾置 done（进度随批次完成推进）。
	// nucleiCancel 任务级取消通道（跟踪表存活期间可广播）——「保持运行态等引擎」
	// 的任务主流程已退出、running 注册已删，终止按钮经此通道停止引擎扫描并清空
	// 待完成集合（批次监听在 running 缺失时回落到本通道）。
	// 内存态：服务重启队列丢失时任务会停留运行态，用「重启」按钮重新执行即可
	nucleiTaskMu  sync.Mutex
	nucleiPending map[int64]map[string]bool // taskID → 待完成站点集合
	nucleiEnded   map[int64]bool            // taskID → 主流程已结束、仅剩 nuclei 待完成
	nucleiTotal   map[int64]int             // taskID → 提交站点总数（进度分母）
	nucleiCancel  map[int64]chan struct{}   // taskID → 取消通道（跟踪存活期）
}

// taskRun 任务运行句柄：cancel 关闭即取消；pause/resume 用"关闭=广播"传递信号——
// 暂停对全部并发 worker 可见（而非单消费者信号），恢复时轮换新通道以支持多次暂停。
type taskRun struct {
	cancel  chan struct{}
	pause   chan struct{}
	resume  chan struct{}
	pmu     sync.Mutex // 保护 pause/resume 通道的轮换
	scanMu  sync.Mutex
	scanned map[string]bool // 本轮任务已内联执行过检测的资产（key=phase\x00url/ip），独立阶段补扫据此去重
}

func New(st *store.Store, cfg *config.Config) *Engine {
	e := &Engine{
		store:    st,
		cfg:      cfg,
		running:  map[int64]*taskRun{},
		stopPoll: make(chan struct{}),
	}
	go e.pollLoop()
	go e.monitorLoop()
	go e.sensSubLoop()
	e.sanitizeSensSubLists() // 启动清理存量词表中的单字词条（同步执行，先于词表缓存加载）
	e.cachedSensWords()      // 触发词表缓存加载并同步状态词数（上次运行清空/增删后状态可能残留旧值）
	e.startAutoScan()
	e.startAIAnalyze()
	e.startNucleiScan()
	return e
}

// ParseInterval 周期字符串 -> 时长；非法返回 0。
// 预设（8h / 24h / 1w）与自定义整数小时 Nh（1 ≤ n ≤ 8760，如 6h）；
// 自定义周期按小时设计，纯数字（如 6）也按小时解析。
func ParseInterval(s string) time.Duration {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "", "0":
		return 0
	case "8h":
		return 8 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "1w":
		return 7 * 24 * time.Hour
	}
	s = strings.TrimSuffix(s, "h") // 纯数字按小时
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 8760 {
		return 0
	}
	return time.Duration(n) * time.Hour
}

// monitorLoop 资产监控调度：每分钟检查周期任务，上次运行结束 + 周期到期后自动重新排队
func (e *Engine) monitorLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopPoll:
			return
		case <-ticker.C:
			tasks, err := e.store.RecurringTasks()
			if err != nil {
				continue
			}
			for _, t := range tasks {
				d := ParseInterval(t.ScanInterval)
				if d <= 0 || t.EndedAt == nil {
					continue
				}
				// done 正常重排；failed（上次执行出错）也纳入到期重试，周期监控不因一次失败停摆；
				// canceled=用户主动停止、running/pending=执行流负责，均不重排
				if t.Status != "done" && t.Status != "failed" {
					continue
				}
				if time.Since(*t.EndedAt) >= d {
					msg := "周期任务到期（" + t.ScanInterval + "），自动重新执行"
					if t.Status == "failed" {
						msg = "周期任务到期（" + t.ScanInterval + "），上次执行失败，自动重试"
					}
					e.store.LogTask(t.ID, "info", msg)
					e.store.RequeueTask(t.ID)
				}
			}
		}
	}
}

// pollLoop 任务轮询：取 pending 任务按优先级执行（MVP 单机 Worker；多 Worker 可通过共享队列扩展）。
// 全局任务并发上限（H3）：运行中任务数达到 scan.max_running_tasks（默认 2）时 pending 留队等待，
// 防止 N 个任务同时并行（各自 8 并发 IP worker + 端口 256 并发）造成资源与目标侧压力失控；
// priority 仅决定启动顺序，不突破上限。计数取内存存活执行（len(e.running)），
// 不受重启遗留的僵尸 running 行影响。
func (e *Engine) pollLoop() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopPoll:
			return
		case <-ticker.C:
			if e.runningCount() >= e.maxRunningTasks() {
				continue
			}
			id, ok := e.store.NextPendingTask()
			if !ok {
				continue
			}
			go e.Execute(id)
		}
	}
}

// defaultMaxRunningTasks 全局同时运行任务默认上限（配置 <=0 时生效）
const defaultMaxRunningTasks = 2

func (e *Engine) maxRunningTasks() int {
	if e.cfg.Scan.MaxRunningTasks > 0 {
		return e.cfg.Scan.MaxRunningTasks
	}
	return defaultMaxRunningTasks
}

// runningCount 当前存活执行的任务数（含暂停态；不含 autoscan/nuclei 等队列 worker）
func (e *Engine) runningCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.running)
}

// IsRunning 判断任务是否存在存活执行协程
func (e *Engine) IsRunning(taskID int64) bool {
	e.mu.Lock()
	_, ok := e.running[taskID]
	e.mu.Unlock()
	return ok
}

// StopAndWait 取消任务的存活执行并等待其退出（限时）。
// 修复重启竞态：旧执行协程未退出时，新 Execute 会被防重入守卫静默丢弃，
// 任务状态将卡在 pending；重启前必须先让旧执行真正结束。
func (e *Engine) StopAndWait(taskID int64, timeout time.Duration) bool {
	_ = e.Cancel(taskID)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !e.IsRunning(taskID) {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return !e.IsRunning(taskID)
}

// Submit 提交任务（状态 pending，由 pollLoop 调度）
func (e *Engine) Submit(taskID int64) error {
	return e.store.UpdateTask(taskID, map[string]any{"status": "pending", "progress": 0})
}

// Execute 同步执行任务（含暂停/取消检查）
func (e *Engine) Execute(taskID int64) {
	events.Publish("tasks")
	defer events.Publish("tasks")
	e.mu.Lock()
	if _, ok := e.running[taskID]; ok {
		e.mu.Unlock()
		return
	}
	// pause/resume 关闭即广播：全部并发 worker 在检查点感知暂停，恢复轮换新通道
	run := &taskRun{cancel: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{}), scanned: map[string]bool{}}
	e.running[taskID] = run
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.running, taskID)
		e.mu.Unlock()
	}()

	task, err := e.store.GetTask(taskID)
	if err != nil {
		return
	}
	e.store.UpdateTask(taskID, map[string]any{"status": "running", "started_at": store.NowLocal()})
	e.store.LogTask(taskID, "info", "任务开始执行，模式="+task.Mode+"，阶段="+phaseSummary(task))
	// 端口口径：custom = 使用系统设置「自定义端口范围」卡片中的全局配置；
	// 未手动保存过时使用内置默认自定义端口集（39 个 Web/管理端口）
	if strings.EqualFold(strings.TrimSpace(task.Ports), "custom") {
		custom, _ := e.store.GetSetting("custom_ports")
		task.Ports = strings.TrimSpace(custom)
		if task.Ports == "" {
			task.Ports = DefaultCustomPortsSpec()
			e.store.LogTask(taskID, "info", fmt.Sprintf("任务端口使用内置默认自定义端口集：%d 个（系统设置未手动保存自定义端口）", len(DefaultCustomPorts())))
		} else {
			spec := task.Ports
			if len(spec) > 120 {
				spec = spec[:120] + "…"
			}
			e.store.LogTask(taskID, "info", "任务端口使用系统设置的自定义端口范围："+spec)
		}
	}
	ResetAIAutoCount(taskID) // 重置该任务的 AI 自动研判配额
	if netproxy.Enabled() {
		e.store.LogTask(taskID, "info", "全局代理已启用：Web 探测与漏洞扫描走代理，端口扫描/服务识别走直连")
	}

	// 目标解析（授权范围）
	ips, domains, urls, orgs, err := ParseTargets(task.Targets, task.TargetType, e.cfg.Scan.MaxTargetsPerTask)
	if err != nil {
		e.store.UpdateTask(taskID, map[string]any{"status": "failed", "error": err.Error(), "ended_at": store.NowLocal()})
		e.store.LogTask(taskID, "error", "目标解析失败: "+err.Error())
		return
	}
	e.store.LogTask(taskID, "info", fmt.Sprintf("目标解析完成: %d IP, %d Domain, %d URL, %d 公司名", len(ips), len(domains), len(urls), len(orgs)))
	// 项目误报资产配置：命中的后续采集资产不再入库
	task.FPIgnores = e.store.GetFPAssets(task.ProjectID)
	if len(task.FPIgnores) > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("误报资产配置生效：%d 条（命中的采集资产不入库）", len(task.FPIgnores)))
	}
	// 项目服务器类型过滤：Web Server 头命中则不入库
	task.FPServers = e.store.GetFPServers(task.ProjectID)
	if len(task.FPServers) > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("服务器类型过滤生效：%v（Server 头命中的 Web 资产不入库）", task.FPServers))
	}
	// 项目技术栈过滤：Web 技术指纹命中则不入库
	task.FPTechs = e.store.GetFPTechs(task.ProjectID)
	if len(task.FPTechs) > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("技术栈过滤生效：%v（指纹命中的 Web 资产不入库）", task.FPTechs))
	}
	// 项目资产范围配置：非空时仅收录命中范围的 IP/域名（范围外不入库）
	task.ScopeIncludes = e.store.GetScopeAssets(task.ProjectID)
	if len(task.ScopeIncludes) > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("资产范围过滤生效：%d 条（仅收录范围内的 IP/域名，范围外不入库）", len(task.ScopeIncludes)))
	}

	// 域名一致性校验基准：任务输入的域名根（设置开关关闭或纯 IP 任务时为空=放行）
	if domainConsistencyEnabled(e.store) {
		roots := make([]string, 0, len(domains))
		for _, d := range domains {
			if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
				roots = append(roots, d)
			}
		}
		task.ApexRoots = strings.Join(roots, ",")
		if len(roots) > 0 {
			e.store.LogTask(taskID, "info", "域名一致性校验已启用，基准根："+task.ApexRoots)
		}
	}

	// 域名解析 -> IP（并发：大批量域名目标串行解析需数小时，限定 32 worker）
	var ipsMu sync.Mutex
	domainJobs := make(chan string)
	var dwg sync.WaitGroup
	for w := 0; w < 32; w++ {
		dwg.Add(1)
		go func() {
			defer dwg.Done()
			for d := range domainJobs {
				select {
				case <-runCancel(e, task.ID):
					continue
				default:
				}
				e.upsertDomain(task, d, "")
				for _, r := range plugins.AllResolvers() {
					if ip, cname, err := r.Resolve(d); err == nil && ip != "" {
						// DNS 中间盒（广告拦截/防火墙型解析）对失败解析常返回 0.0.0.0/::：
						// 无效应答不入流水线，继续尝试下一个 resolver
						if rip := net.ParseIP(ip); rip == nil || rip.IsUnspecified() {
							continue
						}
						// 目标域名是用户显式指定的扫描对象，其解析 IP 一律纳入授权范围，
						// 加入 IP 列表参与后续端口扫描与资产收集
						ipsMu.Lock()
						ips = appendIfNew(ips, ip)
						ipsMu.Unlock()
						e.upsertDomain(task, d, ip)
						e.store.LogTask(taskID, "info", "域名 "+d+" 解析到 "+ip+"（目标域名，已纳入扫描）")
						if cname != "" {
							e.store.Exec(`UPDATE asset_domains SET cname=? WHERE project_id=? AND domain=?`, cname, task.ProjectID, d)
						}
						break
					}
				}
			}
		}()
	}
	for _, d := range domains {
		domainJobs <- d
	}
	close(domainJobs)
	dwg.Wait()
	select {
	case <-runCancel(e, task.ID):
		e.finishCanceled(taskID)
		return
	default:
	}
	// 资产收集阶段门控：子域名爆破/证书透明度/空间测绘/反向DNS 属"资产收集"勾选控制的
	// 采集扩展，未勾选时不执行（仅处理任务显式目标：目标域名解析/URL 探测/公司名收集——
	// 后续漏洞/弱点阶段依赖目标本身可达）。旧版任务（phases 空）语义含 collect，不受影响。
	collectOn := phaseOn(task, "collect")
	mapped := map[string]bool{} // 通道③已测绘精确查询的搜索引擎域名（spaceMapping 跳过防重复配额消耗）
	// 子域名收集（爆破 + 证书透明度）；任务域名与收集到的子域名随后按 https/http 探测为 Web 资产
	webDomains := append([]string{}, domains...)
	if collectOn && e.cfg.Scan.SubdomainBrute {
		for _, d := range domains {
			if runCanceled(e, task.ID) {
				e.finishCanceled(taskID)
				return
			}
			var names []string
			if task.SubdomainBrute || task.Phases == "" { // 显式关闭仅对阶段化任务生效
				ips, names = e.bruteSubdomains(task, d, ips)
			}
			webDomains = append(webDomains, names...)
		}
	}
	// 证书透明度被动收集：不依赖字典，能发现历史子域（crt.name）
	if collectOn && e.cfg.Scan.SubdomainCertQuery {
		for _, d := range domains {
			if runCanceled(e, task.ID) {
				e.finishCanceled(taskID)
				return
			}
			var names []string
			ips, names = e.certSubdomains(task, d, ips)
			webDomains = append(webDomains, names...)
		}
	}
	// URL 直接导入 Web 资产池
	for _, u := range urls {
		e.detectWeb(task, u, "", task.TimeoutSec)
	}

	// 域名 Web 探测：vhost/CDN 场景下同一 IP 承载多个站点，按域名（Host 头）探测补充 Web 资产
	e.probeDomainWebs(task, webDomains)

	// 公司名称 → 互联网资产：空间测绘组织维度查询（FOFA org= / Quake org: / Shodan org: /
	// 0.zone 标题）+ 搜索引擎采集（Bing/DDG），结果入库并把发现的 IP/域名并入本轮目标。
	// 公司名为用户显式目标，不受"资产收集"勾选限制
	if len(orgs) > 0 {
		known := make(map[string]bool, len(domains))
		for _, d := range domains {
			known[d] = true
		}
		ips, domains = e.orgAssetCollect(task, orgs, ips, domains, mapped)
		// 移动资产发现（小程序/公众号/APP）：公司名任务自动执行——数字资产按公司维度
		// 采集，不再依赖「代码泄露」阶段勾选（0.zone app 查询，仅 VIP 账户可用）
		e.runDigitalPhase(task, orgs)
		// 采集到的新域名补齐采集流水线：域名解析与子域名收集在上方已执行过（当时这些域名
		// 尚未发现），此处按任务同样的勾选项补做——DNS 解析并入 IP 端口扫描流水线，
		// 勾选子域名爆破/证书收集时对新域名同样执行（发现的子域并入解析与 Web 探测），
		// 全部参与 Web 探测。否则搜索引擎带回的域名仅入库域名与站点根，
		// 无 IP 关联、无端口覆盖、无子域扩展、无非常用端口 vhost 站点
		newDomains := []string{}
		for _, d := range domains {
			if !known[d] {
				newDomains = append(newDomains, d)
			}
		}
		extDomains := append([]string{}, newDomains...) // 采集域名 + 其爆破/证书发现的子域
		for _, d := range newDomains {
			select {
			case <-runCancel(e, task.ID):
				e.finishCanceled(taskID)
				return
			default:
			}
			// 子域名扩展与主流程同条件（勾选资产收集且勾选子域名爆破/开启证书收集；
			// 旧版空 phases 任务语义含 collect 与子域爆破）
			if collectOn && e.cfg.Scan.SubdomainBrute && (task.SubdomainBrute || task.Phases == "") {
				var names []string
				ips, names = e.bruteSubdomains(task, d, ips)
				extDomains = append(extDomains, names...)
			}
			if collectOn && e.cfg.Scan.SubdomainCertQuery {
				var names []string
				ips, names = e.certSubdomains(task, d, ips)
				extDomains = append(extDomains, names...)
			}
		}
		for _, d := range extDomains {
			select {
			case <-runCancel(e, task.ID):
				e.finishCanceled(taskID)
				return
			default:
			}
			e.upsertDomain(task, d, "")
			for _, r := range plugins.AllResolvers() {
				if ip, cname, err := r.Resolve(d); err == nil && ip != "" {
					ips = appendIfNew(ips, ip)
					e.upsertDomain(task, d, ip)
					if cname != "" {
						e.store.Exec(`UPDATE asset_domains SET cname=? WHERE project_id=? AND domain=?`, cname, task.ProjectID, d)
					}
					break
				}
			}
		}
		if len(newDomains) > 0 {
			webDomains = append(webDomains, extDomains...)
			e.probeDomainWebs(task, extDomains)
			e.store.LogTask(taskID, "info", fmt.Sprintf("公司资产收集：%d 个新域名（含子域扩展共 %d 个）已解析并入端口扫描与 Web 探测流程",
				len(newDomains), len(extDomains)))
		}
	}

	// 空间资产测绘（所有模式）：IP/域名 → FOFA/Quake/Shodan/0.zone/ZoomEye 等 Provider
	// 测绘结果自动归一为资产并建立关联，测绘新发现的 IP 纳入后续本地扫描验证；
	// mapped 为通道③（搜索引擎域名测绘关联）已查询过的域名——跳过防重复消耗配额
	if collectOn {
		ips = e.spaceMapping(task, ips, domains, mapped)

		// 反向 DNS 域名发现：对全部目标/测绘 IP 做 PTR 反查补充域名线索（技术路线 4.2 第 3 步）
		e.reverseDNSCollect(task, ips)
	}

	// IP 流水线（并发受任务配置限制）
	sem := make(chan struct{}, maxInt(task.Concurrency, 1))
	var wg sync.WaitGroup
	total := len(ips)
	done := 0
	var progMu sync.Mutex
	// 端口范围留空时使用内置默认端口集：记录一次实际端口数，便于日志核对
	if phaseOn(task, "portscan") && strings.TrimSpace(task.Ports) == "" && len(ips) > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("端口扫描使用默认端口集：%d 个端口（任务未填写端口范围）", len(DefaultPortsByMode(task.Mode, e.cfg.Scan.TopPorts))))
	}
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			select {
			case <-run.cancel:
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			if paused := run.waitIfPaused(); paused {
				return
			}
			select {
			case <-run.cancel:
				return
			default:
			}
			e.scanIP(task, ip)
			progMu.Lock()
			done++
			p := done * 100 / maxInt(total, 1)
			progMu.Unlock()
			e.store.UpdateTask(taskID, map[string]any{"progress": p})
		}(ip)
	}
	wg.Wait()

	// 泄露检测阶段：外部数据源查询（0.zone/盘他），耗时短，前置于弱点检测等长耗时
	// 阶段执行——即使任务中途被终止也已拿到结果。
	// 移动资产发现已移出：公司名任务在资产收集阶段自动执行（见上方 orgs 块），
	// 不再依赖「代码泄露」阶段勾选
	if phaseOn(task, "codeleak") {
		e.runCodeLeakPhase(task, orgs, domains)
	}
	if phaseOn(task, "panleak") {
		e.runPanLeakPhase(task, orgs, domains)
	}

	// 子域名+端口拼接探测：域名按其解析 IP 本轮发现的开放 Web 端口拼 http(s)://域名:端口
	// 补充探测（覆盖非常用端口上的 vhost 站点；80/443 已由 probeDomainWebs 默认探测覆盖）
	e.probeDomainPortWebs(task, webDomains)

	// 端口扫描补扫：未勾资产收集或未勾端口扫描（本轮 IP 流水线未执行端口扫描）时，
	// 对项目存量 IP 逐个补全套扫描（串行；本轮已扫 IP 由标记跳过）。
	// 放在弱/漏补扫之前：其 detectWeb 新发现的 Web 会进入随后取得的补扫列表。
	if !phaseOn(task, "collect") || !phaseOn(task, "portscan") {
		if phaseOn(task, "portscan") {
			ipsOf := e.store.IPsOfProject(task.ProjectID)
			scanned := 0
			for _, ip := range ipsOf {
				select {
				case <-runCancel(e, task.ID):
					e.finishCanceled(taskID)
					return
				default:
				}
				if e.assetScanned(taskID, "portscan", ip) {
					continue
				}
				e.scanIP(task, ip)
				scanned++
			}
			e.store.LogTask(taskID, "info", fmt.Sprintf("端口扫描阶段：对项目 %d 个 IP 资产执行端口扫描", scanned))
		}
	}
	// 存活复核（M1 前置）：先于弱/漏补扫执行——不可达站点退库后不再消耗爬取预算。
	// 本轮新发现的站点在 detectWeb 探测时已确认存活，此处复核的是存量列表。
	if phaseOn(task, "alive") {
		e.runAliveCheck(task)
	}
	// 漏洞/弱点补扫（H1 发现与检测分离）：不再限定 collect/portscan 组合、始终执行——
	// 主任务的发现路径已不内联弱/漏（autoscan 实时路径除外），统一在此对项目存量 Web
	// 资产执行规则库与全站爬取；列表在 alive 退库之后取得，避免对已退库站点浪费预算。
	webs := e.store.WebsOfProject(task.ProjectID)
	if phaseOn(task, "vulnscan") {
		scanned, skipped, submitted := 0, 0, 0
		seenKey := map[string]bool{} // 同站多形态行（http/https 变体、根斜杠差异）按 host 键收敛为一次扫描
		for i := range webs {
			w := &webs[i]
			key := assetScanKey("vuln", w.URL)
			if seenKey[key] {
				skipped++
				continue
			}
			seenKey[key] = true
			if e.assetScanned(taskID, "vuln", w.URL) || e.whitelistHit(w.IP, w.Domain, w.URL) {
				skipped++
				continue
			}
			// 内置规则库（自研轻量匹配）已移除：漏洞扫描统一提交 nuclei 官方引擎
			if e.SubmitNucleiScan(task.ID, task.ProjectID, w.URL) {
				submitted++
			}
			scanned++
		}
		e.store.LogTask(taskID, "info", fmt.Sprintf("漏洞扫描阶段：对项目 Web 资产提交 nuclei 官方引擎扫描 %d 个（跳过本轮已扫/白名单 %d 个）", scanned, skipped))
		_ = submitted
	}
	if phaseOn(task, "weakness") {
		// 站点级有界并发（H2）：项目数百站点逐个串行爬取时任务时长失控（Σ 单站预算），
		// 3 个站点同时爬取——每站内部仍受单站时间上限与任务取消控制，入库路径线程安全。
		const weaknessSitesConcurrency = 3
		scanned, skipped := 0, 0
		seenKey := map[string]bool{} // 同站多形态行按 host 键收敛为一次爬取
		var scanMu sync.Mutex
		ssem := make(chan struct{}, weaknessSitesConcurrency)
		var swg sync.WaitGroup
	scanLoop:
		for i := range webs {
			w := &webs[i]
			key := assetScanKey("weak", w.URL)
			if seenKey[key] || e.assetScanned(taskID, "weak", w.URL) {
				skipped++
				continue
			}
			seenKey[key] = true
			select {
			case <-runCancel(e, taskID):
				break scanLoop // 在途站点由内部取消控制收尾，其余不再启动
			default:
			}
			ssem <- struct{}{}
			swg.Add(1)
			go func(w model.AssetWeb) {
				defer swg.Done()
				defer func() { <-ssem }()
				timeout := maxInt(task.TimeoutSec, 5)
				wr := &plugins.WebResult{URL: w.URL, IP: w.IP, Domain: w.Domain, Port: w.Port, Title: w.Title}
				// WIH 随 runWeaknessScan 的全站爬取执行（每个爬取页面 + 全站每个 JS），无需单独补跑
				e.runWeaknessScan(task, wr, timeout)
				scanMu.Lock()
				scanned++
				scanMu.Unlock()
			}(*w)
		}
		swg.Wait()
		e.store.LogTask(taskID, "info", fmt.Sprintf("弱点检测阶段：对项目 Web 资产执行链接爬取与 WIH 检测 %d 个（跳过本轮已扫 %d 个）", scanned, skipped))
	}

	// 注：新增 Web 资产的默认漏洞扫描已由实时扫描器（autoscan）承担——
	// 快速模式任务在 detectWeb 发现新资产时即提交异步扫描，覆盖全部来源，无需任务末补扫

	// 风险评分
	e.scoreIPs(task.ProjectID, ips)

	status := "done"
	e.mu.Lock()
	select {
	case <-run.cancel:
		status = "canceled"
	default:
	}
	e.mu.Unlock()
	if status == "canceled" {
		// 防覆盖：收尾期间用户可能已"重启"（requeue 为 pending），不得把新执行打回 canceled
		e.store.Exec(`UPDATE scan_tasks SET status='canceled', progress=100, ended_at=? WHERE id=? AND status!='pending'`,
			store.NowLocal(), taskID)
		e.store.LogTask(taskID, "info", "任务结束: "+status)
	} else if pend := e.nucleiTrackEnded(taskID); pend > 0 {
		// 本任务提交的 nuclei 扫描仍在共享队列执行：任务保持运行态，进度随批次完成
		// 由消费侧回调推进；全部扫描结束时回调收尾置 done（状态非运行/暂停则不覆盖）
		e.store.LogTask(taskID, "info", fmt.Sprintf("规则扫描提交完成：%d 个站点仍在 nuclei 引擎队列执行中，任务保持运行态直至引擎完成（完成后自动收尾）", pend))
	} else {
		e.store.UpdateTask(taskID, map[string]any{"status": status, "progress": 100, "ended_at": store.NowLocal()})
		e.store.LogTask(taskID, "info", "任务结束: "+status)
	}
}

// domainConsistencyEnabled 读取域名一致性校验开关（默认开启）
func domainConsistencyEnabled(st *store.Store) bool {
	if saved, _ := st.GetSetting("domain_consistency"); saved != "" {
		var cfg struct {
			Enabled bool `json:"enabled"`
		}
		if json.Unmarshal([]byte(saved), &cfg) == nil {
			return cfg.Enabled
		}
	}
	return true
}

// apexRootsOf 任务的域名一致性基准（逗号分隔转切片）
func apexRootsOf(task *model.ScanTask) []string {
	p := strings.TrimSpace(task.ApexRoots)
	if p == "" {
		return nil
	}
	return strings.Split(p, ",")
}

// scanIP 单 IP 完整流水线：存活 -> 端口 -> 服务 -> Web -> 指纹 -> 风险
func (e *Engine) scanIP(task *model.ScanTask, ip string) {
	// 无效地址守卫：0.0.0.0/:: 等未指定地址不是可扫描资产（测绘占位/解析应答漏入的兜底）
	if rip := net.ParseIP(ip); rip == nil || rip.IsUnspecified() {
		return
	}
	// 误报资产配置：IP（或所在网段）命中则整体跳过
	if store.FPAssetIgnored(task.FPIgnores, "ip", ip) {
		e.store.LogTask(task.ID, "info", ip+" 命中误报资产配置，跳过")
		return
	}
	// 资产范围配置：非空时不在范围内的 IP 整体跳过
	if !store.InAssetScope(task.ScopeIncludes, "ip", ip) {
		e.store.LogTask(task.ID, "info", ip+" 不在资产收录范围内，跳过")
		return
	}
	// 1. 资产入库 + 存活探测
	isNew, _ := e.store.UpsertIP(model.AssetIP{ProjectID: task.ProjectID, IP: ip, Network: IsPrivateIP(ip), Source: "task"})
	if isNew {
		events.Publish("assets")
		e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "ip", Asset: ip, Change: "add"})
	}
	prober := plugins.AllProbers()[0]
	probe := prober.Probe(ip, task.TimeoutSec)
	e.store.UpdateIPAlive(ip, task.ProjectID, probe.Alive, probe.Method, probe.LatencyMs)
	if !probe.Alive {
		e.store.LogTask(task.ID, "info", ip+" 存活探测失败(可能离线或过滤)")
		// 快速模式且未显式指定端口时直接跳过（探测列表不含目标端口的目标）；显式指定端口或标准/深度模式继续端口确认
		if task.Mode == "quick" && task.Ports == "" {
			return
		}
	}

	// 2. 端口扫描：快速=常见端口，标准/自定义（未填端口）=内置默认端口集，深度=全端口（任务显式指定优先）
	// 端口扫描为独立阶段：未勾选时仅完成资产入库与存活探测
	if !phaseOn(task, "portscan") {
		e.store.LogTask(task.ID, "info", ip+" 跳过端口扫描（未勾选端口扫描阶段）")
		return
	}
	e.markAssetScanned(task.ID, "portscan", ip)
	ports := ParsePorts(task.Ports, DefaultPortsByMode(task.Mode, e.cfg.Scan.TopPorts), e.cfg.Scan.MaxPortPerTarget)
	scanner := plugins.AllPortScanners()[0]
	openPorts := scanner.Scan(ip, ports, task.TimeoutSec)
	e.store.LogTask(task.ID, "info", fmt.Sprintf("%s 端口扫描完成: %d open", ip, len(openPorts)))

	// 3. 服务识别 + 分拣 + Web 识别（端口结果单事务批量入库，削减写放大）
	idents := plugins.AllServiceIdentifiers()
	type httpTarget struct {
		scheme string
		port   int
	}
	portRows := make([]model.AssetPort, 0, len(openPorts))
	httpTargets := []httpTarget{}
	for _, pr := range openPorts {
		for _, id := range idents {
			pr = id.Identify(ip, pr, task.TimeoutSec)
		}
		category := categorize(pr.Port, pr.Service)
		portRows = append(portRows, model.AssetPort{
			ProjectID: task.ProjectID, IP: ip, Port: pr.Port, Protocol: pr.Protocol,
			State: pr.State, Service: pr.Service, Version: pr.Version, Banner: truncate(pr.Banner, 500),
			Category: category, Source: "task",
		})
		if strings.Contains(strings.ToUpper(pr.Service), "HTTP") {
			scheme := "http"
			if pr.Port == 443 || pr.Port == 8443 || strings.Contains(strings.ToUpper(pr.Service), "HTTPS") {
				scheme = "https"
			}
			httpTargets = append(httpTargets, httpTarget{scheme: scheme, port: pr.Port})
		}
	}
	newFlags, err := e.store.UpsertPortsBatch(portRows)
	if err != nil {
		e.store.LogTask(task.ID, "warn", ip+" 端口批量入库失败: "+err.Error())
		newFlags = make([]bool, len(portRows))
	}
	portNew := false
	for i := range portRows {
		if i < len(newFlags) && newFlags[i] {
			portNew = true
			e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "port", Asset: fmt.Sprintf("%s:%d", ip, portRows[i].Port), Change: "add", Detail: portRows[i].Service})
		}
	}
	if portNew {
		events.Publish("assets")
	}
	// HTTP 服务 -> Web 资产发现
	for _, t := range httpTargets {
		webURL := fmt.Sprintf("%s://%s", t.scheme, joinHostPort(ip, t.port))
		e.detectWeb(task, webURL, ip, task.TimeoutSec)
	}
}

// detectWeb Web 资产识别 + 指纹 + 风险检测 + URL 发现
func (e *Engine) detectWeb(task *model.ScanTask, webURL, ip string, timeoutSec int) {
	// 通过 mapper 插件中的 probeWeb 等价逻辑：直接用 doer 抓取
	doer := newWebProber(timeoutSec)
	w := doer(webURL, ip)
	if w == nil {
		if ip == "" { // 显式导入的 URL 不存活也记录
			w = &plugins.WebResult{URL: webURL, StatusCode: 0}
		} else {
			return
		}
	}
	headersJSON, _ := json.Marshal(w.Headers)
	w.URL = mapper.NormalizeURL(w.URL, w.Port)
	// 误报资产配置：Web URL/host 命中则不入库（含其指纹/URL/检测链）
	if store.FPAssetIgnored(task.FPIgnores, "web", w.URL) {
		return
	}
	// 资产范围配置：非空时 host 不在范围内的 Web 不入库
	if !store.InAssetScope(task.ScopeIncludes, "web", w.URL) {
		return
	}
	// 服务器类型过滤：Server 头命中配置类型（子串）则不入库
	if store.FPServerIgnored(task.FPServers, w.Server) {
		return
	}
	webID, isNew, err := e.store.UpsertWeb(model.AssetWeb{
		ProjectID: task.ProjectID, URL: w.URL, IP: w.IP, Domain: w.Domain, Port: w.Port,
		Protocol: w.Protocol, StatusCode: w.StatusCode, Title: w.Title, Server: w.Server,
		ContentType: w.ContentType, RespSize: w.RespSize, Certificate: w.Certificate,
		Headers: string(headersJSON), Source: "task",
	})
	if err != nil {
		return
	}
	if webID == 0 {
		return // 项目级删除拉黑：不写指纹、不做后续检测
	}
	// 技术指纹（提前到漏洞/弱点检测之前：技术栈过滤依赖指纹结果，命中即不入库）
	fpBody := fetchBody(webURL, timeoutSec)
	techs := []string{}
	for _, fp := range plugins.AllFingerprinters() {
		for _, r := range fp.Match(*w, fpBody) {
			techs = append(techs, r.Name)
			e.store.UpsertFingerprint(model.AssetFingerprint{
				ProjectID: task.ProjectID, WebURL: w.URL, Category: r.Category, Name: r.Name, Detail: r.Detail,
			})
		}
	}
	if len(techs) > 0 {
		e.store.Exec(`UPDATE asset_web SET tech=? WHERE id=?`, strings.Join(techs, ","), webID)
	}
	// 证书关联发现：证书 SAN 中的域名入库为域名资产（第三方共享证书已过滤）。
	// 属采集扩展：任务未勾选"资产收集"时不扩展（旧版空 phases 任务语义含 collect）
	if phaseOn(task, "collect") {
		e.certSANCollect(task, w)
	}
	// 技术栈过滤：指纹命中配置类型（子串）则该 Web 不入库——级联删除刚写入的 Web/URL/指纹并终止后续检测
	if store.FPTechIgnored(task.FPTechs, strings.Join(techs, ",")) {
		if _, derr := e.store.DeleteWebCascade(task.ProjectID, webID); derr == nil {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("技术栈过滤：%s 命中过滤指纹 %q，不入库", w.URL, strings.Join(techs, ",")))
		}
		return
	}
	// 资产白名单：不对白名单内的资产执行任何漏洞扫描动作（发现/端口扫描不受影响）
	whitelisted := task.Mode != "quick" && e.whitelistHit(w.IP, w.Domain, w.URL)
	// 漏洞扫描执行条件：仅本任务勾选了漏洞扫描阶段（任务之间执行内容相互独立——
	// 不再回退「项目级意图」：项目里其他任务勾选的漏洞扫描不影响本任务的执行内容）。
	// 未勾选任务发现的新 Web 资产仅入库不扫漏洞，后续由任意勾选漏洞扫描的任务的
	// 补扫阶段统一覆盖（WebsOfProject 全量遍历，不会漏扫）
	vulnOn := phaseOn(task, "vulnscan")
	if isNew {
		events.Publish("assets")
		e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "web", Asset: w.URL, Change: "add", Detail: w.Title})
		if whitelisted {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("资产 %s/%s 在白名单中，跳过漏洞扫描", w.IP, w.Domain))
		} else if vulnOn {
			// 新 Web 资产提交官方 nuclei 引擎（发现即扫）
			e.SubmitNucleiScan(task.ID, task.ProjectID, w.URL)
		}
		// 本任务未勾选漏洞扫描：不触发漏洞扫描（任务独立，项目内其他任务的勾选不影响）
	}

	// Web 探测明细（新发现/更新均记录，含状态码、标题与指纹，镜像到控制台）
	techStr := "-"
	if len(techs) > 0 {
		techStr = strings.Join(techs, ",")
	}
	state := "更新"
	if isNew {
		state = "发现"
	}
	e.store.LogTask(task.ID, "info", fmt.Sprintf("%s Web 资产 %s [状态 %d] 标题 %q 指纹: %s", state, w.URL, w.StatusCode, w.Title, techStr))
	// 主 URL 进入 URL 资产池
	e.store.UpsertURL(model.AssetURL{
		ProjectID: task.ProjectID, WebID: webID, URL: w.URL, StatusCode: w.StatusCode,
		ContentType: w.ContentType, RespSize: w.RespSize, Source: "web-root",
	})

	// 资产白名单命中（前置计算）：此处仅拦截内联扫描链
	if whitelisted {
		e.store.LogTask(task.ID, "info", fmt.Sprintf("资产 %s/%s 在白名单中，跳过漏洞扫描", w.IP, w.Domain))
		return
	}
	// H1 发现与检测分离：主任务（真实 ID）不再在发现路径同步执行全站弱/漏爬取——
	// 此前探测/IP 流水线每个发现站点都在主流程里串行全站爬取（大站可达数小时），
	// 阻塞端口扫描与泄露阶段。统一交由任务末尾的补扫执行（weakness 为站点级 3 并发，
	// 存量与新发现站点全覆盖）；autoscan 实时扫描器（合成任务 ID=0，单站即时语义）保持内联。
	if task.ID == 0 && task.Mode != "quick" {
		// 弱点管理：链接爬取（暗链/坏链/敏感字）+ 敏感信息检测（页面/JS）
		if phaseOn(task, "weakness") {
			e.runWeaknessScan(task, w, timeoutSec)
			e.markAssetScanned(task.ID, "weak", w.URL)
		}
		// 漏洞扫描统一提交 nuclei 官方引擎（上方 isNew 块），内置自研执行器已移除
	}

	// 深度模式：URL / API 发现（从首页提取链接）
	if task.Mode == "deep" {
		e.discoverURLs(task, webID, webURL, fpBody, timeoutSec)
	}
}

// bruteSubdomains 对域名执行子域名爆破并入库；返回（追加新解析 IP 的 ips，发现的子域列表）
func (e *Engine) bruteSubdomains(task *model.ScanTask, domain string, ips []string) ([]string, []string) {
	wordlist := subdomain.DefaultWordlist
	if e.cfg.Scan.SubdomainWordlist != "" {
		if data, err := os.ReadFile(e.cfg.Scan.SubdomainWordlist); err == nil {
			for _, w := range strings.Split(string(data), "\n") {
				if w = strings.TrimSpace(strings.ToLower(w)); w != "" {
					wordlist = append(wordlist, w)
				}
			}
		}
	}
	results := subdomain.Brute(domain, subdomain.Options{
		Workers:    e.cfg.Scan.SubdomainWorkers,
		Wordlist:   wordlist,
		Resolvers:  subdomain.DefaultResolvers,
		TimeoutSec: maxInt(task.TimeoutSec, 3),
	})
	newIPs := 0
	for _, r := range results {
		if store.FPAssetIgnored(task.FPIgnores, "domain", r.Subdomain) {
			continue
		}
		// 资产范围配置：非空时范围外子域名不入库（其解析 IP 同样不落）
		if !store.InAssetScope(task.ScopeIncludes, "domain", r.Subdomain) {
			continue
		}
		isNew, err := e.store.UpsertDomain(model.AssetDomain{
			ProjectID: task.ProjectID, Domain: r.Subdomain, CNAME: r.CNAME, IP: r.IP, Source: "subdomain-brute",
		})
		if err == nil && isNew {
			e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "domain",
				Asset: r.Subdomain, Change: "add", Detail: "子域名爆破发现 " + r.IP})
		}
		before := len(ips)
		ips = appendIfNew(ips, r.IP)
		if len(ips) > before {
			newIPs++
			// 误报资产配置：解析 IP 命中误报网段（如共享 CDN 段）不落 IP 资产
			if store.FPAssetIgnored(task.FPIgnores, "ip", r.IP) {
				continue
			}
			isNewIP, _ := e.store.UpsertIP(model.AssetIP{ProjectID: task.ProjectID, IP: r.IP, Source: "subdomain-brute"})
			if isNewIP {
				e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "ip",
					Asset: r.IP, Change: "add", Detail: "子域名爆破解析"})
			}
		}
	}
	e.store.LogTask(task.ID, "info", fmt.Sprintf("子域名爆破 %s：发现 %d 个子域名，新增 %d 个解析 IP",
		domain, len(results), newIPs))
	names := make([]string, 0, len(results))
	for _, r := range results {
		names = append(names, r.Subdomain)
	}
	return ips, names
}

// certSubdomains 证书透明度（crt.name）被动收集子域名并入库；返回（追加新解析 IP 的 ips，成功解析的子域列表）
func (e *Engine) certSubdomains(task *model.ScanTask, domain string, ips []string) ([]string, []string) {
	subs := subdomain.CertQuery(domain, maxInt(task.TimeoutSec, 5))
	if len(subs) == 0 {
		e.store.LogTask(task.ID, "info", fmt.Sprintf("证书透明度收集 %s：未发现子域名", domain))
		return ips, nil
	}
	// 并发解析（32）：CT 记录可能已过期，解析失败仅入库域名不填 IP
	type item struct{ sub, ip, cname string }
	sem := make(chan struct{}, 32)
	out := make(chan item, len(subs))
	var wg sync.WaitGroup
	for _, s := range subs {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			it := item{sub: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")} // CT 记录身份偶发携带 DNS 根点，归一后再入库
			for _, r := range plugins.AllResolvers() {
				if v, cn, err := r.Resolve(s); err == nil && v != "" {
					it.ip, it.cname = v, cn
					break
				}
			}
			out <- it
		}(s)
	}
	wg.Wait()
	close(out)
	newIPs := 0
	resolved := make([]string, 0, len(subs))
	for it := range out {
		select {
		case <-runCancel(e, task.ID):
			return ips, resolved // 任务已取消：跳过剩余入库
		default:
		}
		// 域名维度 IP 形态占位：证书/子域收集偶发返回裸 IP——归 IP 维度，域名表不收
		if store.IsIPStr(it.sub) {
			if it.ip == "" {
				it.ip = it.sub
			}
			it.sub = ""
		}
		if store.FPAssetIgnored(task.FPIgnores, "domain", it.sub) {
			continue
		}
		// 资产范围配置：非空时范围外子域名不入库
		if !store.InAssetScope(task.ScopeIncludes, "domain", it.sub) {
			continue
		}
		if it.ip != "" && (it.sub == "" || store.DomainMatchesApex(it.sub, apexRootsOf(task))) {
			if it.sub != "" {
				resolved = append(resolved, it.sub)
				isNew, err := e.store.UpsertDomain(model.AssetDomain{
					ProjectID: task.ProjectID, Domain: it.sub, CNAME: it.cname, IP: it.ip, Source: "crt-cert",
				})
				if err == nil && isNew {
					e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "domain",
						Asset: it.sub, Change: "add", Detail: "证书透明度(crt.name)发现 " + it.ip})
				}
			}
			before := len(ips)
			ips = appendIfNew(ips, it.ip)
			if len(ips) > before {
				newIPs++
				// 误报资产配置：解析 IP 命中误报网段不落 IP 资产
				if store.FPAssetIgnored(task.FPIgnores, "ip", it.ip) {
					continue
				}
				isNewIP, _ := e.store.UpsertIP(model.AssetIP{ProjectID: task.ProjectID, IP: it.ip, Source: "crt-cert"})
				if isNewIP {
					e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "ip",
						Asset: it.ip, Change: "add", Detail: "证书透明度子域解析"})
				}
			}
		} else if it.sub != "" && store.DomainMatchesApex(it.sub, apexRootsOf(task)) {
			// 未解析到 IP：仅登记域名（INSERT OR IGNORE，避免空值覆盖已有 cname/ip）；同样过一致性校验
			if res, err := e.store.Exec(`INSERT OR IGNORE INTO asset_domains(project_id,domain,source) VALUES(?,?,?)`,
				task.ProjectID, it.sub, "crt-cert"); err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "domain",
						Asset: it.sub, Change: "add", Detail: "证书透明度(crt.name)发现（未解析）"})
				}
			}
		}
	}
	e.store.LogTask(task.ID, "info", fmt.Sprintf("证书透明度收集 %s：发现 %d 个子域名，新增 %d 个解析 IP",
		domain, len(subs), newIPs))
	return ips, resolved
}

// probeDomainWebs 将任务域名与收集到的子域名按 https/http 探测为 Web 资产（vhost 场景与 IP 探测互补）。
// 仅存活域名入库（探测失败的跳过，避免 CT 历史子域污染资产表），并发受 Worker.Concurrency 限制。
func (e *Engine) probeDomainWebs(task *model.ScanTask, names []string) {
	seen := map[string]bool{}
	list := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.Trim(n, ".")); n != "" && !seen[n] {
			seen[n] = true
			list = append(list, n)
		}
	}
	if len(list) == 0 {
		return
	}
	workers := e.cfg.Worker.Concurrency
	if workers <= 0 {
		workers = 8
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := 0
	timeout := maxInt(task.TimeoutSec, 3)
	probeOne := func(name string) {
		for _, scheme := range []string{"https", "http"} {
			select {
			case <-runCancel(e, task.ID):
				return
			default:
			}
			u := scheme + "://" + name
			if newWebProber(timeout)(u, "") == nil {
				continue // 不存活：不作为资产入库
			}
			mu.Lock()
			found++
			mu.Unlock()
			e.detectWeb(task, u, "", timeout)
		}
	}
	for _, n := range list {
		select {
		case <-runCancel(e, task.ID):
			wg.Wait()
			e.store.LogTask(task.ID, "info", "域名 Web 探测：任务已取消")
			return
		default:
		}
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			probeOne(n)
		}(n)
	}
	wg.Wait()
	e.store.LogTask(task.ID, "info", fmt.Sprintf("域名 Web 探测完成：%d 个域名（含任务域名与收集子域），发现 %d 个存活 Web 站点",
		len(list), found))
}

// probeDomainPortWebs 子域名+端口拼接探测：对每个域名按其解析 IP 上发现的开放 Web 端口，
// 拼 http(s)://域名:端口 探测为 Web 资产。覆盖非常用端口（如 :8080/:8443）上的 vhost 站点——
// IP 视角能看到端口开放，但按域名（Host 头）访问才呈现真实站点。80/443 由 probeDomainWebs 默认探测覆盖，此处跳过。
func (e *Engine) probeDomainPortWebs(task *model.ScanTask, names []string) {
	seen := map[string]bool{}
	list := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.Trim(n, ".")); n != "" && !seen[n] {
			seen[n] = true
			list = append(list, n)
		}
	}
	if len(list) == 0 {
		return
	}
	ipMap := e.store.DomainIPMap(task.ProjectID, list)
	type job struct {
		name  string
		port  int
		https bool
	}
	jobs := []job{}
	jobSeen := map[string]bool{}
	for _, n := range list {
		ip := ipMap[n]
		if ip == "" {
			continue // 未解析到 IP：无从关联端口
		}
		for _, pr := range e.store.OpenPortServices(task.ProjectID, ip) {
			if pr.Port == 80 || pr.Port == 443 {
				continue
			}
			if !isWebPort(pr.Port, pr.Service) {
				continue
			}
			key := fmt.Sprintf("%s:%d", n, pr.Port)
			if jobSeen[key] {
				continue
			}
			jobSeen[key] = true
			jobs = append(jobs, job{name: n, port: pr.Port, https: pr.Port == 8443 || strings.Contains(strings.ToUpper(pr.Service), "HTTPS")})
		}
	}
	if len(jobs) == 0 {
		return
	}
	workers := e.cfg.Worker.Concurrency
	if workers <= 0 {
		workers = 8
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := 0
	timeout := maxInt(task.TimeoutSec, 3)
	for _, j := range jobs {
		select {
		case <-runCancel(e, task.ID):
			wg.Wait()
			e.store.LogTask(task.ID, "info", "域名+端口拼接探测：任务已取消")
			return
		default:
		}
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			select {
			case <-runCancel(e, task.ID):
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()
			u := "http://" + joinHostPort(j.name, j.port)
			if j.https {
				u = "https://" + joinHostPort(j.name, j.port)
			}
			if newWebProber(timeout)(u, "") == nil {
				return // 不存活：不作为资产入库
			}
			mu.Lock()
			found++
			mu.Unlock()
			e.detectWeb(task, u, "", timeout)
		}(j)
	}
	wg.Wait()
	e.store.LogTask(task.ID, "info", fmt.Sprintf("域名+端口拼接探测完成：%d 个组合，发现 %d 个存活 Web 站点", len(jobs), found))
}

// isWebPort 判断端口是否值得按 Web 探测：服务标识含 HTTP，或属于常见 Web 备用端口
func isWebPort(port int, service string) bool {
	if strings.Contains(strings.ToUpper(service), "HTTP") {
		return true
	}
	switch port {
	case 8000, 8888, 9000, 9090, 7001, 5000, 3000, 10000:
		return true
	}
	return false
}

// orgAssetCollect 公司名称 → 互联网资产收集，双通道：
//  1. 空间测绘组织维度（FOFA org=/title=、Quake、Shodan、0.zone）——需配置引擎 Key；
//  2. 通用搜索引擎（Bing，DuckDuckGo 兜底）——无需 Key，测绘未启用/无收录时仍能
//     拿到公司官网等公开入口的域名与 URL
//
// 两路结果统一走存活探测与入库过滤（误报配置/一致性校验），发现的 IP/域名并入本轮目标。
// mapped 返回通道③已做过测绘精确查询的域名集合（调用方转交 spaceMapping 跳过，防重复查询）
func (e *Engine) orgAssetCollect(task *model.ScanTask, orgs []string, ips, domains []string, mapped map[string]bool) ([]string, []string) {
	for _, org := range orgs {
		select {
		case <-runCancel(e, task.ID):
			return ips, domains
		default:
		}
		// 公司名 → 空间测绘组织维度查询通道：系统设置可停用（org_query_disable）。
		// 停用后公司资产收集仅走搜索引擎通道——组织关联查询常把共享 IP 上的无关
		// 租户资产一并带回（同 IP 多主体域名）
		var recs []mapper.Record
		errs := map[string]string{}
		if mapper.Current().OrgQueryDisable {
			e.store.LogTask(task.ID, "info", "公司资产收集 "+org+"：组织维度测绘查询已停用（系统设置→空间测绘），仅走搜索引擎采集")
		} else {
			recs, errs = mapper.QueryAllOrg(org)
			if len(recs) == 0 && len(errs) == 0 && !mapper.Current().Enabled {
				e.store.LogTask(task.ID, "info", "公司资产收集 "+org+"：空间测绘未启用（可在 系统设置→空间测绘 中开启），改用搜索引擎采集")
			}
		}
		mapCount := len(recs)
		// 搜索引擎补充采集（无需 Key；无测绘结果时为主通道）
		srecs, serrs := mapper.SearchOrgCollect(org)
		if len(srecs) > 0 {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("公司资产收集 %s：搜索引擎采集 %d 条（域名 %d / URL %d）",
				org, len(srecs), countDomains(srecs), countURLs(srecs)))
		}
		for name, err := range serrs {
			e.store.LogTask(task.ID, "warn", "搜索引擎 "+name+" 查询 "+org+" 失败: "+err)
		}
		// ICP 备案校验门禁：搜索采集域名按主域查询 0.zone 备案主体（company 数组），
		// 与任务公司名比对一致才入库并进入测绘关联。默认强匹配（归一化全等），
		// 系统设置可勾选宽松包含（附属机构/上级单位子串命中也入库）；明确不一致或
		// 无备案记录丢弃（不入库不测绘）；查询失败放行保可用。按主域缓存判定
		if !mapper.Current().IcpCheckDisable && len(srecs) > 0 {
			cfg := mapper.Current()
			verdictByRoot := map[string]bool{}
			dropped, failed := []string{}, []string{}
			sKeep := make([]mapper.Record, 0, len(srecs))
			for _, r := range srecs {
				root := mapper.ApexRootOf(r.Domain)
				if root == "" {
					sKeep = append(sKeep, r) // 无域名维度的 URL 记录：交由后续入库过滤把关
					continue
				}
				v, ok := verdictByRoot[root]
				if !ok {
					var name string
					var icpErr error
					v, name, icpErr = mapper.ICPCheckDomain(cfg, root, orgs, cfg.IcpLooseMatch)
					verdictByRoot[root] = v
					if icpErr != nil {
						failed = append(failed, root+"（"+icpErr.Error()+"）") // 查询失败放行
					} else if !v {
						dropped = append(dropped, root+"（"+name+"）")
					}
				}
				if v {
					sKeep = append(sKeep, r)
				}
			}
			if len(dropped) > 0 {
				e.store.LogTask(task.ID, "warn", fmt.Sprintf("搜索引擎域名 ICP 备案校验：丢弃 %d 个主域（备案主体与公司名不一致/无备案，不入库不测绘）：%s",
					len(dropped), strings.Join(dropped, ", ")))
			}
			if len(failed) > 0 {
				e.store.LogTask(task.ID, "warn", fmt.Sprintf("搜索引擎域名 ICP 备案校验：%d 个主域查询失败放行：%s",
					len(failed), strings.Join(failed, ", ")))
			}
			srecs = sKeep
		}
		recs = append(recs, srecs...)
		// 通道③：搜索引擎采集到的公司相关域名 → 空间测绘引擎精确查询（按域名/IP
		// 关联资产，非组织维度关联，不带回共享 IP 租户）。系统设置可停用
		//（search_map_disable）。已查询域名回传调用方，spaceMapping 跳过避免重复消耗配额
		if !mapper.Current().SearchMapDisable {
			mdomains := []string{}
			mseen := map[string]bool{}
			for _, r := range srecs {
				for _, h := range []string{r.Domain, hostOfRecordURL(r.URL)} {
					h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
					if h == "" || mseen[h] || store.IsIPStr(h) {
						continue
					}
					mseen[h] = true
					mdomains = append(mdomains, h)
				}
			}
			if len(mdomains) > 0 {
				e.store.LogTask(task.ID, "info", fmt.Sprintf("公司资产收集 %s：搜索引擎域名 %d 个带入空间测绘引擎精确查询…", org, len(mdomains)))
				mtotal := 0
				for _, d := range mdomains {
					select {
					case <-runCancel(e, task.ID):
						return ips, domains
					default:
					}
					drecs, derrs := mapper.QueryAll(d)
					mtotal += len(drecs)
					for name, err := range derrs {
						e.store.LogTask(task.ID, "warn", "测绘引擎 "+name+" 精确查询 "+d+" 失败: "+err)
					}
					recs = append(recs, drecs...)
				}
				e.store.LogTask(task.ID, "info", fmt.Sprintf("公司资产收集 %s：搜索引擎域名测绘关联完成，获得 %d 条记录（与搜索结果合并入库）", org, mtotal))
			}
			for _, d := range mdomains {
				mapped[d] = true
			}
		}
		if len(recs) == 0 {
			e.store.LogTask(task.ID, "warn", "公司资产收集 "+org+"：测绘与搜索引擎均未获得资产")
			continue
		}
		alive, dead := mapper.VerifyAlive(recs, maxInt(task.TimeoutSec, 3), 32)
		// roots 传 nil：公司名维度发现的域名根不受限（同根校验仅约束域名类任务目标）
		nip, nd, np, nw, gate := mapper.ImportWithGate(e.store, task.ProjectID, task.ID, alive, nil, task.FPIgnores, task.FPServers, task.FPTechs, task.ScopeIncludes)
		e.store.LogTask(task.ID, "info", fmt.Sprintf("公司资产收集 %s：测绘 %d 条 + 搜索引擎 %d 条，存活 %d 条（失效 %d 条未入库）；入库新增 IP %d / 域名 %d / 端口 %d / Web %d",
			org, mapCount, len(srecs), len(alive), dead, nip, nd, np, nw))
		for name, err := range errs {
			e.store.LogTask(task.ID, "warn", "公司资产收集引擎 "+name+" 查询 "+org+" 失败: "+err)
		}
		// 共享 IP 门禁联动：判定为共享/多租户的 IP 及其租户域名不并入后续流水线
		//（子域爆破/证书收集/端口扫描会白白消耗配额，且可能经其他来源再次入库）
		for _, r := range recs {
			if r.IP != "" && !gate.SharedIPs[r.IP] {
				ips = appendIfNew(ips, r.IP)
			}
			if r.Domain != "" {
				host := strings.ToLower(r.Domain)
				if gate.SharedIPs[r.IP] {
					continue // 租户域名不进流水线
				}
				domains = appendIfNew(domains, host)
			}
		}
	}
	return ips, domains
}

func countDomains(recs []mapper.Record) int {
	n, seen := 0, map[string]bool{}
	for _, r := range recs {
		if r.Domain != "" && !seen[r.Domain] {
			seen[r.Domain] = true
			n++
		}
	}
	return n
}

// hostOfRecordURL 取记录 URL 的 host（小写、去端口），搜索引擎域名测绘关联去重用
func hostOfRecordURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(u), "http://"), "https://")
	if i := strings.IndexAny(u, "/?#"); i > 0 {
		u = u[:i]
	}
	if i := strings.LastIndex(u, ":"); i > 0 {
		if _, err := strconv.Atoi(u[i+1:]); err == nil {
			u = u[:i] // 去端口
		}
	}
	return strings.ToLower(u)
}

func countURLs(recs []mapper.Record) int {
	n := 0
	for _, r := range recs {
		if r.URL != "" {
			n++
		}
	}
	return n
}

// spaceMapping 空间测绘：对所有 IP 与域名目标查询已启用的测绘数据源并导入结果，返回扩展后的 IP 列表。
// skip 为已做过测绘精确查询的目标（通道③搜索引擎域名），跳过防重复消耗配额
func (e *Engine) spaceMapping(task *model.ScanTask, ips, domains []string, skip map[string]bool) []string {
	cfg := mapper.Current()
	if !cfg.Enabled {
		e.store.LogTask(task.ID, "info", "空间测绘未启用（可在 系统设置→空间测绘 中开启）")
		return ips
	}
	targets := append(append([]string{}, ips...), domains...)
	for _, t := range targets {
		if skip[t] {
			continue
		}
		select {
		case <-runCancel(e, task.ID):
			return ips
		default:
		}
		recs, errs := mapper.QueryAll(t)
		// 测绘资产先做存活性探测，仅存活的入库（测绘引擎索引可能含已失效的历史资产）
		alive, dead := mapper.VerifyAlive(recs, maxInt(task.TimeoutSec, 3), 32)
		nip, nd, np, nw, gate := mapper.ImportWithGate(e.store, task.ProjectID, task.ID, alive, apexRootsOf(task), task.FPIgnores, task.FPServers, task.FPTechs, task.ScopeIncludes)
		e.store.LogTask(task.ID, "info", fmt.Sprintf("空间测绘 %s：获得 %d 条记录，存活 %d 条（失效 %d 条未入库）；入库新增 IP %d / 域名 %d / 端口 %d / Web %d",
			t, len(recs), len(alive), dead, nip, nd, np, nw))
		for name, err := range errs {
			e.store.LogTask(task.ID, "warn", "测绘引擎 "+name+" 查询 "+t+" 失败: "+err)
		}
		// 测绘发现的 IP 纳入后续本地扫描验证（共享 IP 门禁命中的不并入——端口扫描
		// 与 Web 探测对共享多租户 IP 无区分价值，且会放大流量）
		for _, r := range recs {
			if r.IP != "" && !gate.SharedIPs[r.IP] {
				ips = appendIfNew(ips, r.IP)
			}
		}
	}
	return ips
}

// runCancel 运行中任务的取消通道（不存在则返回 nil）
func runCancel(e *Engine, taskID int64) chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if r, ok := e.running[taskID]; ok {
		return r.cancel
	}
	return nil
}

// runCanceled 任务是否已请求取消（非阻塞）
func runCanceled(e *Engine, taskID int64) bool {
	select {
	case <-runCancel(e, taskID):
		return true
	default:
		return false
	}
}

// finishCanceled 以取消态收尾任务（各阶段检测到取消时统一调用）
func (e *Engine) finishCanceled(taskID int64) {
	// 防覆盖：收尾期间用户可能已"重启"（cancel+requeue 为 pending）——本轮退出不得
	// 把排队中的新执行打回 canceled（条件更新：仍为本轮取消态才写）
	e.store.Exec(`UPDATE scan_tasks SET status='canceled', progress=0, ended_at=? WHERE id=? AND status!='pending'`,
		store.NowLocal(), taskID)
	e.store.LogTask(taskID, "info", "任务结束: canceled")
}

// assetScanKey 弱点/漏洞内联扫描去重键：host[:非默认端口]。
// 同一站点会以多种 URL 形态到达内联扫描链（目标探测 https 入口、http 变体经跳转归一、
// 补扫列表的 CanonicalURL 根斜杠形态）——按原始字符串判重会失配，导致同一站点被重复爬取
//（曾致一次性弱点任务对同站重复全站爬取 3 小时）。全站爬取按同站内链 BFS，入口 scheme
// 与根斜杠不改变爬取范围，统一按 host 收敛；非默认端口保留（同 host 不同端口是不同站点）。
func assetScanKey(phase, asset string) string {
	if phase != "weak" && phase != "vuln" {
		return asset // 端口扫描等按 IP 判重，保持原键
	}
	s := store.CanonicalURL(asset)
	i := strings.Index(s, "://")
	if i <= 0 {
		return asset // 非绝对 URL（合成中间态）保持原键
	}
	rest := strings.TrimSuffix(s[i+3:], "/")
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(rest, ":80"), ":443"))
}

// markAssetScanned 标记本轮任务已对资产（Web URL / IP）内联执行过某阶段检测，
// 供独立阶段补扫去重（避免 collect 关闭时同任务内重复扫描）
func (e *Engine) markAssetScanned(taskID int64, phase, asset string) {
	asset = assetScanKey(phase, asset)
	e.mu.Lock()
	defer e.mu.Unlock()
	if r, ok := e.running[taskID]; ok && r.scanned != nil {
		r.scanMu.Lock()
		r.scanned[phase+"\x00"+asset] = true
		r.scanMu.Unlock()
	}
}

// assetScanned 查询标记（任务不在运行态视为未标记）
func (e *Engine) assetScanned(taskID int64, phase, asset string) bool {
	asset = assetScanKey(phase, asset)
	e.mu.Lock()
	r, ok := e.running[taskID]
	e.mu.Unlock()
	if !ok || r.scanned == nil {
		return false
	}
	r.scanMu.Lock()
	defer r.scanMu.Unlock()
	return r.scanned[phase+"\x00"+asset]
}

// WhitelistEntries 白名单配置（settings key=scan_whitelist）
type WhitelistEntries struct {
	Items []string `json:"items"`
}

// LoadWhitelist 读取白名单（每行一个：IP / CIDR / 域名，域名自动覆盖子域名）
func (e *Engine) LoadWhitelist() []string {
	var w WhitelistEntries
	if saved, _ := e.store.GetSetting("scan_whitelist"); saved != "" {
		json.Unmarshal([]byte(saved), &w)
	}
	return w.Items
}

// Whitelisted 判定资产是否命中白名单：精确 IP / CIDR 网段 / 域名（含子域名）
// projectWantsVulnScan 项目级漏洞扫描意图（store 查询的包装）
func (e *Engine) projectWantsVulnScan(projectID int64) bool {
	return e.store.ProjectWantsVulnScan(projectID)
}

// whitelistHit 判定 Web 资产是否命中白名单：WebResult/AssetWeb 的 IP、Domain 可能为空
// （URL 导入/实时扫描路径探测时无 IP 上下文），从 URL host 兜底提取参与匹配
func (e *Engine) whitelistHit(ip, domain, rawURL string) bool {
	if ip == "" && domain == "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			if net.ParseIP(u.Hostname()) != nil {
				ip = u.Hostname()
			} else {
				domain = u.Hostname()
			}
		}
	}
	return Whitelisted(e.LoadWhitelist(), ip, domain)
}

func Whitelisted(items []string, ip, domain string) bool {
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if ip != "" {
			if it == ip {
				return true
			}
			if strings.Contains(it, "/") {
				if _, cidr, err := net.ParseCIDR(it); err == nil {
					if pip := net.ParseIP(ip); pip != nil && cidr.Contains(pip) {
						return true
					}
				}
			}
		}
		if domain != "" && it != "" {
			d := strings.ToLower(domain)
			w := strings.ToLower(strings.TrimPrefix(it, "*."))
			if d == w || strings.HasSuffix(d, "."+w) {
				return true
			}
		}
	}
	return false
}

// runVulnRules 已移除：内置规则库（自研轻量匹配，xray/afrog 源规则的自研执行器）
// 不再参与漏洞扫描——漏洞扫描统一提交 nuclei 官方引擎（任务 vulnscan 阶段补扫 +
// autoscan 实时通道两条路径）。规则库仍支持查看/管理/单规则测试
func (e *Engine) saveVuln(task *model.ScanTask, vr plugins.VulnResult, w *plugins.WebResult) {
	v := model.Vulnerability{
		ProjectID: task.ProjectID, VulnID: vr.VulnID, Name: vr.Name, Severity: vr.Severity,
		IP: w.IP, Domain: w.Domain, Port: w.Port, URL: w.URL,
		Component: vr.Component, Description: vr.Description, Solution: vr.Solution,
		Evidence: vr.Evidence, Request: vr.Request, Response: vr.Response, Scanner: orDefaultStr(vr.Scanner, "builtin"),
	}
	id, isNew, err := e.store.UpsertVuln(v)
	if err == nil && isNew {
		// 新检出漏洞统一记一条任务日志（LogTask 会镜像到控制台，nuclei 侧另有引擎明细行）
		e.store.LogTask(task.ID, "info", fmt.Sprintf("检出漏洞 [%s] %s %s", vr.Severity, vr.Name, w.URL))
		e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "vuln",
			Asset: fmt.Sprintf("%s@%s", vr.VulnID, w.URL), Change: "add", Detail: vr.Name + " [" + vr.Severity + "]"})
		// 实时 AI 研判：新增漏洞即入队异步分析（等级过滤与开关在出队时判断；受单任务配额限制）
		e.SubmitAIAnalyzeAuto(id, ai.VulnContext{
			VulnID: vr.VulnID, Name: vr.Name, Severity: vr.Severity, Description: vr.Description,
			URL: w.URL, IP: w.IP, Port: w.Port,
			Evidence: vr.Evidence, Request: vr.Request, Response: vr.Response,
		}, task.ID)
	}
	events.Publish("vulns")
}

func (e *Engine) discoverURLs(task *model.ScanTask, webID int64, baseURL, body string, timeoutSec int) {
	found := 0
	for _, link := range extractLinks(baseURL, body) {
		if found >= 100 {
			break
		}
		doer := newDoer(timeoutSec, baseURL)
		if resp, err := doer.Do(link); err == nil && resp != nil && resp.StatusCode > 0 {
			isNew, _ := e.store.UpsertURL(model.AssetURL{
				ProjectID: task.ProjectID, WebID: webID, URL: link, StatusCode: resp.StatusCode,
				ContentType: resp.ContentType, RespSize: resp.RespSize, Source: "crawler",
			})
			if isNew {
				e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "url", Asset: link, Change: "add"})
				found++
			}
		}
	}
}

func (e *Engine) upsertDomain(task *model.ScanTask, domain, ip string) {
	isNew, err := e.store.UpsertDomain(model.AssetDomain{ProjectID: task.ProjectID, Domain: domain, IP: ip, Source: "task"})
	if err == nil && isNew {
		e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "domain", Asset: domain, Change: "add"})
	}
}

// scoreIPs 资产风险评分（需求文档 第二十五节）
func (e *Engine) scoreIPs(projectID int64, ips []string) {
	for _, ip := range ips {
		score := 0
		sev := map[string]int{}
		rows, _ := e.store.QueryPage("vulnerabilities", projectID, "ip=?", []any{ip}, "", 1000, 0)
		for _, v := range rows {
			if s, ok := v["severity"].(string); ok {
				sev[s]++
			}
		}
		score += sev["critical"]*25 + sev["high"]*12 + sev["medium"]*5 + sev["low"]*1
		portCount, _ := e.store.Count("asset_ports", projectID, "ip=?", []any{ip})
		webCount, _ := e.store.Count("asset_web", projectID, "ip=?", []any{ip})
		score += minInt(portCount, 10)*2 + minInt(webCount, 10)*3
		// 敏感服务加分
		rows2, _ := e.store.QueryPage("asset_ports", projectID, "ip=? AND service IN ('Docker','Redis','MongoDB','MySQL','PostgreSQL','MSSQL','Elasticsearch')", []any{ip}, "", 100, 0)
		score += len(rows2) * 8
		if score > 100 {
			score = 100
		}
		e.store.UpdateIPScore(projectID, ip, score)
	}
}

// Pause / Resume / Cancel。
// Pause/Resume 仅对运行中任务有效：非运行态（pending/已完成等）直接改库会造成
// 状态机死锁（pollLoop 只拉起 pending，paused 任务永不调度）。
func (e *Engine) Pause(taskID int64) error {
	events.Publish("tasks")
	e.mu.Lock()
	r := e.running[taskID]
	e.mu.Unlock()
	if r == nil {
		return fmt.Errorf("任务不在运行中，无法暂停")
	}
	// 已取消（收尾中）的执行不可暂停：协程退出后状态会永久卡在 paused
	if r.isCanceled() {
		return fmt.Errorf("任务正在终止中，无法暂停")
	}
	r.pauseBroadcast()
	return e.store.UpdateTask(taskID, map[string]any{"status": "paused"})
}

func (e *Engine) Resume(taskID int64) error {
	events.Publish("tasks")
	e.mu.Lock()
	r := e.running[taskID]
	e.mu.Unlock()
	if r == nil {
		// 执行协程已不在（暂停期间协程退出）：复位 pending 交调度器重新拉起，
		// 否则任务永久卡在 paused（pollLoop 只拉起 pending）
		if t, err := e.store.GetTask(taskID); err == nil && t.Status == "paused" {
			if err := e.store.RequeueTask(taskID); err == nil {
				return nil
			}
		}
		return fmt.Errorf("任务不在运行中，无法恢复")
	}
	r.resumeBroadcast()
	return e.store.UpdateTask(taskID, map[string]any{"status": "running"})
}

func (e *Engine) Cancel(taskID int64) error {
	events.Publish("tasks")
	e.mu.Lock()
	r := e.running[taskID]
	e.mu.Unlock()
	if r != nil {
		r.cancelBroadcast()
	}
	// 引擎侧联动：主流程已退出（保持运行态等引擎）时 running 缺失，
	// 经任务级跟踪通道广播取消（中止在跑批次）并清空待完成集合（丢弃未执行提交）
	if n := e.NucleiStopForTask(taskID); n > 0 {
		e.store.LogTask(taskID, "info", fmt.Sprintf("任务终止：nuclei 引擎扫描已中止（丢弃未执行站点 %d 个，在跑批次随取消通道中止）", n))
	}
	return e.store.UpdateTask(taskID, map[string]any{"status": "canceled", "ended_at": store.NowLocal()})
}

// phaseOn 任务阶段判定：phases 非空按显式组合（collect/vulnscan/weakness/alive），
// 否则按旧 mode 兼容映射（quick=采集+存活，standard/deep=采集+漏洞+弱点）。
func phaseOn(task *model.ScanTask, phase string) bool {
	if p := strings.TrimSpace(task.Phases); p != "" {
		return strings.Contains(","+p+",", ","+phase+",")
	}
	switch task.Mode {
	case "quick":
		return phase == "collect" || phase == "portscan" || phase == "alive"
	default: // standard / deep
		return phase == "collect" || phase == "portscan" || phase == "vulnscan" || phase == "weakness"
	}
}

// pauseBroadcast 关闭 pause 通道=向全部 worker 广播暂停（重复暂停幂等）
func (r *taskRun) pauseBroadcast() {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	select {
	case <-r.pause:
	default:
		close(r.pause)
	}
}

// resumeBroadcast 处于暂停态才恢复：唤醒全部 parked worker，并轮换新的 pause/resume 通道（支持再次暂停）
func (r *taskRun) resumeBroadcast() {
	r.pmu.Lock()
	defer r.pmu.Unlock()
	select {
	case <-r.pause:
		r.pause = make(chan struct{})
		close(r.resume)
		r.resume = make(chan struct{})
	default:
	}
}

// cancelBroadcast 关闭 cancel 并唤醒可能暂停的 worker 使其退出
func (r *taskRun) cancelBroadcast() {
	select {
	case <-r.cancel:
	default:
		close(r.cancel)
	}
	r.pmu.Lock()
	defer r.pmu.Unlock()
	select {
	case <-r.resume:
	default:
		close(r.resume)
	}
}

// isCanceled 取消通道是否已广播（执行正在收尾退出）
func (run *taskRun) isCanceled() bool {
	select {
	case <-run.cancel:
		return true
	default:
		return false
	}
}

// waitIfPaused 检查点：暂停广播期间 park（全部 worker 可见），直到恢复或取消。
// 先在锁内快照 pause/resume 通道（恢复会轮换通道，避免与 select 求值竞争）。
func (run *taskRun) waitIfPaused() bool {
	run.pmu.Lock()
	pauseCh, resumeCh := run.pause, run.resume
	run.pmu.Unlock()
	select {
	case <-pauseCh:
		select {
		case <-run.cancel:
			return true
		case <-resumeCh:
			return false
		}
	case <-run.cancel:
		return true
	default:
		return false
	}
}

func categorize(port int, service string) string {
	// 复用 builtin 的分拣规则通过插件接口获取
	for _, id := range plugins.AllServiceIdentifiers() {
		_ = id
	}
	return builtinCategory(port, service)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func joinHostPort(host string, port int) string {
	if port == 80 {
		return host
	}
	if port == 443 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}
