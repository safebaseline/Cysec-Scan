package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"

	"cysec/internal/events"
	"cysec/internal/model"
	"cysec/internal/netproxy"
	"cysec/internal/plugins"
	"cysec/internal/store"
	"cysec/internal/ua"
	"cysec/internal/vulnrule"
)

// 官方 nuclei 引擎实时扫描：发现新的 Web 资产即提交扫描（与实时漏洞扫描/AI 研判同模式）。
// 队列消费采用微批聚合：先取队首，随后在窗口内继续收集（最多 nucleiBatchMax 个），
// 一次引擎调用跑完整批——引擎初始化需编译全部启用模板（数秒），逐资产新建实例在大批量
// 发现场景开销过大；窗口仅数秒，保持"发现即扫"的体感。
// xray / afrog 源规则仍由自研执行器在 detectWeb 内联执行。

const (
	// nucleiScanQueueCap 队列容量：公司名任务一次可提交数百站点 + autoscan 实时通道
	// 并发提交——容量不足会把提交整体丢弃（曾 512 满丢 134 条，站点漏扫）。提到 4096
	// 后常规场景不再丢弃；job 为小结构体，内存开销可忽略。仍超限（>4096 积压）才丢弃
	// 并有日志留痕
	nucleiScanQueueCap = 4096
	nucleiBatchWindow  = 5 * time.Second
	nucleiBatchMax     = 20
	// nucleiWorkers 并行消费 worker 数：单 worker 时「20 站 × 全量规则」单批可达小时级，
	// 消费远慢于提交——队列积压后新提交被丢弃，漏洞扫描形同虚设。多 worker 并行消费
	//（每 worker 一个引擎实例，内存开销换吞吐）；批内模板并发与目标并发由引擎配置约束，
	// 不受 worker 数放大
	nucleiWorkers = 3
)

// startNucleiScan 启动 nuclei 扫描消费循环（多 worker 并行消费，各自独立批聚合：
// 队列任务流被 worker 自然分片，批内 URL 去重保持同批不重复；跨 worker 的同 URL
// 重复提交由 Upsert 漏洞幂等兜底）
func (e *Engine) startNucleiScan() {
	e.nucleiScanQueue = make(chan autoScanJob, nucleiScanQueueCap)
	for i := 0; i < nucleiWorkers; i++ {
		go func() {
			for {
				first, ok := <-e.nucleiScanQueue
				if !ok {
					return
				}
				batch := []autoScanJob{first}
				timer := time.NewTimer(nucleiBatchWindow)
			drain:
				for len(batch) < nucleiBatchMax {
					select {
					case j := <-e.nucleiScanQueue:
						batch = append(batch, j)
					case <-timer.C:
						break drain
					}
				}
				timer.Stop()
				e.runNucleiBatchJobs(batch)
			}
		}()
	}
}

// SubmitNucleiScan 提交新 Web 资产的官方引擎扫描（队列满时丢弃并记日志）。
// 返回是否成功入队——真实任务（taskID>0）入队即登记任务级跟踪（nucleiPending），
// 任务收尾据此判断是否仍有扫描在引擎队列中执行
func (e *Engine) SubmitNucleiScan(taskID, projectID int64, url string) bool {
	if e.nucleiScanQueue == nil || url == "" {
		return false
	}
	select {
	case e.nucleiScanQueue <- autoScanJob{taskID: taskID, projectID: projectID, url: url}:
		if taskID > 0 {
			e.nucleiTaskMu.Lock()
			if e.nucleiPending == nil {
				e.nucleiPending = map[int64]map[string]bool{}
			}
			if e.nucleiPending[taskID] == nil {
				e.nucleiPending[taskID] = map[string]bool{}
			}
			if e.nucleiEnded == nil {
				e.nucleiEnded = map[int64]bool{}
			}
			if e.nucleiTotal == nil {
				e.nucleiTotal = map[int64]int{}
			}
			if e.nucleiCancel == nil {
				e.nucleiCancel = map[int64]chan struct{}{}
			}
			if e.nucleiCancel[taskID] == nil {
				e.nucleiCancel[taskID] = make(chan struct{}) // 跟踪存活期取消通道（终止即停引擎）
			}
			e.nucleiPending[taskID][url] = true
			e.nucleiTotal[taskID]++
			e.nucleiTaskMu.Unlock()
		}
		return true
	default:
		log.Printf("[nuclei] 扫描队列已满（%d），跳过 %s", nucleiScanQueueCap, url)
		return false
	}
}

// nucleiTrackEnded 主流程结束：登记「仅剩 nuclei 扫描未完成」标记。
// 返回当前待完成站点数（0 = 引擎已完成，任务可直接收尾）
func (e *Engine) nucleiTrackEnded(taskID int64) int {
	e.nucleiTaskMu.Lock()
	defer e.nucleiTaskMu.Unlock()
	pend := 0
	if s := e.nucleiPending[taskID]; s != nil {
		pend = len(s)
	}
	if pend > 0 {
		if e.nucleiEnded == nil {
			e.nucleiEnded = map[int64]bool{}
		}
		e.nucleiEnded[taskID] = true
	}
	return pend
}

// NucleiStopForTask 终止按钮的引擎侧联动：广播任务级取消通道（中止在跑批次）、
// 清空待完成集合（队列中未执行的提交不再执行）、清理跟踪表。返回被丢弃的站点数。
// 任务主流程已退出（保持运行态等引擎）时 running 缺失，这是终止按钮能停到引擎的路径
func (e *Engine) NucleiStopForTask(taskID int64) int {
	e.nucleiTaskMu.Lock()
	defer e.nucleiTaskMu.Unlock()
	if ch, ok := e.nucleiCancel[taskID]; ok && ch != nil {
		select {
		case <-ch:
		default:
			close(ch) // 广播取消：在跑批次的中止监听立即触发
		}
	}
	n := 0
	if s := e.nucleiPending[taskID]; s != nil {
		n = len(s)
	}
	delete(e.nucleiPending, taskID)
	delete(e.nucleiEnded, taskID)
	delete(e.nucleiTotal, taskID)
	delete(e.nucleiCancel, taskID)
	return n
}

// nucleiCancelCh 任务级取消通道（跟踪表存活期有效；无跟踪返回 nil）
func (e *Engine) nucleiCancelCh(taskID int64) chan struct{} {
	e.nucleiTaskMu.Lock()
	defer e.nucleiTaskMu.Unlock()
	if ch, ok := e.nucleiCancel[taskID]; ok {
		return ch
	}
	return nil
}

// nucleiTrackBatchDone 一批 nuclei 扫描结束：批内站点从对应任务的待完成集合移除，
// 推进任务进度；主流程已结束且集合清空的任务自动收尾置 done
func (e *Engine) nucleiTrackBatchDone(jobs []autoScanJob) {
	e.nucleiTaskMu.Lock()
	finished := []int64{}
	tasks := map[int64]bool{}
	for _, j := range jobs {
		if j.taskID <= 0 {
			continue
		}
		tasks[j.taskID] = true
		if s := e.nucleiPending[j.taskID]; s != nil {
			delete(s, j.url)
		}
	}
	for tid := range tasks {
		total := e.nucleiTotal[tid]
		pend := 0
		if s := e.nucleiPending[tid]; s != nil {
			pend = len(s)
		}
		if _, canceled := e.nucleiCancel[tid]; !canceled {
			continue // 跟踪已清（任务终止/已收尾）：跳过
		}
		if total > 0 && !e.nucleiEnded[tid] {
			continue // 主流程未结束（其他阶段仍在执行）：不推进任务进度
		}
		if total > 0 {
			doneN := total - pend
			if doneN < 0 {
				doneN = 0
			}
			progress := doneN * 100 / total
			if progress > 99 {
				progress = 99 // 收尾置 100 由 finalize 完成
			}
			e.store.Exec(`UPDATE scan_tasks SET progress=? WHERE id=? AND status='running'`, progress, tid)
		}
		if e.nucleiEnded[tid] && pend == 0 && total > 0 {
			finished = append(finished, tid)
			delete(e.nucleiPending, tid)
			delete(e.nucleiEnded, tid)
			delete(e.nucleiTotal, tid)
			delete(e.nucleiCancel, tid)
		}
	}
	e.nucleiTaskMu.Unlock()
	for _, tid := range finished {
		res, err := e.store.Exec(`UPDATE scan_tasks SET status='done', progress=100, ended_at=? WHERE id=? AND status IN ('running','paused')`,
			store.NowLocal(), tid)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				e.store.LogTask(tid, "info", "nuclei 官方引擎扫描全部完成，任务结束: done")
				events.Publish("tasks")
			}
		}
	}
}

// taskFor 解析批次任务上下文：真实任务取库内记录（超时/日志归属），合成任务用默认值
func (e *Engine) taskFor(j autoScanJob) *model.ScanTask {
	if j.taskID > 0 {
		if t, err := e.store.GetTask(j.taskID); err == nil {
			return t
		}
	}
	return &model.ScanTask{ProjectID: j.projectID, Mode: "standard", TimeoutSec: maxInt(e.cfg.Scan.TimeoutSeconds, 5)}
}

// enabledNucleiRuleIDs 读取启用的 nuclei 源规则 ID（受规则库设置开关与限额约束）
func (e *Engine) enabledNucleiRuleIDs() []string {
	st := vulnrule.DefaultSettings()
	if saved, _ := e.store.GetSetting("vuln_rule_settings"); saved != "" {
		json.Unmarshal([]byte(saved), &st)
	}
	if !st.EnabledInScan {
		return nil
	}
	ids := []string{}
	for _, r := range e.store.EnabledRulesForScan(st.MaxPerTarget) {
		if r.Source == "nuclei" {
			ids = append(ids, r.RuleID)
		}
	}
	return ids
}

// runNucleiBatchJobs 执行一批实时扫描任务：一次引擎调用跑完批内全部资产
func (e *Engine) runNucleiBatchJobs(jobs []autoScanJob) {
	if len(jobs) == 0 || vulnrule.NucleiTemplateRoot() == "" {
		return
	}
	ids := e.enabledNucleiRuleIDs()
	if len(ids) == 0 {
		return
	}
	// Web 资产字段映射（按项目缓存，IP/端口/域名回填）；白名单在消费侧统一收口——
	// 各生产路径（任务内联/实时扫描/独立阶段补扫）的白名单资产一律不进 nuclei 引擎
	// （AssetWeb 的 IP/Domain 可能为空，whitelistHit 从 URL host 兜底）
	webCache := map[int64][]model.AssetWeb{}
	websOf := func(projectID int64) []model.AssetWeb {
		if _, ok := webCache[projectID]; !ok {
			webCache[projectID] = e.store.WebsOfProject(projectID)
		}
		return webCache[projectID]
	}
	webOf := func(j autoScanJob) *model.AssetWeb {
		for i := range websOf(j.projectID) {
			w := &webCache[j.projectID][i]
			if normalizeWebKey(w.URL) == normalizeWebKey(j.url) {
				return w
			}
		}
		return nil
	}
	// URL 去重并保留 job 映射（结果回填任务上下文用）
	urlJobs := map[string]autoScanJob{}
	urls := []string{}
	for _, j := range jobs {
		k := normalizeWebKey(j.url)
		if k == "" {
			continue
		}
		if w := webOf(j); w != nil && e.whitelistHit(w.IP, w.Domain, w.URL) {
			continue
		}
		if _, dup := urlJobs[k]; !dup {
			urls = append(urls, j.url)
		}
		urlJobs[k] = j
	}
	if len(urls) == 0 {
		return
	}
	e.taskLog(0, "info", fmt.Sprintf("nuclei 官方引擎：批次对 %d 个 Web 资产执行 %d 条启用规则", len(urls), len(ids)))
	// 逐目标开始行：任务日志实时显示引擎对每个目标的扫描（批次含真实任务时归属该任务，
	// 纯实时扫描批次走服务端日志）
	batchTid := int64(0)
	for _, j := range jobs {
		if j.taskID > 0 {
			batchTid = j.taskID
			break
		}
	}
	for _, u := range urls {
		e.taskLog(batchTid, "info", "[nuclei] 开始扫描 "+u)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 任一批内真实任务被取消 → 中止引擎扫描。主流程未退出时用 running 的取消通道；
	// 「保持运行态等引擎」任务主流程已退出（running 缺失）→ 回落任务级 nucleiCancel
	// 通道（终止按钮经 NucleiStopForTask 广播），两条监听并存
	go func() {
		watched := []chan struct{}{}
		seen := map[int64]bool{}
		for _, j := range jobs {
			if j.taskID > 0 && !seen[j.taskID] {
				seen[j.taskID] = true
				if ch := runCancel(e, j.taskID); ch != nil {
					watched = append(watched, ch)
				} else if ch := e.nucleiCancelCh(j.taskID); ch != nil {
					watched = append(watched, ch)
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-waitAny(watched, ctx.Done()):
			cancel()
		}
	}()

	// 引擎内部日志实时转发任务日志（info+，verbose 引擎输出：逐目标/逐模板执行细节）。
	// 批内含真实任务时归属该任务，纯实时扫描批次（全部合成任务）走服务端日志。
	// 限流：每批次上限 400 行（12000 规则 × 20 站点的 verbose 输出可能数千行），
	// 超出丢弃并提示一次——任务日志接口取最新 2000 条，逐目标开始行不受影响
	logCap, logDropped := 400, 0
	onLog := func(msg string) {
		if logCap <= 0 {
			logDropped++
			return
		}
		logCap--
		tid := int64(0)
		for _, j := range jobs {
			if j.taskID > 0 {
				tid = j.taskID
				break
			}
		}
		e.taskLog(tid, "info", "[nuclei] "+msg)
	}
	findings, err := vulnrule.RunNucleiBatch(ctx, urls, ids, maxInt(e.taskFor(jobs[0]).TimeoutSec, 5), onLog)
	if err != nil {
		e.taskLog(jobs[0].taskID, "warn", "nuclei 引擎执行异常: "+err.Error())
	}

	matched := 0
	suppressed := 0
	droppedNoEvidence := 0
	floodDropped := 0
	baselines := map[string]softBaseline{}
	savedPerURL := map[string]int{}
	floodWarned := map[string]bool{}
	perTask := map[int64]int{}
	suppressedPerTask := map[int64]int{}
	for _, f := range findings {
		j, ok := urlJobs[normalizeWebKey(f.URL)]
		if !ok {
			j = jobs[0] // 兜底：nuclei 返回的 base URL 与传入不一致时归入首个任务
		}
		// 单站点检出洪水保护：单批次同站点检出超过上限属异常（曾出现单站 7000+ 条全假证据），
		// 丢弃后续并告警，防止误报洪水淹没漏洞库
		if savedPerURL[j.url] >= maxNucleiFindingsPerURL {
			if !floodWarned[j.url] {
				floodWarned[j.url] = true
				log.Printf("[nuclei] 检出洪水保护：%s 单批次检出超过 %d 条，后续丢弃（站点响应疑似异常）", j.url, maxNucleiFindingsPerURL)
				e.taskLog(j.taskID, "warn", fmt.Sprintf("nuclei 检出洪水保护：%s 单批次检出超过 %d 条已丢弃后续（站点响应疑似异常，建议人工核查）", j.url, maxNucleiFindingsPerURL))
			}
			floodDropped++
			continue
		}
		task := e.taskFor(j)
		w := &plugins.WebResult{URL: j.url, Port: atoiOrZero(f.Port), IP: f.Host}
		if aw := webOf(j); aw != nil {
			w.IP, w.Domain, w.Port, w.URL = aw.IP, aw.Domain, aw.Port, aw.URL
		}
		// 证据链核验：事件须携带报文或命中位置（可补抓）；两者皆缺的检出无法核查证据，
		// 直接丢弃——此前会对站点根地址补抓冒充证据（全站 GET / 报文），导致批量误报
		req, resp, verifiable := e.nucleiEvidence(f, maxInt(task.TimeoutSec, 5))
		if !verifiable {
			droppedNoEvidence++
			log.Printf("[nuclei] 丢弃无证据检出：%s（事件未携带报文与命中位置，无法核查）", f.TemplateID)
			continue
		}
		// soft-404 误报抑制：命中响应与该站点"任意路径基准响应"指纹一致（SPA/通配路由
		// 站点对不存在的路径也返回同一页面，含 WAF 全站 403 场景）说明响应无路径区分度
		if _, ok := baselines[j.url]; !ok {
			baselines[j.url] = baselineOf(j.url, maxInt(task.TimeoutSec, 5))
		}
		if isSoft404Response(resp, baselines[j.url]) {
			suppressed++
			suppressedPerTask[j.taskID]++
			log.Printf("[nuclei] soft-404 误报抑制：%s %s（命中响应与站点基准响应一致）", f.TemplateID, orDefaultStr(f.MatchedAt, f.URL))
			continue
		}
		if strings.TrimSpace(req) == "" {
			req = rebuildMinimalRequest(f, j.url)
		}
		if strings.TrimSpace(resp) == "" {
			resp = rebuildMinimalResponse(f)
		}
		e.saveVuln(task, plugins.VulnResult{
			VulnID:      f.TemplateID,
			Name:        orDefaultStr(f.Name, f.TemplateID),
			Severity:    orDefaultStr(f.Severity, "info"),
			Description: f.Description,
			Solution:    "参考模板修复建议: " + f.TemplateID,
			Evidence:    orDefaultStr(f.MatchedAt, f.URL),
			Request:     req,
			Response:    resp,
			Component:   "规则库(nuclei)",
			Scanner:     "nuclei-engine",
		}, w)
		log.Printf("[nuclei] 检出 %s %s %s", strings.ToUpper(orDefaultStr(f.Severity, "info")), orDefaultStr(f.Name, f.TemplateID), orDefaultStr(f.MatchedAt, f.URL))
		matched++
		savedPerURL[j.url]++
		perTask[j.taskID]++
	}
	for tid, n := range perTask {
		msg := fmt.Sprintf("nuclei 官方引擎：%s 检出 %d 个漏洞", e.taskURLSummary(tid, n), n)
		if s := suppressedPerTask[tid]; s > 0 {
			msg += fmt.Sprintf("；抑制 soft-404 误报 %d 条（站点对任意路径返回同一响应，命中结果不具备路径区分度）", s)
		}
		e.taskLog(tid, "info", msg)
	}
	if suppressed > 0 {
		e.taskLog(0, "info", fmt.Sprintf("nuclei 官方引擎：抑制 soft-404 误报 %d 条（站点对任意路径返回同一响应，命中结果不具备路径区分度）", suppressed))
	}
	if droppedNoEvidence > 0 {
		e.taskLog(0, "warn", fmt.Sprintf("nuclei 官方引擎：丢弃无证据检出 %d 条（事件未携带报文与命中位置，无法核查）", droppedNoEvidence))
	}
	if floodDropped > 0 {
		e.taskLog(0, "warn", fmt.Sprintf("nuclei 官方引擎：洪水保护丢弃 %d 条（单站点单批次检出超过 %d）", floodDropped, maxNucleiFindingsPerURL))
	}
	if matched == 0 {
		e.taskLog(0, "info", fmt.Sprintf("nuclei 官方引擎：批次 %d 个资产未检出漏洞", len(urls)))
	}
	if logDropped > 0 {
		e.taskLog(batchTid, "info", fmt.Sprintf("[nuclei] 本批次引擎明细日志过多，已省略 %d 行（逐目标开始行与检出记录不受影响）", logDropped))
	}
	// 批次结束：批内站点的任务级跟踪推进（进度更新 / 全部完成自动收尾）
	e.nucleiTrackBatchDone(jobs)
}

// taskURLSummary 任务日志摘要（真实任务给简短说明；合成任务只走服务端日志）
func (e *Engine) taskURLSummary(taskID int64, n int) string {
	if taskID > 0 {
		return fmt.Sprintf("任务 #%d", taskID)
	}
	return "实时扫描"
}

// ScanAssetsWithNucleiRules 用指定的 nuclei 规则批量扫描全部 Web 资产（跨项目），
// 返回检出数。由 POC 目录监控 / 模板源更新的"新增规则"路径调用，
// 替代自研执行器，消除该路径的匹配语义误报。
func (e *Engine) ScanAssetsWithNucleiRules(ruleIDs []string, timeoutSec int) int {
	if len(ruleIDs) == 0 || vulnrule.NucleiTemplateRoot() == "" {
		return 0
	}
	webs := e.store.AllWebAssets()
	wl := e.LoadWhitelist()
	urls := []string{}
	webByKey := map[string]*model.AssetWeb{}
	for i := range webs {
		w := &webs[i]
		if Whitelisted(wl, w.IP, w.Domain) {
			continue
		}
		k := normalizeWebKey(w.URL)
		if _, dup := webByKey[k]; dup {
			continue
		}
		webByKey[k] = w
		urls = append(urls, w.URL)
	}
	if len(urls) == 0 {
		return 0
	}
	findings, err := vulnrule.RunNucleiBatch(context.Background(), urls, ruleIDs, timeoutSec, nil)
	if err != nil {
		log.Printf("[nuclei] 新增规则扫描异常: %v", err)
	}
	matched := 0
	suppressed := 0
	droppedNoEvidence := 0
	floodDropped := 0
	baselines := map[string]softBaseline{}
	savedPerURL := map[string]int{}
	floodWarned := map[string]bool{}
	for _, f := range findings {
		w := webByKey[normalizeWebKey(f.URL)]
		if w == nil {
			continue
		}
		// 单站点检出洪水保护（与任务批次同口径）
		if savedPerURL[w.URL] >= maxNucleiFindingsPerURL {
			if !floodWarned[w.URL] {
				floodWarned[w.URL] = true
				log.Printf("[nuclei] 检出洪水保护（新增规则扫描）：%s 检出超过 %d 条，后续丢弃", w.URL, maxNucleiFindingsPerURL)
			}
			floodDropped++
			continue
		}
		// 证据链核验（与任务批次同口径）：无报文且无命中位置的检出直接丢弃
		req, resp, verifiable := e.nucleiEvidence(f, timeoutSec)
		if !verifiable {
			droppedNoEvidence++
			log.Printf("[nuclei] 丢弃无证据检出（新增规则扫描）：%s（事件未携带报文与命中位置）", f.TemplateID)
			continue
		}
		// soft-404 误报抑制（同实时扫描口径）
		if _, ok := baselines[w.URL]; !ok {
			baselines[w.URL] = baselineOf(w.URL, timeoutSec)
		}
		if isSoft404Response(resp, baselines[w.URL]) {
			suppressed++
			log.Printf("[nuclei] soft-404 误报抑制（新增规则扫描）：%s %s", f.TemplateID, orDefaultStr(f.MatchedAt, f.URL))
			continue
		}
		if strings.TrimSpace(req) == "" {
			req = rebuildMinimalRequest(f, w.URL)
		}
		if strings.TrimSpace(resp) == "" {
			resp = rebuildMinimalResponse(f)
		}
		e.saveVuln(&model.ScanTask{ProjectID: w.ProjectID, Mode: "standard", TimeoutSec: timeoutSec}, plugins.VulnResult{
			VulnID:      f.TemplateID,
			Name:        orDefaultStr(f.Name, f.TemplateID),
			Severity:    orDefaultStr(f.Severity, "info"),
			Description: f.Description,
			Solution:    "参考模板修复建议: " + f.TemplateID,
			Evidence:    orDefaultStr(f.MatchedAt, f.URL),
			Request:     req,
			Response:    resp,
			Component:   "POC监控(nuclei)",
			Scanner:     "nuclei-engine",
		}, &plugins.WebResult{URL: w.URL, IP: w.IP, Domain: w.Domain, Port: w.Port})
		matched++
		savedPerURL[w.URL]++
	}
	log.Printf("[nuclei] 新增规则扫描：%d 资产 × %d 规则，检出 %d，抑制 soft-404 误报 %d，丢弃无证据 %d，洪水保护丢弃 %d",
		len(urls), len(ruleIDs), matched, suppressed, droppedNoEvidence, floodDropped)
	return matched
}

// maxNucleiFindingsPerURL 单站点单批次检出上限：超过视为站点响应异常（如 WAF 拦截页被
// 批量匹配、引擎事件异常），丢弃后续防止误报洪水（曾出现单站 7000+ 条全假证据）
const maxNucleiFindingsPerURL = 500

// nucleiEvidence 核验一条官方引擎检出的证据链并解析报文。
// 返回 (req, resp, verifiable)：
//   - 事件携带完整报文 → 原样返回
//   - 事件缺报文但有命中位置（MatchedAt）→ 对命中地址补抓真实报文（请求附注说明）
//   - 事件既无报文也无命中位置 → verifiable=false（无法核查证据，调用方应丢弃；
//     此前会对站点根地址补抓冒充证据，导致 GET / 假报文批量入库）
//   - 非 HTTP 协议模板（dns/network 等，Type 非 http）无请求报文语义 → 放行（重建最小报文）
func (e *Engine) nucleiEvidence(f vulnrule.NucleiFinding, timeoutSec int) (req, resp string, verifiable bool) {
	req, resp = f.Request, f.Response
	hasReq := strings.TrimSpace(req) != ""
	hasResp := strings.TrimSpace(resp) != ""
	if hasReq && hasResp {
		return req, resp, true
	}
	matchedAt := strings.TrimSpace(f.MatchedAt)
	if matchedAt == "" {
		if f.Type == "" || f.Type == "http" {
			return "", "", false
		}
		return req, resp, true // 非 HTTP 协议：无报文语义
	}
	if lr, lp := fetchVulnPackets(matchedAt, timeoutSec); lr != "" {
		if !hasReq {
			req = lr + "\n[注] 引擎事件未携带报文，此为对命中地址补抓的真实请求。"
		}
		if !hasResp && lp != "" {
			resp = lp
		}
	}
	return req, resp, true
}

// taskLog 任务日志：真实任务写任务日志，合成任务（ID=0）写服务端日志
func (e *Engine) taskLog(taskID int64, level, msg string) {
	if taskID > 0 {
		e.store.LogTask(taskID, level, msg)
		return
	}
	log.Printf("[nuclei] %s", msg)
}

// waitAny 返回任一 channel 就绪即触发的合并 channel（全空/全 nil 则永不触发）。
// stop 关闭（批次结束/取消）时释放全部监听 goroutine——任务的 cancel 通道在正常结束时
// 不会关闭，无此释放机制每批会泄漏 N 个永久阻塞的 goroutine。
func waitAny(chans []chan struct{}, stop <-chan struct{}) chan struct{} {
	merged := make(chan struct{})
	done := make(chan struct{})
	active := 0
	for _, ch := range chans {
		if ch == nil {
			continue
		}
		active++
		go func(c chan struct{}) {
			select {
			case <-c:
				select {
				case merged <- struct{}{}:
				case <-done:
				}
			case <-done:
			}
		}(ch)
	}
	if active == 0 {
		close(done)
		return nil // nil channel：select 永远不命中该分支
	}
	go func() {
		<-stop
		close(done)
	}()
	return merged
}

func normalizeWebKey(u string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u)), "/")
}

func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// fetchVulnPackets 官方事件未携带报文时补抓：对命中 URL 重放一次 GET（走全局代理与全局头），
// 用 httputil 记录真实收发内容，响应体截取前 64KB。
func fetchVulnPackets(targetURL string, timeoutSec int) (req, resp string) {
	if targetURL == "" {
		return "", ""
	}
	rq, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return "", ""
	}
	ua.Apply(rq)
	dumpReq, _ := httputil.DumpRequestOut(rq, false)
	rs, err := netproxy.NewHTTPClient(maxInt(timeoutSec, 5), 0).Do(rq)
	if err != nil {
		return string(dumpReq), ""
	}
	defer rs.Body.Close()
	rs.Body = io.NopCloser(io.LimitReader(rs.Body, 64*1024))
	dumpResp, _ := httputil.DumpResponse(rs, true)
	return string(dumpReq), string(dumpResp)
}

// rebuildMinimalRequest 重建最小请求报文（官方事件缺 request 且补抓失败时兜底）：
// 方法 + 命中 URL + 全局出站头，注明为重建报文；fallbackURL 为任务侧目标（事件 URL 为空时使用）
func rebuildMinimalRequest(f vulnrule.NucleiFinding, fallbackURL string) string {
	m := "GET"
	target := orDefaultStr(orDefaultStr(f.MatchedAt, f.URL), fallbackURL)
	lower := strings.ToLower(target)
	if strings.Contains(lower, "post") {
		m = "POST"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", m, target)
	fmt.Fprintf(&b, "Host: %s\r\n", hostOfURL(target))
	for k, v := range ua.CurrentHeaders() {
		if k == "Host" {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n\r\n[注] 原始请求报文未被引擎保留且补抓失败，此为重建报文。")
	return b.String()
}

// rebuildMinimalResponse 合成响应摘要（官方事件缺 response 时兜底）
func rebuildMinimalResponse(f vulnrule.NucleiFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[注] 原始响应报文未被引擎保留（多请求链/interactsh 模板）。\r\n\r\n")
	fmt.Fprintf(&b, "命中位置: %s\r\n", orDefaultStr(f.MatchedAt, f.URL))
	if f.MatcherName != "" {
		fmt.Fprintf(&b, "匹配器: %s\r\n", f.MatcherName)
	}
	if len(f.Tags) > 0 {
		fmt.Fprintf(&b, "标签: %s\r\n", f.Tags)
	}
	return b.String()
}

func hostOfURL(u string) string {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}
