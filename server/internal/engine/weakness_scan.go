package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"cysec/internal/ai"
	"cysec/internal/events"
	"cysec/internal/model"
	"cysec/internal/netproxy"
	"cysec/internal/plugins"
	"cysec/internal/ua"
	"cysec/internal/weakness"
	"cysec/internal/wih"
)

// 弱点管理：网站链接爬取（暗链/坏链/敏感字）在 detectWeb 内联执行；
// 敏感信息检测（WIH）随爬取执行：覆盖每个爬取页面与全站发现的每个 JS 文件，结果归并到弱点表。

const weaknessSettingsKey = "weakness_settings"

// weaknessSettings 即时读取界面配置（未保存用默认）并合并订阅词表：
// 敏感字 = 手动词库 + 订阅词表；暗链关键词 = 历史暗链词 ∪ 手动词库 ∪ 订阅中 ForDark 文件词表
// （手动词库两用；订阅内容审核类词库默认不参与暗链，避免外链锚文本误报，可在文件上勾选"暗"启用）
func (e *Engine) weaknessSettings() weakness.Settings {
	st := weakness.DefaultSettings()
	if saved, _ := e.store.GetSetting(weaknessSettingsKey); saved != "" {
		_ = json.Unmarshal([]byte(saved), &st)
	}
	st.NormalizeLimits() // 限额归一（负值→0 无上限）
	// 暗链词 = 手动词库 ∪ 订阅"暗"词表。dark_keywords 遗留字段已退役：界面词库合并后
	// 该字段界面不可编辑却仍参与合并，出厂遗留的 " AV " 经合并 TrimSpace 剥成裸词，
	// 曾致 mp.weixin 链接 token 内 "av" 字母组合大面积误命中（SHSMU 实例）
	manual := st.SensitiveWords
	st.SensitiveWords = weakness.MergeSensWords(manual, e.cachedSensWords())
	st.DarkKeywords = weakness.MergeSensWords(manual, e.cachedSensDark())
	return st
}

// rawWeaknessSettings 界面原始配置（不合并订阅词表）——设置读写接口使用，
// 避免上万订阅词灌入手动词库输入框
func (e *Engine) rawWeaknessSettings() weakness.Settings {
	st := weakness.DefaultSettings()
	if saved, _ := e.store.GetSetting(weaknessSettingsKey); saved != "" {
		_ = json.Unmarshal([]byte(saved), &st)
	}
	return st
}

// pageFinding 弱点结果 + 来源页面上下文（入库 page_url/page_title 用）
type pageFinding struct {
	f                  weakness.Finding
	pageURL, pageTitle string
}

// defaultSiteCrawlBudget 默认单站爬取时间上限（设置项 per_site_crawl_minutes 为 0 时生效）：
// 防参数化无限 URL 空间（?page=N…）永不收敛卡死逐站串行的弱点检测阶段。正常站点（数千页）远用不完
const defaultSiteCrawlBudget = 30 * time.Minute

// siteCrawlBudgetOf 读取生效的单站爬取预算（设置 0=默认 30 分钟，范围已在设置归一收敛）
func siteCrawlBudgetOf(st weakness.Settings) time.Duration {
	if st.PerSiteCrawlMin > 0 {
		return time.Duration(st.PerSiteCrawlMin) * time.Minute
	}
	return defaultSiteCrawlBudget
}

// runWeaknessScan 对单个 Web 资产执行全站链接爬取与暗链/坏链/敏感字检测并入库；
// 敏感信息检测（WIH）随爬取执行：覆盖每个爬取页面与全站发现的每个 JS 文件。
// 爬虫引擎：colly（gocolly/colly v2）从站点入口沿同站内链 BFS 逐页抓取
// （上限 st.MaxPages 页，0=无上限，任务取消即停）；每页独立判定，弱点携带所属页面与标题；
// 坏链对全站去重后的链接集合探测一次（引用位置取首次出现页面）。
func (e *Engine) runWeaknessScan(task *model.ScanTask, w *plugins.WebResult, timeoutSec int) {
	st := e.weaknessSettings()
	if !st.Enabled {
		return
	}
	// 任务级弱点检测子项（空=全部）：暗链/坏链/敏感字/敏感信息
	wk := weaknessTypesOf(task.WeaknessTypes)
	if task.WeaknessTypes != "" {
		e.store.LogTask(task.ID, "info", "弱点检测子项："+weaknessTypesLabel(wk))
	}
	uaHdr := map[string]string{"User-Agent": ua.Get()}
	stopCh := runCancel(e, task.ID)
	stopped := func() bool {
		if stopCh == nil {
			return false
		}
		select {
		case <-stopCh:
			return true
		default:
			return false
		}
	}
	// 全站爬取 + 逐页流式检测：每页的敏感信息（WIH）/敏感字/暗链分类与链接登记全部在
	// 回调内完成，正文/正文文本/链接随爬随销——无上限爬取万页级站点内存依然平稳，
	// 检测覆盖与爬取页面完全一致（无任何降级跳过）
	pfs := []pageFinding{}
	// 实时入库：整站扫描耗时可达数十分钟，若等全部检测结束才批量入库，界面全程无新记录。
	// 爬取回调内对"无需暗链核验"的检出（敏感字/敏感信息）凑满 10 条或每 15 秒先行入库并推
	// 事件，界面（SSE 订阅 weaknesses 主题）即可实时看到记录；暗链检出仍等核验后随终批入库。
	liveQ := []pageFinding{}
	lastLiveFlush := time.Now()
	var lastFlushErr time.Time
	flushLive := func(force bool) {
		if len(liveQ) == 0 || (!force && len(liveQ) < 10 && time.Since(lastLiveFlush) < 15*time.Second) {
			return
		}
		lastLiveFlush = time.Now()
		rows := make([]model.Weakness, len(liveQ))
		for i, pf := range liveQ {
			rows[i] = model.Weakness{
				ProjectID: task.ProjectID, TaskID: task.ID, WebURL: w.URL,
				PageURL: pf.pageURL, PageTitle: pf.pageTitle,
				Type: pf.f.Type, URL: pf.f.URL, Anchor: pf.f.Anchor, StatusCode: pf.f.StatusCode,
				Detail: pf.f.Detail, Severity: pf.f.Severity, Evidence: pf.f.Evidence, Context: pf.f.Context,
			}
		}
		newFlags, ids, err := e.store.UpsertWeaknessBatch(rows)
		if err != nil {
			// 实时入库失败（批量重试+逐条降级后仍失败，如 DB 故障）：保留 liveQ
			// 待下次刷新重试（自愈），告警限流 30 秒防刷屏
			if time.Since(lastFlushErr) > 30*time.Second {
				e.store.LogTask(task.ID, "warn", fmt.Sprintf("弱点实时入库失败（%d 条暂存待重试）：%v", len(liveQ), err))
				lastFlushErr = time.Now()
			}
			return
		}
		lastFlushErr = time.Time{}
		for i := range newFlags {
			if newFlags[i] {
				events.Publish("weaknesses")
				e.SubmitWeaknessAIAnalyzeAuto(ids[i], ai.VulnContext{
					Kind: "weakness", VulnID: liveQ[i].f.Type, Name: liveQ[i].f.Anchor, Severity: liveQ[i].f.Severity, Description: liveQ[i].f.Detail,
					URL: liveQ[i].f.URL, Evidence: liveQ[i].f.Evidence,
					SiteURL: w.URL, PageURL: liveQ[i].pageURL, PageTitle: liveQ[i].pageTitle,
					StatusCode: liveQ[i].f.StatusCode, Detail: liveQ[i].f.Detail, Anchor: liveQ[i].f.Anchor, ContextHTML: liveQ[i].f.Context,
				}, task.ID)
			}
		}
		liveQ = nil
	}
	wihSt := wih.Current()
	wihOn := wihSt.EnabledInScan && wk["wih"]
	type jsRef struct{ url, title string }
	jsSeen := map[string]jsRef{} // JS URL -> 引用页（去重，引用位置取首次出现页面）
	wihHits := 0
	linkCount := 0
	crawled := map[string]bool{}                      // 已爬页面（坏链探测跳过）
	type seenLink struct {                            // 链接 -> 首次出现页与链接上下文（坏链 Referer/归属/证据）
		pageURL, pageTitle, anchor, context string
	}
	seen := map[string]seenLink{}
	var order []string
	// 单站爬取时间上限：无上限爬取遇到参数化无限 URL 空间（?page=N…）会永不收敛，
	// 逐站串行的弱点阶段会被单站永久卡死（后续所有站点无产出）。超时提前结束本站，
	// 基于已爬取页面继续全部检测，任务继续推进。
	siteStart := time.Now()
	siteBudget := siteCrawlBudgetOf(st)
	siteBudgetDone := func() bool { return time.Since(siteStart) > siteBudget }
	crawledN := 0
	// 梯度检测（方案A）：每积累 500 页 / 1000 新链接（先到先触发），暂停爬取并运行
	// 暗链核验 + JS/文档拉取 + 坏链探测，结果实时入库后继续爬取——大站点扫描过程中
	// 暗链/坏链/敏感信息数据逐步可见，不再等全部爬取结束后一次性出现
	gradPages, gradLinks := 0, 0
	const gradPagesLimit = 500
	const gradLinksLimit = 1000
	// 梯度批次状态：待核验暗链候选 / 已处理 JS / 已处理链接（坏链探测去重）/ 文档游标
	darkPending := []pageFinding{}
	gradJSDone := map[string]bool{}
	gradProbed := map[string]bool{}
	gradDocIdx, gradBrokenIdx := 0, 0
	probedN := 0
	var bsTotal weakness.BrokenStats
	wihJS, docChecked, docHit := 0, 0, 0
	// 全站探测通道（坏链）：全局代理优先，代理不稳定直连兜底；梯度批次与终批共用
	doer := newDoerLimit(maxInt(timeoutSec, 10), 2<<20)
	directFetcher := newDirectDoer(maxInt(timeoutSec, 10))
	brokenFetch := brokenLinkProbe(doer, directFetcher, func(u string) string { return seen[u].pageURL })
	jsDirect := netproxy.NewDirectHTTPClient(maxInt(timeoutSec, 10), 0)
	docClient := netproxy.NewHTTPClient(maxInt(timeoutSec, 10), 3)
	docDirect := netproxy.NewDirectHTTPClient(maxInt(timeoutSec, 10), 3)
	// JS 拉取 + WIH 检测：覆盖全站发现的每个 JS 文件（gradJSDone 标记，梯度批次与终批
	// 不重复拉取）。JS 读体上限 2MB/个（大体积打包 JS 不截断漏检；与页面正文/WIH 匹配上限同口径）。
	// 拉取走全局代理，代理失败/网关类状态时直连兜底重试（与暗链核验/坏链探测同口径）
	jsFetch := func() {
		if !wihOn {
			return
		}
		for js, ref := range jsSeen {
			if stopped() || gradJSDone[js] {
				continue
			}
			gradJSDone[js] = true
			if !strings.HasPrefix(js, "http://") && !strings.HasPrefix(js, "https://") {
				continue
			}
			resp, err := doer.Do(js)
			if (err != nil || resp == nil || weakness.GatewayStatus(resp.StatusCode)) && !stopped() {
				// 代理失败/网关类状态：直连兜底重试
				req, rerr := http.NewRequest(http.MethodGet, js, nil)
				if rerr == nil {
					for k, v := range uaHdr {
						req.Header.Set(k, v)
					}
					if r2, e2 := jsDirect.Do(req); e2 == nil && r2 != nil {
						b, _ := io.ReadAll(io.LimitReader(r2.Body, 2<<20))
						r2.Body.Close()
						resp = &plugins.HTTPResponse{StatusCode: r2.StatusCode, ContentType: r2.Header.Get("Content-Type"), Headers: map[string]string{"Content-Type": r2.Header.Get("Content-Type")}, Body: string(b), RespSize: int64(len(b))}
						err = nil
					}
				}
			}
			if err != nil || resp == nil || resp.Body == "" {
				continue
			}
			if !wih.LooksLikeText(resp.ContentType) && !wih.LooksLikeText(resp.Headers["Content-Type"]) {
				continue // 二进制资源不参与匹配
			}
			wihJS++
			fs := wihFindingsForSource(wihSt, js, resp.Body)
			wihHits += len(fs)
			for _, f := range fs {
				pfs = append(pfs, pageFinding{f: f, pageURL: ref.url, pageTitle: ref.title})
				liveQ = append(liveQ, pageFinding{f: f, pageURL: ref.url, pageTitle: ref.title})
			}
			flushLive(false)
		}
	}
	// 文档拉取（复刻 WSPIH）：下载站点内文档文件（xls/xlsx/doc/docx/pdf）解析个人信息，
	// 手机号/身份证/邮箱按阈值检出（每类 ≥4 条才报，抑制零星误报），证据脱敏展示。
	// gradDocIdx 游标推进：梯度批次处理新增链接中的文档，终批处理剩余部分（docChecked
	// 共享全局限额 st.MaxDocsPerSite）；仅同站文档，目标校验拒绝非 http(s) 与内网/环回地址
	docFetch := func() {
		if !wihOn {
			return
		}
		siteHost := hostOfLink(w.URL)
		for _, u := range order[gradDocIdx:] {
			gradDocIdx++
			if stopped() || (st.MaxDocsPerSite > 0 && docChecked >= st.MaxDocsPerSite) {
				gradDocIdx = len(order) // 到达全局上限/任务停止：游标推进到底，终批不重扫
				return
			}
			ext := weakness.DocExt(u)
			if ext == "" || hostOfLink(u) != siteHost || !safeDocTarget(u) {
				continue
			}
			req, err := http.NewRequest(http.MethodGet, u, nil)
			if err != nil {
				continue
			}
			for k, v := range uaHdr {
				req.Header.Set(k, v)
			}
			s := seen[u]
			req.Header.Set("Referer", s.pageURL)
			resp, err := docClient.Do(req)
			if err == nil && resp != nil && weakness.GatewayStatus(resp.StatusCode) {
				// 网关类状态（代理连不上上游的典型错误页）：直连兜底重试
				io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
				resp.Body.Close()
				resp, err = nil, errors.New("gateway status")
			}
			if err != nil || resp == nil {
				// 代理失败：直连兜底重试
				req2, rerr := http.NewRequest(http.MethodGet, u, nil)
				if rerr != nil {
					continue
				}
				for k, v := range uaHdr {
					req2.Header.Set(k, v)
				}
				req2.Header.Set("Referer", s.pageURL)
				if r2, e2 := docDirect.Do(req2); e2 == nil && r2 != nil {
					resp, err = r2, nil
				} else {
					continue
				}
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
			resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 || len(body) == 0 {
				continue
			}
			docChecked++
			pr := weakness.HuntDocPII(body, ext)
			if len(pr.Phone)+len(pr.IDCard)+len(pr.Email) == 0 {
				continue
			}
			docHit++
			wihHits++
			name := lastPathSeg(u)
			sev := "medium"
			if len(pr.IDCard) > 0 {
				sev = "high" // 身份证属高危个人信息
			}
			f := weakness.Finding{
				Type: "wih", URL: u, Anchor: s.anchor, StatusCode: resp.StatusCode,
				Detail:   fmt.Sprintf("文档文件含个人信息（%s）：手机号 %d / 身份证 %d / 邮箱 %d", name, len(pr.Phone), len(pr.IDCard), len(pr.Email)),
				Severity: sev,
				Evidence: piiEvidence(pr),
				Context:  s.context,
			}
			pfs = append(pfs, pageFinding{f: f, pageURL: s.pageURL, pageTitle: s.pageTitle})
			liveQ = append(liveQ, pageFinding{f: f, pageURL: s.pageURL, pageTitle: s.pageTitle})
			flushLive(false)
		}
		gradDocIdx = len(order)
	}
	// 坏链探测批次（去重后受限并发 + 上限，带来源页 Referer）：结果实时入库并累计全局
	// 统计。CheckBroken 的结果携带锚文本与引用位置（证据字段），登记项需一并传入
	brokenRun := func(urls []string) {
		if !wk["brokenlink"] || len(urls) == 0 {
			return
		}
		dedupe := make([]weakness.Link, len(urls))
		for i, u := range urls {
			s := seen[u]
			dedupe[i] = weakness.Link{URL: u, Anchor: s.anchor, Context: s.context}
		}
		probedN += len(dedupe)
		fs, bs2 := weakness.CheckBroken(dedupe, st, brokenFetch)
		bsTotal.Checked += bs2.Checked
		bsTotal.Ignored += bs2.Ignored
		bsTotal.Broken += bs2.Broken
		bsTotal.Dead += bs2.Dead
		bsTotal.Unverified += bs2.Unverified
		for _, f := range fs {
			s := seen[f.URL]
			pf := pageFinding{f: f, pageURL: s.pageURL, pageTitle: s.pageTitle}
			pfs = append(pfs, pf)
			liveQ = append(liveQ, pf)
		}
	}
	// 暗链目标内容核验批次：隐藏外链（词库未命中）请求目标页，标题/正文命中暗链词库才报；
	// 核验通过即实时入库（核验关闭时原样通过）。darkPending 清空，终批不重复核验
	darkVerifyRun := func() {
		if len(darkPending) == 0 {
			return
		}
		if !wk["darklink"] || st.DarkVerifyDisabled {
			for _, pf := range darkPending {
				pfs = append(pfs, pf)
				liveQ = append(liveQ, pf)
			}
			darkPending = nil
			return
		}
		kept := e.verifyDarkFindings(task, darkPending, st, timeoutSec, stopped)
		darkPending = nil
		pfs = append(pfs, kept...)
		liveQ = append(liveQ, kept...)
	}
	// gradBrokenURLs 收集自上次批次以来的新增链接（已爬页面跳过——爬虫抓取成功无需探测；
	// 全部标记 gradProbed，终批只处理剩余新增部分）
	gradBrokenURLs := func() []string {
		urls := []string{}
		for _, u := range order[gradBrokenIdx:] {
			gradProbed[u] = true
			if crawled[weakness.PageKey(u)] {
				continue
			}
			urls = append(urls, u)
		}
		gradBrokenIdx = len(order)
		return urls
	}
	// 梯度批次：暂停爬取，依次执行 JS/文档拉取 + 坏链探测 + 暗链核验，结果实时入库后
	// 返回继续爬取（顺序与终批一致；onPage 单 goroutine 串行调用，无需加锁）
	runGradDetect := func() {
		if stopped() {
			return
		}
		e.store.LogTask(task.ID, "info", fmt.Sprintf("弱点检测 %s：梯度批次触发（已爬 %d 页），批内检测进行中…", w.URL, crawledN))
		jsFetch()
		docFetch()
		brokenRun(gradBrokenURLs())
		darkVerifyRun()
		flushLive(true)
		e.store.LogTask(task.ID, "info", fmt.Sprintf("弱点检测 %s：梯度批次完成（累计检出 %d 项），继续爬取", w.URL, len(pfs)))
	}
	pages := weakness.CrawlSiteStream(w.URL, netproxy.NewHTTPClient(maxInt(timeoutSec, 5), 0), uaHdr, st.MaxPages, func(p weakness.Page) {
		crawled[weakness.PageKey(p.URL)] = true
		crawledN++
		if crawledN%500 == 0 {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("弱点检测 %s：爬取进行中 %d 页…", w.URL, crawledN))
		}
		flushLive(false) // 实时入库（凑满/到时触发）
		linkCount += len(p.Links)
		// 敏感字/暗链分类（上下文与引用位置在此页链接中，随取随存入 findings）
		for _, f := range weakness.Classify(p.URL, p.Links, p.Text, st) {
			if !wk[f.Type] {
				continue // 任务未勾选该弱点子项
			}
			if f.Type == "darklink" { // 暗链待核验：梯度批次/爬取结束后核验通过才入库
				darkPending = append(darkPending, pageFinding{f: f, pageURL: p.URL, pageTitle: p.Title})
				continue
			}
			pfs = append(pfs, pageFinding{f: f, pageURL: p.URL, pageTitle: p.Title})
			liveQ = append(liveQ, pageFinding{f: f, pageURL: p.URL, pageTitle: p.Title})
		}
		// 敏感信息检测（页面正文）+ 全站 JS 引用收集
		if wihOn {
			fs := wihFindingsForSource(wihSt, p.URL, p.Body)
			wihHits += len(fs)
			for _, f := range fs {
				pfs = append(pfs, pageFinding{f: f, pageURL: p.URL, pageTitle: p.Title})
				liveQ = append(liveQ, pageFinding{f: f, pageURL: p.URL, pageTitle: p.Title})
			}
			for _, js := range wih.ExtractJSLinks(p.URL, p.Body, 0) {
				if _, ok := jsSeen[js]; ok {
					continue
				}
				if wihSt.MaxJSPerSite > 0 && len(jsSeen) >= wihSt.MaxJSPerSite {
					break
				}
				jsSeen[js] = jsRef{url: p.URL, title: p.Title}
			}
		}
		// 链接登记（全站去重，坏链探测输入；已爬页面在爬取完成后统一过滤）
		for _, l := range p.Links {
			if _, ok := seen[l.URL]; ok {
				continue
			}
			seen[l.URL] = seenLink{pageURL: p.URL, pageTitle: p.Title, anchor: l.Anchor, context: l.Context}
			order = append(order, l.URL)
			gradLinks++
		}
		// 梯度触发检查：新增页面/链接达到阈值时，暂停爬取并处理当前批次
		//（暗链核验+坏链探测+JS/文档拉取+实时入库），完成后继续爬取
		gradPages++
		if gradPages >= gradPagesLimit || gradLinks >= gradLinksLimit {
			gradPages, gradLinks = 0, 0
			runGradDetect()
		}
	}, func() bool { return stopped() || siteBudgetDone() })

	// 单站超时：说明已爬取部分继续检测（页面数可能很大，本站爬取提前收尾）
	if siteBudgetDone() && !stopped() {
		e.store.LogTask(task.ID, "warn", fmt.Sprintf("站点 %s 爬取达到单站时间上限（%s），提前收尾并基于已爬取的 %d 页继续检测（后续站点不受影响）",
			w.URL, siteBudget, len(pages)))
	}

	// 敏感信息检测（WIH）：终批处理剩余未拉取的 JS 文件（梯度批次已处理的经 gradJSDone 跳过）
	jsFetch()
	// 敏感信息检测（复刻 WSPIH）：终批下载剩余未处理的文档文件（梯度批次已处理经游标跳过）
	docFetch()
	if wihOn {
		e.store.LogTask(task.ID, "info", fmt.Sprintf("敏感信息检测 %s：页面 %d 个、JS 文件 %d 个、文档文件 %d 个（含个人信息 %d 个），检出 %d 项",
			w.URL, len(pages), wihJS, docChecked, docHit, wihHits))
	}
	// 爬虫已成功抓取的页面（HTTP 200）无需再探测——既省请求，也消除并发压力下
	// 重复请求瞬时失败导致的"不可达"误报；梯度批次已探测的链接（gradProbed）同样跳过；
	// 被跳过链接的登记项同时释放（置于此处：docFetch 的 Referer/锚文本仍需登记项）
	crawledSkipped := 0
	fetchURLs := make([]string, 0, len(order))
	fetchSet := map[string]bool{}
	for _, u := range order {
		if crawled[weakness.PageKey(u)] || gradProbed[u] {
			if crawled[weakness.PageKey(u)] {
				crawledSkipped++
			}
			delete(seen, u)
			continue
		}
		fetchURLs = append(fetchURLs, u)
		fetchSet[u] = true
	}
	for u := range seen { // 兜底释放（order 与 seen 理论一致）
		if !fetchSet[u] {
			delete(seen, u)
		}
	}
	// 暗链目标内容核验：终批核验剩余未处理的 darkPending（梯度批次已核验的已清空）
	darkVerifyRun()
	// 坏链检测：终批探测剩余未处理的新增链接（梯度批次已探测经 gradProbed 跳过）
	brokenRun(fetchURLs)
	flushLive(true) // 终批前清空实时队列（终批 upsert 幂等，已实时入库的行仅刷新不重复）
	// 批量入库（单事务）：全站扫描一次产生数十条弱点，逐条单事务是写放大源
	batch := make([]model.Weakness, len(pfs))
	for i, pf := range pfs {
		batch[i] = model.Weakness{
			ProjectID: task.ProjectID, TaskID: task.ID, WebURL: w.URL,
			PageURL: pf.pageURL, PageTitle: pf.pageTitle,
			Type: pf.f.Type, URL: pf.f.URL, Anchor: pf.f.Anchor, StatusCode: pf.f.StatusCode,
			Detail: pf.f.Detail, Severity: pf.f.Severity, Evidence: pf.f.Evidence, Context: pf.f.Context,
		}
	}
	newFlags, ids, err := e.store.UpsertWeaknessBatch(batch)
	if err != nil {
		// 批量入库失败（重试+逐条降级后仍有失败）：显式告警，不再静默丢数据
		e.store.LogTask(task.ID, "warn", fmt.Sprintf("弱点批量入库失败（%d 条全部或部分未入库）：%v", len(pfs), err))
	} else {
		for i := range newFlags {
			if newFlags[i] {
				events.Publish("weaknesses")
				break
			}
		}
		for i, pf := range pfs {
			if newFlags[i] {
			// 实时 AI 研判：新增弱点即入队（开关与等级过滤在出队时判断；受单任务配额限制）
			e.SubmitWeaknessAIAnalyzeAuto(ids[i], ai.VulnContext{
				Kind: "weakness", VulnID: pf.f.Type, Name: pf.f.Anchor, Severity: pf.f.Severity, Description: pf.f.Detail,
				URL: pf.f.URL, Evidence: pf.f.Evidence,
				SiteURL: w.URL, PageURL: pf.pageURL, PageTitle: pf.pageTitle,
				StatusCode: pf.f.StatusCode, Detail: pf.f.Detail, Anchor: pf.f.Anchor, ContextHTML: pf.f.Context,
			}, task.ID)
			}
		}
	}
	if len(pages) > 0 {
		limitDesc := "无上限"
		if st.MaxPages > 0 {
			limitDesc = fmt.Sprintf("%d", st.MaxPages)
		}
		e.store.LogTask(task.ID, "info", fmt.Sprintf("弱点检测 %s：爬取页面 %d/%s，链接 %d 条（坏链探测 %d，已验证跳过 %d），检出 %d 项（暗链/坏链/敏感字/敏感信息）",
			w.URL, len(pages), limitDesc, linkCount, probedN, crawledSkipped, len(pfs)))
		if linkCount == 0 {
			for _, pg := range pages {
				if pg.SPAHint {
					// 纯前端渲染站点：HTML 无静态链接，页面由 JS 动态生成，静态爬取只能看到入口页
					e.store.LogTask(task.ID, "info", fmt.Sprintf("站点 %s 疑似纯前端渲染（SPA）：HTML 内无静态链接，页面由 JavaScript 动态生成，静态爬取仅覆盖入口页（链接爬取/暗链/坏链检测受限，首页与引用 JS 仍参与敏感字与 WIH 检测）", w.URL))
					break
				}
			}
		}
		if bsTotal.Checked+bsTotal.Ignored > 0 {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("坏链探测：%d 条（忽略域名 %d）——失效 %d、域名无法解析 %d、无法验证未报 %d（网络失败重试仍失败，不作为坏链）",
				bsTotal.Checked, bsTotal.Ignored, bsTotal.Broken, bsTotal.Dead, bsTotal.Unverified))
		}
	}
}

// brokenLinkProbe 构造坏链探测函数：全局代理优先；代理不稳定（网络失败或返回
// 网关类错误页 502/503/504）时直连兜底重试——可达性以直连结果为准，且直连的
// DNS 域名不存在可用于识别域名失效死链（代理模式下 DNS 由代理解析，判不出该错误）。
// 双通道均失败判"无法验证"（CheckBroken 对其再重试一次后仍失败则不报）。
func brokenLinkProbe(proxyDoer, directDoer plugins.HTTPDoer, refererOf func(url string) string) func(string) (int, int) {
	fetch := func(d plugins.HTTPDoer, u string) (*plugins.HTTPResponse, error) {
		// 防盗链站点校验 Referer，无来源会误判 404/403
		if rd, ok := d.(interface {
			DoReferer(url, referer string) (*plugins.HTTPResponse, error)
		}); ok {
			return rd.DoReferer(u, refererOf(u))
		}
		return d.Do(u)
	}
	return func(u string) (int, int) {
		resp, err := fetch(proxyDoer, u)
		if err == nil && resp != nil && !weakness.GatewayStatus(resp.StatusCode) {
			return resp.StatusCode, weakness.FetchOK
		}
		// 代理不稳定：直连兜底
		dresp, derr := fetch(directDoer, u)
		switch {
		case derr == nil && dresp != nil && !weakness.GatewayStatus(dresp.StatusCode):
			return dresp.StatusCode, weakness.FetchOK
		case derr != nil && isDNSStageError(derr):
			// DNS 解析层失败（NXDOMAIN/SERVFAIL/解析超时均属此层）：二次确认排除单次抖动，
			// 仍失败判域名失效死链——域名被注册商暂停解析（clientHold）初期常表现为 SERVFAIL
			// 而非干净 NXDOMAIN，仅认 NXDOMAIN 会漏报这类死链（siinet.cn 实例）
			if _, derr2 := fetch(directDoer, u); derr2 != nil && isDNSStageError(derr2) {
				return 0, weakness.FetchDead
			}
			return 0, weakness.FetchFail
		default:
			return 0, weakness.FetchFail // 双通道均失败：无法验证
		}
	}
}

// isDNSStageError 网络错误是否发生在 DNS 解析层（NXDOMAIN、SERVFAIL、解析超时均属此层）。
// 代理模式下 DNS 由代理解析，客户端判不出该错误，按"无法验证"处理（保守不报）。
func isDNSStageError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

// verifyDarkFindings 暗链目标页内容核验：对全部暗链候选并发请求目标页（受限并发，
// 走全局代理与 UA，限额 st.MaxLinks 条，0=无上限），对响应做二次暗链词库匹配：
//   - 隐藏且词库未命中（NeedsVerify）：目标页标题/正文命中关键词才保留，详情附目标页
//     标题、命中词、状态码与命中片段；未命中或不可达则丢弃（消除"隐藏联系方式"类误报）
//   - 锚文本/URL 已命中（无需核验）：不受核验结果影响（死站赌链不能漏），可达时回填
//     状态码与目标页标题作为增强证据
func (e *Engine) verifyDarkFindings(task *model.ScanTask, pfs []pageFinding, st weakness.Settings, timeoutSec int, stopped func() bool) []pageFinding {
	urls := map[string]bool{}
	for _, pf := range pfs {
		if pf.f.Type == "darklink" {
			urls[pf.f.URL] = true
		}
	}
	if len(urls) == 0 {
		return pfs
	}
	// 暗链目标页核验：全局代理优先，代理请求失败（代理不稳定/故障/出口被拦）时直连兜底重试。
	// 暗链目标多为境外/被墙域名，代理出口被目标站拦截或代理抖动会造成大量"不可达"，
	// 直连兜底可避免待核验暗链被误丢弃；代理稳定时行为与原先一致
	doer := newDoer(maxInt(timeoutSec, 5), "")
	direct := newDirectDoer(maxInt(timeoutSec, 5))
	var mu sync.Mutex
	verified := map[string]weakness.DarkVerify{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	checked := 0
	// 排序后再截断限额：map 遍历随机，超限截掉的任意子集会导致两次扫描结果不可复现
	urlList := make([]string, 0, len(urls))
	for u := range urls {
		urlList = append(urlList, u)
	}
	sort.Strings(urlList)
	verifyLimit := st.MaxLinks // 0=无上限（与检查链接限额同口径）
	for _, u := range urlList {
		if stopped() {
			break
		}
		mu.Lock()
		if verifyLimit > 0 && checked >= verifyLimit {
			mu.Unlock()
			break
		}
		checked++
		mu.Unlock()
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			resp, err := doer.Do(u) // 全局代理
			if err != nil || resp == nil {
				// 代理不稳定/故障：直连兜底重试（暗链目标可达性判定不受代理抖动影响）
				resp, err = direct.Do(u)
			}
			if err != nil || resp == nil {
				return
			}
			v := weakness.VerifyDarkBody(resp.StatusCode, resp.Body, st)
			mu.Lock()
			verified[u] = v
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	out := make([]pageFinding, 0, len(pfs))
	dropped := 0
	for _, pf := range pfs {
		if pf.f.Type != "darklink" {
			out = append(out, pf)
			continue
		}
		v, reachable := verified[pf.f.URL]
		if pf.f.NeedsVerify {
			if reachable && v.HitKw != "" {
				pf.f.StatusCode = v.Code
				pf.f.Detail = fmt.Sprintf("隐藏外链且目标页内容命中暗链关键词「%s」（目标页标题：%s，HTTP %d）",
					v.HitKw, orDefaultStr(v.Title, "-"), v.Code)
				if v.Snippet != "" {
					pf.f.Evidence = v.Snippet
				}
				out = append(out, pf)
			} else {
				dropped++
			}
			continue
		}
		if reachable {
			pf.f.StatusCode = v.Code
			pf.f.Detail = fmt.Sprintf("%s（目标页标题：%s，HTTP %d）", pf.f.Detail, orDefaultStr(v.Title, "-"), v.Code)
			if v.HitKw != "" {
				pf.f.Detail += fmt.Sprintf("，内容亦命中「%s」", v.HitKw)
				if pf.f.Evidence == "" && v.Snippet != "" {
					pf.f.Evidence = v.Snippet
				}
			}
		}
		out = append(out, pf)
	}
	if len(urls) > 0 {
		hits, unreach := 0, 0
		for u := range urls {
			if v, ok := verified[u]; !ok {
				unreach++
			} else if v.HitKw != "" {
				hits++
			}
		}
		e.store.LogTask(task.ID, "info", fmt.Sprintf("暗链目标核验：候选 %d 条（内容命中 %d、未命中 %d、不可达 %d），丢弃待核验未命中 %d 条",
			len(urls), hits, len(urls)-hits-unreach, unreach, dropped))
	}
	return out
}

// weaknessTypesOf 解析任务的弱点检测子项（逗号分隔 darklink/brokenlink/sensword/wih）。
// 空/全选/非法值一律返回全开（兼容旧任务与合成任务——API 层已归一，此处兜底防误配全关）。
func weaknessTypesOf(s string) map[string]bool {
	all := map[string]bool{"darklink": true, "brokenlink": true, "sensword": true, "wih": true}
	if strings.TrimSpace(s) == "" {
		return all
	}
	picked := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); all[p] {
			picked[p] = true
		}
	}
	if len(picked) == 0 {
		return all
	}
	return picked
}

// weaknessTypesLabel 子项中文标签（任务日志展示）
func weaknessTypesLabel(wk map[string]bool) string {
	labels := map[string]string{"darklink": "暗链", "brokenlink": "坏链", "sensword": "敏感字", "wih": "敏感信息"}
	out := []string{}
	for _, k := range []string{"darklink", "brokenlink", "sensword", "wih"} {
		if wk[k] {
			out = append(out, labels[k])
		}
	}
	return strings.Join(out, "、")
}

// wihFindingsForSource 对单一来源（爬取页面或 JS 响应体）执行敏感信息检测，返回弱点 Finding。
// URL 记为「来源#规则名」：同源不同规则各自成行、重扫同键仅刷新（与敏感字 URL#命中词同构）。
func wihFindingsForSource(st wih.Settings, source, body string) []weakness.Finding {
	out := []weakness.Finding{}
	for _, h := range wih.ScanBody(st.Rules, body) {
		if st.Excluded(h, source) {
			continue
		}
		out = append(out, weakness.Finding{
			Type:     "wih",
			URL:      source + "#" + h.Name,
			Anchor:   "[WIH] " + h.Name,
			Severity: h.Severity,
			Detail:   fmt.Sprintf("在 %s 中发现敏感信息：%s（命中内容已截断保存）", source, h.Name),
			Evidence: h.Match,
		})
	}
	return out
}

// CurrentWeaknessSettings 暴露给 API 层读取（原始配置，不含订阅合并词表）
func (e *Engine) CurrentWeaknessSettings() weakness.Settings { return e.rawWeaknessSettings() }

// SetWeaknessSettings 保存并即时生效（API 层调用）。
// 暗链词库已并入统一手动词库（界面共用一个框）：dark_keywords 遗留字段强制与手动词库
// 同步并随保存覆盖。旧"入参为空保留历史暗链词"逻辑退役——该逻辑曾使出厂遗留词永久
// 滞留且界面无法删除（脏数据已在库侧清理）
func (e *Engine) SetWeaknessSettings(st weakness.Settings) error {
	st.NormalizeLimits() // 限额归一（负值→0 无上限）
	st.DarkKeywords = st.SensitiveWords
	data, _ := json.Marshal(st)
	return e.store.SetSetting(weaknessSettingsKey, string(data))
}

var _ = ua.Get // 保持 ua 引用（报文兜底在调用方）

// phaseSummary 任务阶段摘要（日志用）
func phaseSummary(task *model.ScanTask) string {
	if strings.TrimSpace(task.Phases) == "" {
		return "兼容模式"
	}
	return strings.ReplaceAll(task.Phases, ",", "+")
}

// runAliveCheck Web 资产存活检测：逐站点探测可达性与状态码。
// 复核后仍不可达的 Web 资产自动退库（DeleteWebCascade 级联其 URL 与指纹），状态翻转记变化。
// 判定口径：全局代理优先；代理网络失败或返回网关类错误页（502/503/504，代理不稳定特征）
// 时直连复核，双通道均不可达才判不存活——避免代理抖动误删资产。
func (e *Engine) runAliveCheck(task *model.ScanTask) {
	webs := e.store.WebsOfProject(task.ProjectID)
	doer := newDoer(maxInt(task.TimeoutSec, 5), "")
	direct := newDirectDoer(maxInt(task.TimeoutSec, 5))
	up, down, removed := 0, 0, 0
	for i := range webs {
		w := &webs[i]
		select {
		case <-runCancel(e, task.ID):
			return
		default:
		}
		resp, err := doer.Do(w.URL)
		if err == nil && resp != nil && weakness.GatewayStatus(resp.StatusCode) {
			// 网关类错误页视同代理不稳定：直连复核后再判定
			resp, err = direct.Do(w.URL)
		}
		if err != nil || resp == nil || weakness.GatewayStatus(resp.StatusCode) {
			// 复核仍不可达：判定不存活，自动退库（含其 URL 与指纹）
			down++
			detail := "存活检测：不可达，自动退库"
			if _, derr := e.store.DeleteWebCascade(task.ProjectID, w.ID); derr != nil {
				detail = "存活检测：不可达（退库失败: " + derr.Error() + "）"
			} else {
				removed++
			}
			e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "web", Asset: w.URL, Change: "remove", Detail: detail})
			continue
		}
		up++
		e.store.AddChange(model.AssetChange{ProjectID: task.ProjectID, TaskID: task.ID, AssetType: "web", Asset: w.URL, Change: "add", Detail: fmt.Sprintf("存活检测：HTTP %d", resp.StatusCode)})
	}
	if removed > 0 {
		events.Publish("assets")
	}
	e.store.LogTask(task.ID, "info", fmt.Sprintf("Web 存活检测完成：%d 个站点，存活 %d，不可达 %d（已自动退库 %d）", len(webs), up, down, removed))
}

// hostOfLink 提取 URL 的主机名（小写；解析失败返回原串）
func hostOfLink(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(u))
	}
	return strings.ToLower(p.Hostname())
}

// lastPathSeg URL 路径最后一段（文件名展示用）
func lastPathSeg(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	segs := strings.Split(p.Path, "/")
	if n := len(segs); n > 0 && segs[n-1] != "" {
		return segs[n-1]
	}
	return p.Host
}

// safeDocTarget 文档下载目标校验：仅 http/https。与扫描目标同 host 的文档（已由
// 调用方同站过滤保证）即用户显式授权目标本身，放行（含环回/内网目标——弱点扫描
// 本就面向用户授权的内网站点）；非同站目标仅剩域名形态的白名单外的兜底拒绝
//（localhost/.internal/.local 等保留域名），防页面注入异常主机名
func safeDocTarget(u string) bool {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
		return false
	}
	host := strings.ToLower(p.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return false
	}
	return true
}

// piiEvidence 文档个人信息命中的脱敏证据行（每类至多 3 个样本，标注总数）
func piiEvidence(pr weakness.PIIResult) string {
	var parts []string
	if len(pr.Phone) > 0 {
		ms := make([]string, 0, 3)
		for _, v := range pr.Phone {
			if len(ms) >= 3 {
				break
			}
			ms = append(ms, weakness.MaskPII("phone", v))
		}
		parts = append(parts, fmt.Sprintf("手机号 %d（%s…）", len(pr.Phone), strings.Join(ms, "、")))
	}
	if len(pr.IDCard) > 0 {
		ms := make([]string, 0, 3)
		for _, v := range pr.IDCard {
			if len(ms) >= 3 {
				break
			}
			ms = append(ms, weakness.MaskPII("idcard", v))
		}
		parts = append(parts, fmt.Sprintf("身份证 %d（%s…）", len(pr.IDCard), strings.Join(ms, "、")))
	}
	if len(pr.Email) > 0 {
		ms := make([]string, 0, 3)
		for _, v := range pr.Email {
			if len(ms) >= 3 {
				break
			}
			ms = append(ms, weakness.MaskPII("email", v))
		}
		parts = append(parts, fmt.Sprintf("邮箱 %d（%s…）", len(pr.Email), strings.Join(ms, "、")))
	}
	return strings.Join(parts, "；")
}
