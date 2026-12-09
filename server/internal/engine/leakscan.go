// 泄露检测任务阶段：代码/文档泄露（0.zone query_type=code）与网盘泄露（盘他聚合搜索）。
// 作为扫描任务的可勾选阶段执行——以任务目标为检索词（公司名→关联公司/关键词检索；
// 域名→根域名检索），结果入库为弱点（type=codeleak/panleak，TaskID=任务 ID），
// 复用手动入库（router leakImport/panImport）的同一套字段映射构造器。
package engine

import (
	"encoding/json"
	"fmt"
	"strings"

	"cysec/internal/events"
	"cysec/internal/mapper"
	"cysec/internal/model"
)

// 检索词推导上限：保护 0.zone 每日配额与任务时长（超出的目标记日志跳过）
const (
	leakMaxOrgs    = 3
	leakMaxDomains = 5
	// leakPanResolveCap 单任务解析真实网盘地址上限（每条消耗盘他站内积分）
	leakPanResolveCap = 30
)

// rawOrgsDomains 原样检索词（公司名/域名分组）：任务传入的词直接使用（不做根域名归一），
// 仅去空/去重并保留上限（公司名 ≤3、域名 ≤5），返回 (公司名, 域名, 是否截断)
func rawOrgsDomains(orgs, domains []string) ([]string, []string, bool) {
	trimmed := false
	take := func(in []string, max int) []string {
		seen := map[string]bool{}
		clean := []string{}
		for _, s := range in {
			s = strings.TrimSpace(s)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			clean = append(clean, s)
		}
		if len(clean) > max {
			trimmed = true
			return clean[:max]
		}
		return clean
	}
	return take(orgs, leakMaxOrgs), take(domains, leakMaxDomains), trimmed
}

// rawKeywords 原样检索词（合并）：网盘阶段公司名与域名共用同一关键词集合
func rawKeywords(orgs, domains []string) ([]string, bool) {
	orgs, domains, trimmed := rawOrgsDomains(orgs, domains)
	return append(orgs, domains...), trimmed
}

// CodeLeakToWeakness 代码/文档泄露 → 弱点（手动入库与任务阶段共用映射）
func CodeLeakToWeakness(projectID, taskID int64, it mapper.CodeLeak) model.Weakness {
	return model.Weakness{
		ProjectID: projectID, TaskID: taskID, Type: "codeleak",
		WebURL:    it.Source, // 来源站点（github.com 等）作为去重域
		PageURL:   it.URL,
		PageTitle: it.Name,
		URL:       it.URL,
		Anchor:    it.Tags, // 标签（配置文件/密码/Github…）
		Detail:    fmt.Sprintf("%s（%s%s，风险分 %d）", it.Name, it.Source, leakSuffix(it.FileExtension), it.Score),
		Severity:  LeakSeverity(it.Score), // 按 0.zone 风险分粗分
		Evidence:  it.CodeDetail,          // 检索侧已截断至 1000 字符
		Context:   leakContext(it),
	}
}

// PanToWeakness 网盘资源 → 弱点（手动入库与任务阶段共用映射）
func PanToWeakness(projectID, taskID int64, it mapper.PanResource) model.Weakness {
	netdisk := it.Netdisk
	if netdisk == "" {
		netdisk = "未知网盘"
	}
	// 真实网盘地址优先（配置盘他账号后入库时解析）；未解析时保底盘他详情页
	link := strings.TrimSpace(it.RealURL)
	if link == "" {
		link = it.DetailURL
	}
	return model.Weakness{
		ProjectID: projectID, TaskID: taskID, Type: "panleak",
		WebURL:    netdisk,      // 网盘名作为去重域
		PageURL:   it.DetailURL, // 溯源：盘他详情页
		PageTitle: it.Title,
		URL:       link, // URL 列展示真实网盘分享地址
		Anchor:    it.Category,
		Detail:    fmt.Sprintf("%s（%s，%s，分享于 %s）", it.Title, netdisk, it.SizeHuman, it.ShareTime),
		Severity:  "low", // 网盘公开分享无风险分：默认低危，人工研判后标记
		Evidence:  strings.Join(it.FileList, "\n"),
		Context:   panContext(it),
	}
}

func leakSuffix(ext string) string {
	if ext == "" {
		return ""
	}
	return "，后缀 " + ext
}

// LeakSeverity 0.zone 风险分（0-100）→ 弱点严重级粗分
func LeakSeverity(score int) string {
	switch {
	case score >= 80:
		return "high"
	case score >= 40:
		return "medium"
	}
	return "low"
}

// leakContext 代码/文档泄露详情扩展信息（检索元数据与原文解析出的关联情报）
func leakContext(it mapper.CodeLeak) string {
	b, _ := json.Marshal(map[string]any{
		"keyword": it.Keyword, "sha": it.SHA, "path": it.Path,
		"timestamp": it.Timestamp, "timestamp_update": it.TimestampUpdate,
		"detail_parsing": it.DetailParsing, "repository": it.Repository, "owner": it.Owner,
	})
	return string(b)
}

// panContext 网盘资源元数据（提串码/原始大小/分享时间/完整文件列表/是否文件夹）
func panContext(it mapper.PanResource) string {
	b, _ := json.Marshal(map[string]any{
		"password": it.Password, "size_bytes": it.SizeBytes, "share_time": it.ShareTime,
		"is_folder": it.IsFolder, "file_list": it.FileList,
		"detail_url": it.DetailURL, "real_url": it.RealURL,
	})
	return string(b)
}

// runCodeLeakPhase 代码/文档泄露检测阶段：检索词原样取任务传入的公司名与域名，
// 0.zone 查询参数由代码内部按顺序拼接——公司名→related_company==、域名→detail_parsing.domain_list==
func (e *Engine) runCodeLeakPhase(task *model.ScanTask, orgs, domains []string) {
	cfg := mapper.Current()
	if strings.TrimSpace(cfg.ZeroZoneKeyID) == "" {
		e.store.LogTask(task.ID, "info", "代码/文档泄露阶段：0.zone Key ID 未配置（系统设置→空间测绘→0.zone），跳过")
		return
	}
	orgs, domains, trimmed := rawOrgsDomains(orgs, domains)
	if len(orgs) == 0 && len(domains) == 0 {
		e.store.LogTask(task.ID, "info", "代码/文档泄露阶段：任务目标不含公司名或域名，无可推导检索词，跳过")
		return
	}
	if trimmed {
		e.store.LogTask(task.ID, "info", "代码/文档泄露阶段：目标较多，仅取前 3 个公司名与前 5 个域名执行检索（保护 0.zone 每日配额）")
	}
	size := cfg.Size
	if size <= 0 || size > 100 {
		size = 100
	}
	maxPages := cfg.ZeroZoneCodePages
	if maxPages <= 0 {
		maxPages = 10 // 与 Configure 归一同口径（直构 Config 的测试/调用方兜底）
	}
	if maxPages > 50 {
		maxPages = 50
	}
	total, added := 0, 0
	// importBatch 单检索词翻页抓取：每页一次 0.zone 调用（消耗一份每日配额），每页取回
	// 即入库（UpsertWeaknessBatch 幂等，翻页重试不重复）；取够 total 或到达 maxPages 上限
	// 收尾——默认 10 页/词（1000 条），大机构全量拉取被截断并记日志，保护配额
	importBatch := func(expr, label string) {
		if runCanceled(e, task.ID) {
			return
		}
		got, grand, newN := 0, -1, 0
		for page := 1; page <= maxPages; page++ {
			if runCanceled(e, task.ID) {
				return
			}
			items, tot, err := mapper.QueryCodeLeaks(cfg, expr, size, page)
			if err != nil {
				e.store.LogTask(task.ID, "warn", fmt.Sprintf("代码/文档泄露阶段：%s 第 %d 页检索失败：%s", label, page, err))
				return
			}
			if page == 1 {
				grand = tot
				if len(items) == 0 {
					e.store.LogTask(task.ID, "info", fmt.Sprintf("代码/文档泄露阶段：%s 命中 0 条", label))
					return
				}
			}
			if len(items) == 0 {
				break // 翻到末页（total 容错为 0 时按空页收尾）
			}
			ws := make([]model.Weakness, 0, len(items))
			for _, it := range items {
				ws = append(ws, CodeLeakToWeakness(task.ProjectID, task.ID, it))
			}
			newFlags, _, err := e.store.UpsertWeaknessBatch(ws)
			if err != nil {
				e.store.LogTask(task.ID, "warn", "代码/文档泄露阶段：入库失败："+err.Error())
				return
			}
			n := 0
			for _, f := range newFlags {
				if f {
					n++
				}
			}
			got += len(items)
			newN += n
			events.Publish("weaknesses")
			if grand > 0 && got >= grand {
				break // 已覆盖全部命中
			}
		}
		total += got
		added += newN
		note := ""
		if grand > got {
			note = fmt.Sprintf("（总命中 %d 条，翻页上限 %d 页已截断，可在界面检索页手动翻页入库）", grand, maxPages)
		}
		e.store.LogTask(task.ID, "info", fmt.Sprintf("代码/文档泄露阶段：%s 命中 %d 条（新增 %d）已入库%s", label, got, newN, note))
	}
	for _, org := range orgs {
		// 0.zone 值统一双引号包裹（公司名先剔除引号防语法注入；== 为包含匹配）
		importBatch(fmt.Sprintf(`related_company=="%s"`, strings.NewReplacer(`"`, "", `'`, "").Replace(org)), "公司「"+org+"」")
		if runCanceled(e, task.ID) {
			break
		}
	}
	for _, d := range domains {
		importBatch(fmt.Sprintf("detail_parsing.domain_list==%s", d), "域名 "+d)
		if runCanceled(e, task.ID) {
			break
		}
	}
	e.store.InvalidateStats(task.ProjectID)
	e.store.LogTask(task.ID, "info", fmt.Sprintf("代码/文档泄露检测阶段：共命中 %d 条，新增入库 %d 条", total, added))
}

// runPanLeakPhase 网盘泄露检测阶段：公司名/域名根作为关键词检索盘他聚合的公开分享
func (e *Engine) runPanLeakPhase(task *model.ScanTask, orgs, domains []string) {
	// 网盘检索：任务传入的公司名/域名原样作为关键词（不做根域名归一）
	kws, trimmed := rawKeywords(orgs, domains)
	if len(kws) == 0 {
		e.store.LogTask(task.ID, "info", "网盘泄露检测阶段：任务目标不含公司名或域名，无可推导检索词，跳过")
		return
	}
	if trimmed {
		e.store.LogTask(task.ID, "info", "网盘泄露检测阶段：目标较多，仅取前 3 个公司名与前 5 个域名执行检索")
	}
	total, added := 0, 0
	cfg := mapper.Current()
	canResolve := strings.TrimSpace(cfg.PanAuth) != ""
	resolved := 0
	for _, kw := range kws {
		if runCanceled(e, task.ID) {
			break
		}
		items, _, _, _, err := mapper.PanSearch(mapper.PanSearchParams{Keyword: kw})
		if err != nil {
			e.store.LogTask(task.ID, "warn", fmt.Sprintf("网盘泄露检测阶段：关键词「%s」检索失败：%s", kw, err))
			continue
		}
		if len(items) == 0 {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("网盘泄露检测阶段：关键词「%s」命中 0 条", kw))
			continue
		}
		// 配置盘他账号时解析真实网盘地址（上限保护站内积分；单条失败保底详情页）
		if canResolve {
			for i := range items {
				if resolved >= leakPanResolveCap {
					break
				}
				if real, ok2, err := mapper.ResolvePanRealURLCached(cfg, items[i].DetailURL); ok2 {
					items[i].RealURL = real
					resolved++
				} else if err != nil {
					e.store.LogTask(task.ID, "warn", fmt.Sprintf("网盘泄露检测阶段：真实地址解析失败（%s）：%s", items[i].DetailURL, err))
				}
			}
		}
		ws := make([]model.Weakness, 0, len(items))
		for _, it := range items {
			ws = append(ws, PanToWeakness(task.ProjectID, task.ID, it))
		}
		newFlags, _, err := e.store.UpsertWeaknessBatch(ws)
		if err != nil {
			e.store.LogTask(task.ID, "warn", "网盘泄露检测阶段：入库失败："+err.Error())
			continue
		}
		n := 0
		for _, f := range newFlags {
			if f {
				n++
			}
		}
		total += len(items)
		added += n
		e.store.LogTask(task.ID, "info", fmt.Sprintf("网盘泄露检测阶段：关键词「%s」命中 %d 条（新增 %d）已入库", kw, len(items), n))
		events.Publish("weaknesses")
	}
	e.store.InvalidateStats(task.ProjectID)
	e.store.LogTask(task.ID, "info", fmt.Sprintf("网盘泄露检测阶段：共命中 %d 条，新增入库 %d 条（真实地址解析 %d 条）", total, added, resolved))
}

// runDigitalPhase 移动资产发现阶段：按公司名检索 0.zone app（公众号/小程序/APP），
// 自动入库资产管理（数字资产），与手动录入共用 UpsertDigital 幂等口径
func (e *Engine) runDigitalPhase(task *model.ScanTask, orgs []string) {
	cfg := mapper.Current()
	if strings.TrimSpace(cfg.ZeroZoneKeyID) == "" {
		e.store.LogTask(task.ID, "info", "移动资产发现阶段：0.zone Key ID 未配置（系统设置→空间测绘→0.zone），跳过")
		return
	}
	if len(orgs) == 0 {
		e.store.LogTask(task.ID, "info", "移动资产发现阶段：任务目标不含公司名，跳过")
		return
	}
	if len(orgs) > leakMaxOrgs {
		orgs = orgs[:leakMaxOrgs]
		e.store.LogTask(task.ID, "info", fmt.Sprintf("移动资产发现阶段：公司名较多，仅取前 %d 个执行检索", leakMaxOrgs))
	}
	size := cfg.Size
	if size <= 0 || size > 100 {
		size = 100
	}
	total, added := 0, 0
	icpSkip, icpDropped := 0, []string{}
	// ICP 备案强匹配：0.zone company== 检索是包含式关联——附属机构（上海交通大学医学院
	// 附属XX医院）与上级单位（上海交通大学）的移动资产会一并返回；入库前按主体单位与
	// 任务公司名比对（默认强匹配全等，系统设置可开宽松包含），不一致/无主体丢弃不入库
	for _, org := range orgs {
		if runCanceled(e, task.ID) {
			break
		}
		// 0.zone app 模块不支持 related_company，公司维度用 company 字段（双引号包裹防注入）
		expr := fmt.Sprintf(`company=="%s"`, sanitizeLeakOrg(org))
		items, tot, err := mapper.QueryAppAssets(cfg, expr, size)
		if err != nil {
			e.store.LogTask(task.ID, "warn", fmt.Sprintf("移动资产发现阶段：公司「%s」检索失败：%s", org, err))
			continue
		}
		if len(items) == 0 {
			e.store.LogTask(task.ID, "info", fmt.Sprintf("移动资产发现阶段：公司「%s」命中 0 条（调试 expr=%s total=%d pagesize=%d）", org, expr, tot, size))
			continue
		}
		// ICP 备案校验停用时移动资产不校验直接入库
		if !cfg.IcpCheckDisable {
			for i := len(items) - 1; i >= 0; i-- {
				if mapper.ICPMatchCompany(items[i].Owner, orgs, cfg.IcpLooseMatch) {
					continue
				}
				if len(icpDropped) < 5 {
					owner := items[i].Owner
					if strings.TrimSpace(owner) == "" {
						owner = "无主体单位"
					}
					icpDropped = append(icpDropped, items[i].Kind+"「"+items[i].Name+"」主体:"+owner)
				}
				icpSkip++
				items = append(items[:i], items[i+1:]...)
			}
		}
		n := 0
		for i := range items {
			items[i].ProjectID = task.ProjectID
			id, isNew, err := e.store.UpsertDigital(items[i])
			if err != nil {
				e.store.LogTask(task.ID, "warn", "移动资产入库失败："+err.Error())
				continue
			}
			_ = id
			if isNew {
				n++
				added++
			}
		}
		total += len(items)
		e.store.LogTask(task.ID, "info", fmt.Sprintf("移动资产发现阶段：公司「%s」发现 %d 条（新增 %d）已入库", org, len(items), n))
	}
	if added > 0 {
		events.Publish("assets")
	}
	e.store.InvalidateStats(task.ProjectID)
	note := ""
	if icpSkip > 0 {
		note = fmt.Sprintf("；ICP 强匹配拦截 %d 条主体不符资产（示例：%s）", icpSkip, strings.Join(icpDropped, "；"))
	}
	e.store.LogTask(task.ID, "info", fmt.Sprintf("移动资产发现阶段：共发现 %d 条，新增入库 %d 条%s", total, added, note))
}

// sanitizeLeakOrg 剔除公司名中的引号/反斜杠（防 0.zone 查询语法注入）
func sanitizeLeakOrg(org string) string {
	return strings.NewReplacer(`"`, "", `'`, "").Replace(strings.TrimSpace(org))
}
