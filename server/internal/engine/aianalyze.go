package engine

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"cysec/internal/ai"
	"cysec/internal/store"
)

// 实时 AI 研判：新增漏洞入库即异步研判（替代原「任务结束后批量研判」）。
// 有界队列 + 多 worker：AI 调用慢（数秒到数十秒），不阻塞扫描流水线；
// 每次研判即时读取 ai_config 设置，配置改动无需重启；等级过滤在出队时判断。
// 扫描期自动研判有单任务上限（防大扫描数万条弱点灌满队列导致后续任务全部丢弃），
// 超出部分不自动研判，可事后点"AI 全部研判"补扫。

const (
	aiAnalyzeWorkers  = 4  // 并发研判 worker（AI API 通常可承受 4 并发）
	aiAnalyzeQueueCap = 8192 // 队列容量（大扫描瞬时入队缓冲）
	aiAutoPerTaskCap  = 200  // 单任务扫描期自动研判上限（超出不自动入队）
)

// aiAnalyzeJob 实时研判任务（kind=vuln 漏洞 / weakness 弱点，携带研判上下文）
type aiAnalyzeJob struct {
	id   int64
	ctx  ai.VulnContext
	kind string
}

// aiPendingN 全局待研判计数（入队 +1、研判完成 -1）：界面"AI 全部研判"按钮旁的
// 转圈指示以此判定研判是否仍在进行（含扫描期自动研判），清零即全部完成
var aiPendingN int64

// aiAutoCounts 扫描期自动研判计数（按任务ID分桶；手动"全部研判"不受此限制）
var aiAutoCounts sync.Map // taskID int64 -> *int64

// drain 状态：按项目分桶的进行中标记
var aiDrainMu sync.Mutex
var aiWeakDrain = map[string]bool{} // key: "<pid>|<typ>"，同项目弱点/泄露分类可并行 drain
var aiVulnDrain = map[int64]bool{}

// aiQueueFullLast 队列满日志限流（每分钟最多记一条，避免数万条刷屏）
var aiQueueFullLast int64

// AIPendingCount 当前待研判任务数（含处理中）
func AIPendingCount() int64 { return atomic.LoadInt64(&aiPendingN) }

// ResetAIAutoCount 任务开始时清零该任务的自动研判计数
func ResetAIAutoCount(taskID int64) {
	atomic.StoreInt64(aiAutoCountOf(taskID), 0)
}

// aiAutoCountOf 获取或创建任务的自动研判计数器
func aiAutoCountOf(taskID int64) *int64 {
	if v, ok := aiAutoCounts.Load(taskID); ok {
		return v.(*int64)
	}
	var n int64
	v, _ := aiAutoCounts.LoadOrStore(taskID, &n)
	return v.(*int64)
}

// AIAutoQuotaLeft 该任务剩余自动研判配额（扫描期自动入队前检查）
func AIAutoQuotaLeft(taskID int64) bool {
	return atomic.LoadInt64(aiAutoCountOf(taskID)) < aiAutoPerTaskCap
}

// startAIAnalyze 启动实时研判 worker
func (e *Engine) startAIAnalyze() {
	e.aiQueue = make(chan aiAnalyzeJob, aiAnalyzeQueueCap)
	for i := 0; i < aiAnalyzeWorkers; i++ {
		go func() {
			for j := range e.aiQueue {
				e.runAIAnalyze(j)
				atomic.AddInt64(&aiPendingN, -1)
			}
		}()
	}
}

// logQueueFull 队列满日志（限流：每分钟最多一条）
func logQueueFull(kind, id string) {
	now := time.Now().Unix()
	if atomic.LoadInt64(&aiQueueFullLast)+60 > now {
		return // 60 秒内已记过，跳过
	}
	atomic.StoreInt64(&aiQueueFullLast, now)
	log.Printf("[AI] 研判队列已满（%d），近期部分%s跳过自动研判（可稍后点「AI 全部研判」补扫）", aiAnalyzeQueueCap, kind)
}

// SubmitAIAnalyze 提交新增漏洞的实时研判（队列满时丢弃，限流记日志）
func (e *Engine) SubmitAIAnalyze(id int64, ctx ai.VulnContext) {
	e.submitAI(id, ctx, "vuln", 0)
}

// SubmitAIAnalyzeAuto 提交新增漏洞的实时研判（扫描期自动路径，受单任务配额限制）
func (e *Engine) SubmitAIAnalyzeAuto(id int64, ctx ai.VulnContext, taskID int64) {
	e.submitAI(id, ctx, "vuln", taskID)
}

// SubmitWeaknessAIAnalyze 提交弱点的实时研判（标记写回弱点表）
func (e *Engine) SubmitWeaknessAIAnalyze(id int64, ctx ai.VulnContext) {
	e.submitAI(id, ctx, "weakness", 0)
}

// SubmitWeaknessAIAnalyzeAuto 提交弱点的实时研判（扫描期自动路径，受单任务配额限制）
func (e *Engine) SubmitWeaknessAIAnalyzeAuto(id int64, ctx ai.VulnContext, taskID int64) {
	e.submitAI(id, ctx, "weakness", taskID)
}

// submitAI 统一入队：taskID>0 为扫描期自动路径（检查单任务配额），0 为手动路径（不受限）
func (e *Engine) submitAI(id int64, ctx ai.VulnContext, kind string, taskID int64) {
	if e.aiQueue == nil || id <= 0 {
		return
	}
	if taskID > 0 {
		if !AIAutoQuotaLeft(taskID) {
			return // 该任务自动研判配额用尽，静默跳过
		}
		atomic.AddInt64(aiAutoCountOf(taskID), 1)
	}
	j := aiAnalyzeJob{id: id, ctx: ctx, kind: kind}
	select {
	case e.aiQueue <- j:
		atomic.AddInt64(&aiPendingN, 1)
	default:
		if taskID > 0 {
			atomic.AddInt64(aiAutoCountOf(taskID), -1) // 回退配额
		}
		logQueueFull(kind, ctx.VulnID)
	}
}

func (e *Engine) runAIAnalyze(j aiAnalyzeJob) {
	cfg := e.aiCfg()
	if !cfg.Enabled || !cfg.AutoAnalyze {
		return
	}
	if !ai.ShouldAutoAnalyze(cfg, j.ctx.Severity) {
		return
	}
	verdict, err := ai.Analyze(cfg, j.ctx)
	if err != nil {
		log.Printf("[AI] 研判 %s 失败: %v", j.ctx.VulnID, err)
		return
	}
	if j.kind == "weakness" {
		if err := e.store.SetWeaknessMark(j.id, verdict.Mark); err == nil {
			e.store.SetWeaknessAI(j.id, verdict.Mark, verdict.Confidence, verdict.Reasoning)
			log.Printf("[AI] 弱点研判 %s: %s（%s）%s", j.ctx.VulnID, verdict.Mark, verdict.Confidence, verdict.Reasoning)
		}
		return
	}
	if err := e.store.SetVulnMark(j.id, verdict.Mark); err == nil {
		e.store.SetVulnAI(j.id, verdict.Mark, verdict.Confidence, verdict.Reasoning)
		log.Printf("[AI] 研判 %s: %s（%s）%s", j.ctx.VulnID, verdict.Mark, verdict.Confidence, verdict.Reasoning)
	}
}

// ---------- 全量研判 drain：自动分批入队直至未标记记录全部完成 ----------
// 「AI 全部研判」不再单批 500 条了事：启动后台 drain 循环，持续取未标记记录入队
//（等队列消化后再取下一批），直至全部研判完成。去重集防止在途记录重复入队；
// 低于研判等级的记录在入队侧直接跳过（worker 出队时也会过滤，不产生死循环）。

// AI 全局停止开关：新启动 drain 时清零；服务重启自然终止
var aiDrainStop int32

// aiDrainActiveN 活跃 drain 数（/system/ai/queue 的 draining 字段，前端转圈依据）
var aiDrainActiveN int32

// StopAIDrainAll 停止全部进行中的全量研判
func StopAIDrainAll() { atomic.StoreInt32(&aiDrainStop, 1) }

// AIDraining 是否有全量研判正在进行
func AIDraining() bool { return atomic.LoadInt32(&aiDrainActiveN) > 0 }

// aiCfg 读取当前 AI 配置（runAIAnalyze 与 drain 共用）
func (e *Engine) aiCfg() ai.Config {
	cfg := ai.DefaultConfig()
	if saved, _ := e.store.GetSetting("ai_config"); saved != "" {
		json.Unmarshal([]byte(saved), &cfg)
	}
	return cfg
}

// aiShouldAuto 配置开关与等级过滤（drain 入队侧预过滤，防止低等级记录滞留
// 未标记清单导致 fetch 窗口卡死）
func aiShouldAuto(cfg ai.Config, severity string) bool {
	return cfg.Enabled && cfg.AutoAnalyze && ai.ShouldAutoAnalyze(cfg, severity)
}

// drainEnqueue 阻塞入队（队列满时等待消化，最多 90 秒；超时放弃本轮 drain）
func (e *Engine) drainEnqueue(j aiAnalyzeJob) bool {
	select {
	case e.aiQueue <- j:
		atomic.AddInt64(&aiPendingN, 1)
		return true
	case <-time.After(90 * time.Second):
		return false
	}
}

// DrainWeaknessAIAll 全量研判：typ 空 = 弱点管理四类（按类型逐表顺序 drain）；
// codeleak/panleak = 泄露页按类型。返回 (是否启动, 未标记总数)。
// 同项目同分类已在进行中时返回 (false, total)。
func (e *Engine) DrainWeaknessAIAll(pid int64, typ string) (bool, int) {
	if e.aiQueue == nil {
		return false, 0
	}
	if typ != "" && typ != "codeleak" && typ != "panleak" {
		return false, 0 // 仅支持弱点全部与两类泄露
	}
	cfg := e.aiCfg()
	if !cfg.Enabled || !cfg.AutoAnalyze {
		return false, 0
	}
	types := []string{typ}
	if typ == "" {
		types = store.WeaknessUITypes
	}
	total := 0
	for _, t := range types {
		total += e.store.WeaknessUnmarkedCount(pid, t)
	}
	key := fmt.Sprintf("%d|%s", pid, typ)
	aiDrainMu.Lock()
	if aiWeakDrain[key] {
		aiDrainMu.Unlock()
		return false, total // 同项目同分类已在进行中
	}
	aiWeakDrain[key] = true
	aiDrainMu.Unlock()
	atomic.StoreInt32(&aiDrainStop, 0) // 新启动清除历史停止标记
	atomic.AddInt32(&aiDrainActiveN, 1)
	go func() {
		defer func() {
			aiDrainMu.Lock()
			delete(aiWeakDrain, key)
			aiDrainMu.Unlock()
			atomic.AddInt32(&aiDrainActiveN, -1)
			log.Printf("[AI] 全量研判完成 project=%d type=%q", pid, typ)
		}()
		enqueued := map[int64]bool{}
		// 弱点按类型分表：逐表顺序 drain（游标仅在该类型分表内递进；
		// 跨表 ID 无序，全局游标会漏掉低分段类型）
		for _, t := range types {
			if atomic.LoadInt32(&aiDrainStop) == 1 {
				return
			}
			e.drainWeaknessType(pid, t, enqueued)
		}
	}()
	return true, total
}

// drainWeaknessType 单类型全量研判（游标在该类型分表内递进；
// 低等级跳过行由游标越过，不会卡死窗口；队列积压时暂歇让自动路径先行）
func (e *Engine) drainWeaknessType(pid int64, typ string, enqueued map[int64]bool) {
	var cursor int64
	for {
		if atomic.LoadInt32(&aiDrainStop) == 1 {
			return
		}
		cfgNow := e.aiCfg()
		if !cfgNow.Enabled || !cfgNow.AutoAnalyze { // 仅查开关（等级过滤在逐行判断）
			return
		}
		rows, err := e.store.UnmarkedWeaknessesAfter(pid, typ, cursor, 500)
		if err != nil {
			return
		}
		if len(rows) == 0 { // 游标走完 = 该类型处理完毕
			return
		}
		cfg := e.aiCfg()
		for _, r := range rows {
			if atomic.LoadInt32(&aiDrainStop) == 1 {
				return
			}
			id := rowI64(r, "id")
			if id <= 0 || enqueued[id] {
				continue
			}
			cursor = id // 游标恒进
			sev := rowStr(r, "severity")
			if !ai.ShouldAutoAnalyze(cfg, sev) {
				continue // 低于研判等级：跳过（游标已越过，不会卡死）
			}
			if !e.drainEnqueue(aiAnalyzeJob{id: id, kind: "weakness", ctx: ai.VulnContext{
				VulnID: typ, Name: rowStr(r, "anchor"), Severity: sev, Description: rowStr(r, "detail"),
				URL: rowStr(r, "url"), Evidence: rowStr(r, "evidence"),
			}}) {
				return // 队列长期未消化，放弃本轮
			}
			enqueued[id] = true
		}
		// 队列积压时缓一缓（<400 再继续取），避免 8192 容量被打满影响自动路径
		for atomic.LoadInt64(&aiPendingN) > 400 {
			if atomic.LoadInt32(&aiDrainStop) == 1 {
				return
			}
			time.Sleep(1 * time.Second)
		}
	}
}

// DrainVulnAIAll 漏洞全量研判（同 DrainWeaknessAIAll 语义）
func (e *Engine) DrainVulnAIAll(pid int64) (bool, int) {
	if e.aiQueue == nil {
		return false, 0
	}
	cfg := e.aiCfg()
	if !cfg.Enabled || !cfg.AutoAnalyze {
		return false, 0
	}
	total, _ := e.store.Count("vulnerabilities", pid, "COALESCE(mark,'')=''", nil)
	aiDrainMu.Lock()
	if aiVulnDrain[pid] {
		aiDrainMu.Unlock()
		return false, total
	}
	aiVulnDrain[pid] = true
	aiDrainMu.Unlock()
	atomic.StoreInt32(&aiDrainStop, 0)
	atomic.AddInt32(&aiDrainActiveN, 1)
	go func() {
		defer func() {
			aiDrainMu.Lock()
			delete(aiVulnDrain, pid)
			aiDrainMu.Unlock()
			atomic.AddInt32(&aiDrainActiveN, -1)
			log.Printf("[AI] 漏洞全量研判完成 project=%d", pid)
		}()
		enqueued := map[int64]bool{}
		var cursor int64 // 游标分页（同弱点 drain：低等级跳过行不卡死窗口）
		for {
			if atomic.LoadInt32(&aiDrainStop) == 1 {
				return
			}
			cfgNow := e.aiCfg()
			if !cfgNow.Enabled || !cfgNow.AutoAnalyze { // 仅查开关（等级过滤在逐行判断）
				return
			}
			rows, err := e.store.QueryPage("vulnerabilities", pid, "COALESCE(mark,'')='' AND id>?", []any{cursor}, "id", 500, 0)
			if err != nil || len(rows) == 0 {
				return
			}
			cfg := e.aiCfg()
			for _, r := range rows {
				if atomic.LoadInt32(&aiDrainStop) == 1 {
					return
				}
				id := rowI64(r, "id")
				if id <= 0 {
					continue
				}
				cursor = id // 游标恒进
				sev := rowStr(r, "severity")
				if !ai.ShouldAutoAnalyze(cfg, sev) {
					continue // 低于研判等级：跳过
				}
				v, err := e.store.GetVulnerability(id)
				if err != nil {
					continue
				}
				if !e.drainEnqueue(aiAnalyzeJob{id: id, kind: "vuln", ctx: ai.VulnContext{
					VulnID: v.VulnID, Name: v.Name, Severity: v.Severity, Description: v.Description,
					URL: v.URL, IP: v.IP, Port: v.Port, Evidence: v.Evidence,
					Request: v.Request, Response: v.Response,
				}}) {
					return
				}
				enqueued[id] = true
			}
			// 队列积压时缓一缓（<400 再继续取），避免 8192 容量被打满影响自动路径
			for atomic.LoadInt64(&aiPendingN) > 400 {
				if atomic.LoadInt32(&aiDrainStop) == 1 {
					return
				}
				time.Sleep(1 * time.Second)
			}
		}
	}()
	return true, total
}

// rowStr / rowI64 map 行字段读取（drain 循环用）
func rowStr(r map[string]any, k string) string {
	if v, ok := r[k]; ok {
		return fmt.Sprint(v)
	}
	return ""
}

func rowI64(r map[string]any, k string) int64 {
	switch v := r[k].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	return 0
}
