package store

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"cysec/internal/model"
)

// ---------- 弱点分表：按类型独立存储 ----------
// 弱点管理四类（darklink/brokenlink/sensword/wih）+ 泄露两类（codeleak/panleak，
// 专属页面管理）各自独立成表：
//   - 页签查询只扫对应小表；并发不同类型任务写不同表，天然无锁冲突
//   - ID 按每类型 1000 万分段保证全局唯一（AI 研判队列/标记/详情按 ID 经分段定位表，
//     API 与前端无需携带类型）

const weaknessBandSize = int64(10_000_000)

// weaknessTypeBand 类型 → ID 段基址（表名 = "weakness_" + 类型）
var weaknessTypeBand = map[string]int64{
	"darklink":   0,
	"brokenlink": 10_000_000,
	"sensword":   20_000_000,
	"wih":        30_000_000,
	"codeleak":   40_000_000,
	"panleak":    50_000_000,
}

// WeaknessUITypes 弱点管理页四类（「全部」口径，不含泄露两类）
var WeaknessUITypes = []string{"darklink", "brokenlink", "sensword", "wih"}

// weaknessTableOf 类型 → 分表名（白名单外返回空串）
func weaknessTableOf(typ string) string {
	if _, ok := weaknessTypeBand[typ]; ok {
		return "weakness_" + typ
	}
	return ""
}

// weaknessTypeOfID 按 ID 分段反查类型（不在任何段内返回空串）
func weaknessTypeOfID(id int64) string {
	for typ, base := range weaknessTypeBand {
		if id >= base && id < base+weaknessBandSize {
			return typ
		}
	}
	return ""
}

// weaknessTablesDDL 各类型分表的建表+索引语句（两种方言；migrate 阶段执行）。
// MySQL 在 DDL 内指定 AUTO_INCREMENT 段起点；SQLite 由 migrate 播种 sqlite_sequence
func weaknessTablesDDL(dialect Dialect) []string {
	out := []string{}
	for typ := range weaknessTypeBand {
		tbl := "weakness_" + typ
		idx := "idx_" + tbl + "_proj"
		if dialect == DialectMySQL {
			out = append(out, "CREATE TABLE IF NOT EXISTS "+tbl+` (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  task_id BIGINT NOT NULL DEFAULT 0,
  web_url VARCHAR(768) DEFAULT '',
  page_url VARCHAR(768) DEFAULT '',
  page_title VARCHAR(512) DEFAULT '',
  url VARCHAR(768) DEFAULT '',
  anchor VARCHAR(512) DEFAULT '',
  status_code INT DEFAULT 0,
  detail TEXT,
  severity VARCHAR(16) DEFAULT 'low',
  evidence MEDIUMTEXT,
  context MEDIUMTEXT,
  mark VARCHAR(32) DEFAULT '',
  ai_mark VARCHAR(32) DEFAULT '',
  ai_confidence VARCHAR(32) DEFAULT '',
  ai_reasoning TEXT,
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_weak (project_id, web_url(256), url(256))
) ENGINE=InnoDB AUTO_INCREMENT=`+fmt.Sprint(weaknessTypeBand[typ]+1)+` DEFAULT CHARSET=utf8mb4;
CREATE INDEX `+idx+" ON "+tbl+"(project_id, mark);")
		} else {
			out = append(out, "CREATE TABLE IF NOT EXISTS "+tbl+` (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  task_id INTEGER NOT NULL DEFAULT 0,
  web_url TEXT DEFAULT '',
  page_url TEXT DEFAULT '',
  page_title TEXT DEFAULT '',
  url TEXT DEFAULT '',
  anchor TEXT DEFAULT '',
  status_code INTEGER DEFAULT 0,
  detail TEXT DEFAULT '',
  severity TEXT DEFAULT 'low',
  evidence TEXT DEFAULT '',
  context TEXT DEFAULT '',
  mark TEXT DEFAULT '',
  ai_mark TEXT DEFAULT '',
  ai_confidence TEXT DEFAULT '',
  ai_reasoning TEXT DEFAULT '',
  created_at DATETIME NOT NULL,
  UNIQUE(project_id, web_url, url)
);
CREATE INDEX IF NOT EXISTS `+idx+" ON "+tbl+"(project_id, mark);")
		}
	}
	return out
}

// seedWeaknessBands SQLite 分段起始值播种：sqlite_sequence 无 DDL 参数，
// 建表后手工写入段基址（下一条插入 ID = seq+1，落在对应分段）
func (s *Store) seedWeaknessBands() {
	if s.dialect != DialectSQLite {
		return
	}
	for typ, base := range weaknessTypeBand {
		if base == 0 {
			continue // darklink 从 1 起，无需播种
		}
		tbl := "weakness_" + typ
		s.execDB(`DELETE FROM sqlite_sequence WHERE name=?`, tbl)
		s.execDB(`INSERT INTO sqlite_sequence(name, seq) VALUES(?, ?)`, tbl, base-1)
	}
}

// weaknessSelectCols 分表列清单（type 由表名注入为常量别名，API/前端口径不变）
func weaknessSelectCols(typ string) string {
	return "id,project_id,task_id,web_url,page_url,page_title,url,anchor,status_code,detail,severity,evidence,context,mark," +
		"COALESCE(ai_mark,'') AS ai_mark,COALESCE(ai_confidence,'') AS ai_confidence,COALESCE(ai_reasoning,'') AS ai_reasoning,created_at,'" + typ + "' AS type"
}

// weaknessBaseWhere 公共过滤（类型过滤由分表路由承担；mark=unmarked 视为未标记）
func weaknessBaseWhere(projectID int64, q, mark string) (string, []any) {
	where, args := "project_id=?", []any{projectID}
	if mark == "unmarked" {
		where += ` AND COALESCE(mark,'')=''`
	} else if mark != "" {
		where += ` AND mark=?`
		args = append(args, mark)
	}
	if q != "" {
		// 检索覆盖：来源站点/URL/锚文本/详情/证据 + 所属页面与页面标题
		where += ` AND (web_url LIKE ? OR url LIKE ? OR anchor LIKE ? OR detail LIKE ? OR evidence LIKE ? OR page_url LIKE ? OR page_title LIKE ?)`
		for i := 0; i < 7; i++ {
			args = append(args, "%"+q+"%")
		}
	}
	return where, args
}

// UpsertWeakness 弱点入库（按 项目+站点+类型+链接 去重，重复出现仅刷新时间），返回是否新增
func (s *Store) UpsertWeakness(w model.Weakness) (bool, error) {
	isNew, _, err := s.UpsertWeaknessID(w)
	return isNew, err
}

// UpsertWeaknessID 同 UpsertWeakness，并返回记录 ID（实时 AI 研判入队用）。
// web_url/url 做根斜杠归一（与资产唯一键同口径，防同站两键导致弱点成对重复）
func (s *Store) UpsertWeaknessID(w model.Weakness) (bool, int64, error) {
	w.WebURL = CanonicalURL(w.WebURL)
	w.URL = CanonicalURL(w.URL)
	tbl := weaknessTableOf(w.Type)
	if tbl == "" {
		return false, 0, fmt.Errorf("未知弱点类型: %q", w.Type)
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO `+tbl+`(project_id,task_id,web_url,page_url,page_title,url,anchor,status_code,detail,severity,evidence,context,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		w.ProjectID, w.TaskID, w.WebURL, w.PageURL, w.PageTitle, w.URL, w.Anchor, w.StatusCode, w.Detail, w.Severity, w.Evidence, w.Context, NowLocal())
	if err != nil {
		return false, 0, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		id, _ := res.LastInsertId()
		return true, id, nil
	}
	_, err = s.execDB(`UPDATE `+tbl+` SET anchor=?, status_code=?, detail=?, severity=?, evidence=?, context=?, page_url=?, page_title=?, created_at=?
		WHERE project_id=? AND web_url=? AND url=?`,
		w.Anchor, w.StatusCode, w.Detail, w.Severity, w.Evidence, w.Context, w.PageURL, w.PageTitle, NowLocal(), w.ProjectID, w.WebURL, w.URL)
	var id int64
	s.queryRowDB(`SELECT id FROM `+tbl+` WHERE project_id=? AND web_url=? AND url=?`,
		w.ProjectID, w.WebURL, w.URL).Scan(&id)
	return false, id, err
}

// UpsertWeaknessBatch 批量入库（单事务）：全站扫描一次产生数十条弱点，
// 逐条单事务在 WAL+fsync 下是主要写放大源。返回 (是否新增, id) 与逐条版本等价。
// 并发扫同站时两任务的批量事务可能在唯一索引上死锁/锁等待——整批回滚会一损俱损
// （此前 2468 条暗链静默全丢）：锁类错误先整批重试 3 次，仍失败则降级为逐条
// 自动提交入库（逐条互不牵连），并记录降级日志。
// 分表后同类型写同一张表仍可能冲突（同类型并发任务），防护保持不变。
func (s *Store) UpsertWeaknessBatch(ws []model.Weakness) ([]bool, []int64, error) {
	newFlags, ids, err := s.upsertWeaknessBatchTx(ws)
	for attempt := 0; err != nil && isWeakLockErr(err) && attempt < 3; attempt++ {
		time.Sleep(time.Duration(500*(attempt+1)) * time.Millisecond)
		newFlags, ids, err = s.upsertWeaknessBatchTx(ws)
	}
	if err != nil {
		// 降级：逐条独立入库（互不牵连），尽力保全
		ok, fail := 0, 0
		for i := range ws {
			isNew, id, ferr := s.UpsertWeaknessID(ws[i])
			if ferr != nil {
				fail++
				continue
			}
			newFlags[i], ids[i] = isNew, id
			ok++
		}
		log.Printf("[弱点入库] 批量事务失败，已降级为逐条入库：%d 成功 / %d 失败（原因: %v）", ok, fail, err)
		if ok == 0 && fail > 0 {
			return newFlags, ids, fmt.Errorf("弱点批量入库与逐条降级均失败（%d 条未入库）: %w", fail, err)
		}
		return newFlags, ids, nil
	}
	return newFlags, ids, nil
}

// isWeakLockErr 锁类瞬态错误（死锁/锁等待超时）——可整批重试
func isWeakLockErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "Error 1213") || strings.Contains(s, "Deadlock") ||
		strings.Contains(s, "Error 1205") || strings.Contains(s, "Lock wait timeout")
}

// upsertWeaknessBatchTx 单事务批量 upsert（供重试）；每行按自身类型路由分表
func (s *Store) upsertWeaknessBatchTx(ws []model.Weakness) ([]bool, []int64, error) {
	newFlags := make([]bool, len(ws))
	ids := make([]int64, len(ws))
	if len(ws) == 0 {
		return newFlags, ids, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return newFlags, ids, err
	}
	defer tx.Rollback()
	// 归一在事务外完成（SQLite 单连接池下事务内查询会死锁），键与逐条版本一致
	for i := range ws {
		ws[i].WebURL = CanonicalURL(ws[i].WebURL)
		ws[i].URL = CanonicalURL(ws[i].URL)
	}
	for i, w := range ws {
		tbl := weaknessTableOf(w.Type)
		if tbl == "" {
			continue // 未知类型：跳过该行
		}
		args := []any{w.ProjectID, w.TaskID, w.WebURL, w.PageURL, w.PageTitle, w.URL, w.Anchor, w.StatusCode, w.Detail, w.Severity, w.Evidence, w.Context, NowLocal()}
		var res sql.Result
		var err error
		if s.dialect == DialectMySQL {
			res, err = tx.Exec(`INSERT IGNORE INTO `+tbl+`(project_id,task_id,web_url,page_url,page_title,url,anchor,status_code,detail,severity,evidence,context,created_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, args...)
		} else {
			res, err = tx.Exec(`INSERT OR IGNORE INTO `+tbl+`(project_id,task_id,web_url,page_url,page_title,url,anchor,status_code,detail,severity,evidence,context,created_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, args...)
		}
		if err != nil {
			return newFlags, ids, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			newFlags[i] = true
			ids[i], _ = res.LastInsertId()
			continue
		}
		if _, err := tx.Exec(`UPDATE `+tbl+` SET anchor=?, status_code=?, detail=?, severity=?, evidence=?, context=?, page_url=?, page_title=?, created_at=?
			WHERE project_id=? AND web_url=? AND url=?`,
			w.Anchor, w.StatusCode, w.Detail, w.Severity, w.Evidence, w.Context, w.PageURL, w.PageTitle, NowLocal(), w.ProjectID, w.WebURL, w.URL); err != nil {
			return newFlags, ids, err
		}
		tx.QueryRow(`SELECT id FROM `+tbl+` WHERE project_id=? AND web_url=? AND url=?`,
			w.ProjectID, w.WebURL, w.URL).Scan(&ids[i])
	}
	return newFlags, ids, tx.Commit()
}

// InsertConsoleLogs Console 运行日志批量入库（单事务）。失败时降级为逐条自动提交
// 入库，仍失败的行直写 stderr 留痕（直写绕过 Console 镜像采集器，避免失败重入
// 缓冲形成放大回环）——观测日志自身不能再静默丢失
func (s *Store) InsertConsoleLogs(lines []string) {
	if len(lines) == 0 {
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		s.consoleLogsFallback(lines, err)
		return
	}
	defer tx.Rollback()
	for _, line := range lines {
		if _, err := tx.Exec(`INSERT INTO console_logs(message,created_at) VALUES(?,?)`,
			line, NowLocal()); err != nil {
			s.consoleLogsFallback(lines, err)
			return
		}
	}
	tx.Commit()
}

// consoleLogsFallback Console 批量入库失败的兜底：降级逐条独立入库，仍失败的行
// 直写 stderr（截断到前 20 条样例防刷屏）
func (s *Store) consoleLogsFallback(lines []string, cause error) {
	ok, fail := 0, 0
	samples := []string{}
	for _, l := range lines {
		if _, err := s.execDB(`INSERT INTO console_logs(message,created_at) VALUES(?,?)`,
			l, NowLocal()); err != nil {
			fail++
			if len(samples) < 20 {
				samples = append(samples, l)
			}
			continue
		}
		ok++
	}
	fmt.Fprintf(os.Stderr, "[Console日志] 批量入库失败，已降级逐条：%d/%d 成功（%v）；未入库样例：%s\n",
		ok, len(lines), cause, strings.Join(samples, " ⏎ "))
}

// ListWeaknessesPaged 弱点分页查询（q 匹配 站点/链接/锚文本/详情，type/mark 可选过滤）。
// typ 空 = 弱点管理四类 UNION（暗链/坏链/敏感字/敏感信息，不含泄露两类——泄露由专属页管理）；
// 显式类型走对应分表。
func (s *Store) ListWeaknessesPaged(projectID int64, q, typ, mark string, limit, offset int) ([]map[string]any, int, error) {
	where, args := weaknessBaseWhere(projectID, q, mark)
	var query string
	var fullArgs []any
	if typ != "" && weaknessTableOf(typ) != "" {
		tbl := weaknessTableOf(typ)
		query = "SELECT " + weaknessSelectCols(typ) + " FROM " + tbl + " WHERE " + where
		fullArgs = args
	} else {
		// 「全部」= 四类 UNION ALL（不含泄露两类——泄露由专属页管理）
		branches := make([]string, 0, len(WeaknessUITypes))
		for _, t := range WeaknessUITypes {
			branches = append(branches, "SELECT "+weaknessSelectCols(t)+" FROM weakness_"+t+" WHERE "+where)
		}
		query = "SELECT * FROM (" + strings.Join(branches, " UNION ALL ") + ") t"
		// 每个分支各带一份占位符参数
		fullArgs = []any{}
		for range branches {
			fullArgs = append(fullArgs, args...)
		}
	}
	var total int
	if err := s.queryRowDB(`SELECT COUNT(*) FROM (`+query+`) c`, fullArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.queryDB(query+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, append(fullArgs, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	ms, err := scanMaps(rows)
	return ms, total, err
}

// DeleteWeakness 删除单条
func (s *Store) DeleteWeakness(id int64) error {
	tbl := weaknessTableOf(weaknessTypeOfID(id))
	if tbl == "" {
		return fmt.Errorf("未知弱点 ID: %d", id)
	}
	_, err := s.execDB(`DELETE FROM `+tbl+` WHERE id=?`, id)
	return err
}

// ClearWeaknesses 清空指定项目（typ 为空=弱点管理全部类型，不含 codeleak/panleak——
// 泄露两类由专属页面清空，避免弱点页「全部删除」误删泄露记录）
func (s *Store) ClearWeaknesses(projectID int64, typ string) (int64, error) {
	tables := []string{}
	if typ == "" {
		for _, t := range WeaknessUITypes {
			tables = append(tables, "weakness_"+t)
		}
	} else {
		tbl := weaknessTableOf(typ)
		if tbl == "" {
			return 0, fmt.Errorf("未知弱点类型: %q", typ)
		}
		tables = append(tables, tbl)
	}
	total := int64(0)
	for _, tbl := range tables {
		res, err := s.execDB(`DELETE FROM `+tbl+` WHERE project_id=?`, projectID)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// SetWeaknessMark 标记弱点状态（confirmed=实报 / false_positive=误报 / ”=取消）
func (s *Store) SetWeaknessMark(id int64, mark string) error {
	allowed := map[string]bool{"": true, "confirmed": true, "false_positive": true}
	if !allowed[mark] {
		return fmt.Errorf("无效标记: %s", mark)
	}
	tbl := weaknessTableOf(weaknessTypeOfID(id))
	if tbl == "" {
		return fmt.Errorf("未知弱点 ID: %d", id)
	}
	_, err := s.execDB(`UPDATE `+tbl+` SET mark=? WHERE id=?`, mark, id)
	return err
}

// GetWeakness 弱点详情（含标记/AI 研判结果/引用位置，详情弹窗用）
func (s *Store) GetWeakness(id int64) (*model.Weakness, error) {
	typ := weaknessTypeOfID(id)
	tbl := weaknessTableOf(typ)
	if tbl == "" {
		return nil, fmt.Errorf("未知弱点 ID: %d", id)
	}
	w := &model.Weakness{Type: typ}
	err := s.queryRowDB(`SELECT project_id,web_url,url,anchor,status_code,detail,severity,evidence,page_url,page_title,coalesce(context,''),coalesce(mark,''),coalesce(ai_mark,''),coalesce(ai_confidence,''),coalesce(ai_reasoning,'') FROM `+tbl+` WHERE id=?`, id).
		Scan(&w.ProjectID, &w.WebURL, &w.URL, &w.Anchor, &w.StatusCode, &w.Detail, &w.Severity, &w.Evidence,
			&w.PageURL, &w.PageTitle, &w.Context, &w.Mark, &w.AIMark, &w.AIConfidence, &w.AIReasoning)
	if err != nil {
		return nil, err
	}
	return w, nil
}

// SetWeaknessAI AI 研判结果留存（标记照旧写 mark，AI 明细单独留存供详情页展示）
func (s *Store) SetWeaknessAI(id int64, mark, confidence, reasoning string) error {
	tbl := weaknessTableOf(weaknessTypeOfID(id))
	if tbl == "" {
		return fmt.Errorf("未知弱点 ID: %d", id)
	}
	_, err := s.execDB(`UPDATE `+tbl+` SET ai_mark=?, ai_confidence=?, ai_reasoning=? WHERE id=?`, mark, confidence, reasoning, id)
	return err
}

// UpdateWeaknessURLContext 泄露页真实地址解析回写（pan_resolve_real）
func (s *Store) UpdateWeaknessURLContext(id, projectID int64, url, context string) error {
	tbl := weaknessTableOf(weaknessTypeOfID(id))
	if tbl == "" {
		return fmt.Errorf("未知弱点 ID: %d", id)
	}
	_, err := s.execDB(`UPDATE `+tbl+` SET url=?, context=? WHERE id=? AND project_id=?`, url, context, id, projectID)
	return err
}

// weaknessUnmarkedCount 单类型未标记计数
func (s *Store) weaknessUnmarkedCount(pid int64, typ string) int {
	tbl := weaknessTableOf(typ)
	if tbl == "" {
		return 0
	}
	var n int
	s.queryRowDB(`SELECT COUNT(*) FROM `+tbl+` WHERE project_id=? AND COALESCE(mark,'')=''`, pid).Scan(&n)
	return n
}

// WeaknessUnmarkedCount 未标记弱点计数（typ 空 = 弱点管理四类合计；泄露页按类型）
func (s *Store) WeaknessUnmarkedCount(pid int64, typ string) int {
	if typ != "" {
		return s.weaknessUnmarkedCount(pid, typ)
	}
	n := 0
	for _, t := range WeaknessUITypes {
		n += s.weaknessUnmarkedCount(pid, t)
	}
	return n
}

// UnmarkedWeaknesses 项目内某类型未标记弱点（批量 AI 研判用；typ 必填——
// 全量研判按类型逐表游标推进，跨表 ID 游标无意义）
// UnmarkedWeaknesses 项目内未标记弱点（typ 空 = 弱点管理四类 UNION，创建时间倒序；
// codeleak/panleak = 泄露页按类型全量研判）
func (s *Store) UnmarkedWeaknesses(projectID int64, typ string, limit int) ([]map[string]any, error) {
	if typ != "" {
		tbl := weaknessTableOf(typ)
		if tbl == "" {
			return nil, fmt.Errorf("未知弱点类型: %q", typ)
		}
		return s.QueryPage(tbl, projectID, "COALESCE(mark,'')=''", nil, "id", limit, 0)
	}
	branches := make([]string, 0, len(WeaknessUITypes))
	args := []any{}
	for _, t := range WeaknessUITypes {
		branches = append(branches, "SELECT "+weaknessSelectCols(t)+" FROM weakness_"+t+" WHERE project_id=? AND COALESCE(mark,'')=''")
		args = append(args, projectID)
	}
	q := "SELECT * FROM (" + strings.Join(branches, " UNION ALL ") + ") t ORDER BY created_at DESC, id DESC LIMIT ?"
	rows, err := s.queryDB(q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

// UnmarkedWeaknessesAfter 全量研判游标取数：单类型分表内取 id > afterID 的未标记弱点
//（升序）。游标递进保证低等级跳过行不会占满窗口导致后续可研判记录永远取不到。
// typ 必填——弱点按类型分表后跨表 ID 游标无意义，「全部」由 drain 按类型逐表调用。
func (s *Store) UnmarkedWeaknessesAfter(projectID int64, typ string, afterID int64, limit int) ([]map[string]any, error) {
	tbl := weaknessTableOf(typ)
	if tbl == "" {
		return nil, fmt.Errorf("未知弱点类型: %q", typ)
	}
	return s.QueryPage(tbl, projectID, "COALESCE(mark,'')='' AND id>?", []any{afterID}, "id", limit, 0)
}

// migrateWeaknessSplit 旧单表 weaknesses 按类型分发至分表（ID 加段基址保持全局唯一），
// 完成后删除旧表。幂等：旧表不存在直接返回；旧表缺列（ai_mark 等历史增量列）时
// 按实际存在的列动态迁移，缺失列落分表默认值。启动序位于分表建表与旧列补齐之后。
func (s *Store) migrateWeaknessSplit() {
	if !s.tableExists("weaknesses") {
		return
	}
	// 旧表实际存在的列（老库可能缺 ai_mark/page_url 等增量列）
	legacyCols := map[string]bool{}
	if s.dialect == DialectMySQL {
		if rows, err := s.queryDB(`SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='weaknesses'`); err == nil {
			for rows.Next() {
				var c string
				if rows.Scan(&c) == nil {
					legacyCols[strings.ToLower(c)] = true
				}
			}
			rows.Close()
		}
	} else {
		if rows, err := s.queryDB(`SELECT name FROM pragma_table_info('weaknesses')`); err == nil {
			for rows.Next() {
				var c string
				if rows.Scan(&c) == nil {
					legacyCols[strings.ToLower(c)] = true
				}
			}
			rows.Close()
		}
	}
	insCols := []string{"id", "project_id", "created_at"}
	selExprs := []string{"id+?", "project_id", "created_at"}
	for _, c := range []string{"task_id", "web_url", "page_url", "page_title", "url", "anchor", "status_code", "detail", "severity", "evidence", "context", "mark", "ai_mark", "ai_confidence", "ai_reasoning"} {
		if !legacyCols[c] {
			continue
		}
		insCols = append(insCols, c)
		switch c {
		case "mark", "ai_mark", "ai_confidence", "ai_reasoning":
			selExprs = append(selExprs, "COALESCE("+c+",'')")
		default:
			selExprs = append(selExprs, c)
		}
	}
	insList, selList := strings.Join(insCols, ","), strings.Join(selExprs, ",")
	var legacy int
	s.queryRowDB(`SELECT COUNT(*) FROM weaknesses`).Scan(&legacy)
	moved := 0
	for typ, band := range weaknessTypeBand {
		res, err := s.execDB(`INSERT INTO weakness_`+typ+`(`+insList+`)
			SELECT `+selList+` FROM weaknesses WHERE type=?`, band, typ)
		if err != nil {
			log.Printf("[迁移] 弱点分表 %s 写入失败: %v", typ, err)
			continue
		}
		n, _ := res.RowsAffected()
		moved += int(n)
	}
	s.execDB(`DROP TABLE weaknesses`)
	log.Printf("[迁移] 弱点单表已按类型拆分为独立表：迁移 %d/%d 条", moved, legacy)
}

// TableExists 表是否存在（包外测试/迁移验证用）
func (s *Store) TableExists(name string) bool { return s.tableExists(name) }

// tableExists 表是否存在（MySQL information_schema / SQLite sqlite_master）
func (s *Store) tableExists(name string) bool {
	var one int
	if s.dialect == DialectMySQL {
		err := s.queryRowDB(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?`, name).Scan(&one)
		return err == nil && one > 0
	}
	err := s.queryRowDB(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&one)
	return err == nil && one > 0
}

// IPsOfProject 项目内全部 IP 资产（独立端口扫描阶段用）
func (s *Store) IPsOfProject(projectID int64) []string {
	rows, err := s.queryDB(`SELECT ip FROM asset_ips WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil {
			out = append(out, ip)
		}
	}
	return out
}

// DomainMatchesApex 域名一致性校验（从后往前逐标签比对）：
// domain 等于任一 root，或以 "."+root 结尾（标签边界对齐，防伪后缀）。
// roots 为空（纯 IP 任务 / 未启用校验）时全部放行。
func DomainMatchesApex(domain string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	d := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if d == "" {
		return false
	}
	for _, r := range roots {
		r = strings.ToLower(strings.Trim(strings.TrimSpace(r), "."))
		if r == "" {
			continue
		}
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return false
}

// IsIPStr 判断字符串是否为 IP 字面量（域名过滤时跳过 IP 形态的 host）
func IsIPStr(s string) bool { return net.ParseIP(strings.TrimSpace(s)) != nil }

// CleanupInconsistentDomains 存量清理：删除与给定根域名不一致的域名资产，
// 以及 URL host 为这些杂域名的 Web 资产。返回删除的 (域名数, Web 数)。
func (s *Store) CleanupInconsistentDomains(roots []string) (int64, int64, error) {
	var delDomains, delWebs int64
	if rows, err := s.queryDB(`SELECT id, domain FROM asset_domains`); err == nil {
		ids := []any{}
		examples := []string{}
		for rows.Next() {
			var id int64
			var d string
			if rows.Scan(&id, &d) == nil && !DomainMatchesApex(d, roots) {
				ids = append(ids, id)
				if len(examples) < 5 {
					examples = append(examples, d)
				}
			}
		}
		rows.Close()
		if len(ids) > 0 {
			if _, err := s.execDB(`DELETE FROM asset_domains WHERE id IN (`+placeholders(len(ids))+`)`, ids...); err == nil {
				delDomains = int64(len(ids))
				log.Printf("[清理] 删除不一致域名 %d 条（示例：%s）", delDomains, strings.Join(examples, ", "))
			}
		}
	}
	if rows, err := s.queryDB(`SELECT id, url FROM asset_web`); err == nil {
		type deadWeb struct {
			id  int64
			url string
		}
		dead := []deadWeb{}
		for rows.Next() {
			var id int64
			var u string
			if rows.Scan(&id, &u) != nil {
				continue
			}
			host := u
			if i := strings.Index(host, "://"); i >= 0 {
				host = host[i+3:]
			}
			if i := strings.IndexAny(host, "/?#"); i >= 0 {
				host = host[:i]
			}
			if host != "" && !IsIPStr(host) && !DomainMatchesApex(host, roots) {
				dead = append(dead, deadWeb{id: id, url: u})
			}
		}
		rows.Close()
		// 级联删除其衍生 URL 与指纹（与 DeleteWebCascade 同口径），并分批避免超出 SQLite 变量上限
		ids := []any{}
		for _, w := range dead {
			if _, err := s.execDB(`DELETE FROM asset_urls WHERE web_id=?`, w.id); err != nil {
				log.Printf("[清理] 杂域名 Web 衍生 URL 删除失败 web=%s: %v", w.url, err)
			}
			if _, err := s.execDB(`DELETE FROM asset_fingerprints WHERE web_url=?`, w.url); err != nil {
				log.Printf("[清理] 杂域名 Web 指纹删除失败 web=%s: %v", w.url, err)
			}
			ids = append(ids, w.id)
		}
		for start := 0; start < len(ids); start += 500 {
			end := start + 500
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[start:end]
			if _, err := s.execDB(`DELETE FROM asset_web WHERE id IN (`+placeholders(len(chunk))+`)`, chunk...); err == nil {
				delWebs += int64(len(chunk))
			} else {
				log.Printf("[清理] 杂域名 Web 删除失败: %v", err)
			}
		}
	}
	return delDomains, delWebs, nil
}

// placeholders 生成 n 个问号占位符
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// SystemLogsPaged 日志管理分页查询（type: ”=全部 / login=登录 / op=操作 / proxy_health=代理切换 /
// console=程序运行 Console；q 匹配 用户/动作/对象/结果）。
// 日志已分表：Console 行存 console_logs（高频专属表），其余审计行存 audit_logs——
// 「全部」/login/op/proxy 走 audit_logs，console 页签走 console_logs
func (s *Store) SystemLogsPaged(q, typ string, limit, offset int) ([]map[string]any, int, error) {
	if typ == "console" {
		// Console 页签：高频专属表，搜索只匹配日志内容
		where, args := "1=1", []any{}
		if q != "" {
			where += ` AND message LIKE ?`
			args = append(args, "%"+q+"%")
		}
		var total int
		if err := s.queryRowDB(`SELECT COUNT(*) FROM console_logs WHERE `+where, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err := s.queryDB(`SELECT id,'' AS username,'console' AS action,'-' AS object,'' AS client_ip,message AS result,created_at
			FROM console_logs WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()
		ms, err := scanMaps(rows)
		return ms, total, err
	}
	where, args := "1=1", []any{}
	if q != "" {
		where += ` AND (username LIKE ? OR action LIKE ? OR object LIKE ? OR result LIKE ?)`
		for i := 0; i < 4; i++ {
			args = append(args, "%"+q+"%")
		}
	}
	switch typ {
	case "login":
		where += ` AND action='login'`
	case "proxy_health":
		where += ` AND action='proxy_health'`
	case "op":
		where += ` AND action NOT IN ('login','proxy_health')`
	}
	if typ == "login" || typ == "proxy_health" || typ == "op" {
		var total int
		if err := s.queryRowDB(`SELECT COUNT(*) FROM audit_logs WHERE `+where, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err := s.queryDB(`SELECT * FROM audit_logs WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
		if err != nil {
			return nil, 0, err
		}
		defer rows.Close()
		ms, err := scanMaps(rows)
		return ms, total, err
	}
	// 「全部」= 审计表 + Console 表合并视图。不做 SQL UNION + ORDER BY——
	// console_logs 百万级时全表排序单次数十秒（实测 253 万行 17.7s）。
	// 两表均为追加写、各自 ID 序≈时间序：各取「offset+limit」窗口内最新段，
	// Go 侧按 (created_at, id) 归并后再切页——每侧走主键索引倒序，毫秒级
	need := offset + limit
	if need < 1 {
		need = 1
	}
	auditRows, err := s.queryDB(`SELECT * FROM audit_logs WHERE `+where+` ORDER BY id DESC LIMIT ?`, append(args, need)...)
	if err != nil {
		return nil, 0, err
	}
	auditMs, err := scanMaps(auditRows)
	auditRows.Close()
	if err != nil {
		return nil, 0, err
	}
	cWhere, cArgs := "1=1", []any{}
	if q != "" {
		cWhere += ` AND message LIKE ?`
		cArgs = append(cArgs, "%"+q+"%")
	}
	consoleRows, err := s.queryDB(`SELECT id,'' AS username,'console' AS action,'-' AS object,'' AS client_ip,message AS result,created_at
		FROM console_logs WHERE `+cWhere+` ORDER BY id DESC LIMIT ?`, append(cArgs, need)...)
	if err != nil {
		return nil, 0, err
	}
	consoleMs, err := scanMaps(consoleRows)
	consoleRows.Close()
	if err != nil {
		return nil, 0, err
	}
	merged := append(auditMs, consoleMs...)
	sort.SliceStable(merged, func(i, j int) bool {
		ti, _ := merged[i]["created_at"].(string)
		tj, _ := merged[j]["created_at"].(string)
		if ti != tj {
			return ti > tj // 时间倒序
		}
		return logRowID(merged[i]) > logRowID(merged[j])
	})
	// 总数 = 两表各自 COUNT 之和（InnoDB COUNT 走索引扫描，远快于 UNION 排序）
	var aTotal, cTotal int
	s.queryRowDB(`SELECT COUNT(*) FROM audit_logs WHERE `+where, args...).Scan(&aTotal)
	s.queryRowDB(`SELECT COUNT(*) FROM console_logs WHERE `+cWhere, cArgs...).Scan(&cTotal)
	if offset > len(merged) {
		return []map[string]any{}, aTotal + cTotal, nil
	}
	page := merged[offset:]
	if len(page) > limit {
		page = page[:limit]
	}
	return page, aTotal + cTotal, nil
}

// logRowID 行的 id 字段（合并排序次键；缺失按 0）
func logRowID(m map[string]any) int64 {
	switch v := m["id"].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	}
	return 0
}

// auditWhere 已随「全部」UNION 方案退役（现两侧独立取窗 + Go 归并）
func auditWhere(where string) string {
	return `SELECT * FROM audit_logs WHERE ` + where
}

// ClearSystemLogs 清空日志（Console 运行日志与审计日志两张表；仅 admin 可调）
func (s *Store) ClearSystemLogs() (int64, error) {
	total := int64(0)
	for _, tbl := range []string{"console_logs", "audit_logs"} {
		res, err := s.execDB(`DELETE FROM ` + tbl)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// TrimConsoleLogs Console 运行日志保留上限淘汰（console_logs 专属表内删最旧，
// 审计日志不受影响）；Console 日志由程序持续产生，无上限会无限膨胀
func (s *Store) TrimConsoleLogs(keep int) {
	if keep <= 0 {
		return
	}
	s.execDB(`DELETE FROM console_logs WHERE id <=
		(SELECT id FROM console_logs ORDER BY id DESC LIMIT 1 OFFSET ?)`, keep)
}

// MigrateLogSplit 旧单表 system_logs 按行类型分发：Console 行（action='console'，
// 含早期缺陷产生的全空孤儿行）→ console_logs；其余审计行 → audit_logs；旧表删除。
// 幂等：旧表不存在直接返回。
func (s *Store) MigrateLogSplit() {
	if !s.tableExists("system_logs") {
		return
	}
	var legacy int
	s.queryRowDB(`SELECT COUNT(*) FROM system_logs`).Scan(&legacy)
	res1, err1 := s.execDB(`INSERT INTO console_logs(message,created_at)
		SELECT result, created_at FROM system_logs
		WHERE action='console' OR (action='' AND username='' AND client_ip='')`)
	n1 := int64(0)
	if err1 == nil {
		n1, _ = res1.RowsAffected()
	}
	res2, err2 := s.execDB(`INSERT INTO audit_logs(username,action,object,client_ip,result,created_at)
		SELECT username, action, object, client_ip, result, created_at FROM system_logs
		WHERE NOT (action='console' OR (action='' AND username='' AND client_ip=''))`)
	n2 := int64(0)
	if err2 == nil {
		n2, _ = res2.RowsAffected()
	}
	s.execDB(`DROP TABLE system_logs`)
	log.Printf("[迁移] 旧日志单表已拆分：Console %d 条 / 审计 %d 条（原 %d 条）", n1, n2, legacy)
}
