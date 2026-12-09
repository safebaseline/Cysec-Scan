package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"cysec/internal/charset"
	"cysec/internal/model"

	_ "github.com/ncruces/go-sqlite3/driver"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db *sql.DB
	// dialect 当前后端方言（SQLite/MySQL）；Exec/Query 统一经 translate 做
	// INSERT OR IGNORE 等语法替换，业务 SQL 无需感知后端类型
	dialect Dialect
}

func Open(path string) (*Store, error) {
	migrateLegacyFilename(path)
	// DSN 必须带 file: 前缀，驱动才会解析 ?_pragma= 连接参数；
	// 否则整串拼进文件名，Windows 下 ? 为非法字符直接报错，Linux 下 pragma 静默失效
	db, err := sql.Open("sqlite3", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // sqlite 写串行化，避免 busy
	s := &Store{db: db, dialect: DialectSQLite}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

// migrateLegacyFilename 历史版本 DSN 未带 file: 前缀，磁盘上的库文件名带 ?_pragma=... 后缀，
// 启动时改回规范名（连同 -wal/-shm 旁路文件），避免旧数据被当成不存在而重新建库
func migrateLegacyFilename(path string) {
	if _, err := os.Stat(path); err == nil {
		return
	}
	matches, _ := filepath.Glob(path + "?*")
	for _, m := range matches {
		dst := path
		switch {
		case strings.HasSuffix(m, "-wal"):
			dst = path + "-wal"
		case strings.HasSuffix(m, "-shm"):
			dst = path + "-shm"
		}
		if m == dst {
			continue
		}
		if _, err := os.Stat(dst); err != nil {
			os.Rename(m, dst)
		}
	}
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate() error {
	if s.dialect == DialectMySQL {
		if err := s.migrateMySQL(); err != nil {
			return err
		}
		// 方言无关的数据迁移（此前 MySQL 分支提前 return 导致从未执行）
		s.migrateLegacyDeletedWebs()  // 旧版 Web 拉黑记录并入统一 deleted_assets（幂等）
		s.migrateCanonicalSlashURLs() // 根斜杠归一：合并 https://host 与 https://host/ 并存的重复资产（幂等）
		s.migrateWeaknessSplit()      // 旧弱点单表按类型拆分为独立分表（幂等）
		s.MigrateLogSplit()           // 旧日志单表拆分：Console → console_logs / 审计 → audit_logs（幂等）
		s.migrateIPShapedDomains()    // 域名表 IP 形态记录清理（测绘 host 字段裸 IP 误入，幂等）
		s.migrateRootDotAssets()      // DNS 根点形态资产归一：域名/Web host 带根点的重复记录（幂等）
		s.migrateNonNucleiRules()     // 规则库清理：删除 xray/afrog 源规则（自研执行器已移除，仅 nuclei 参与扫描）
		s.migratePlainHTTPtoTLS()     // 明文 http 打到 TLS 端口的 Web 资产：URL 切换为 https（探测层已内置重试）
		s.migrateMojibakeTitles()     // 测绘引擎双重编码标题存量修正（UTF-8 误按 CP1252 解码）
		s.migrateTLSTwinCleanup()     // 测绘 http 行与本地探测 https 行双行并存清理（导入侧已加 TLS 归一）
		return nil
	}
	if _, err := s.execDB(schema); err != nil {
		return err
	}
	// 弱点按类型分表建表（CREATE IF NOT EXISTS，幂等）
	for _, ddl := range weaknessTablesDDL(DialectSQLite) {
		for _, stmt := range strings.Split(ddl, ";") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := s.execDB(stmt); err != nil {
				return err
			}
		}
	}
	s.seedWeaknessBands() // SQLite 分段起始值播种（MySQL 在 DDL 的 AUTO_INCREMENT 指定）
	// 增量迁移：周期扫描列与漏洞报文列（已存在时忽略报错）
	s.execDB(`ALTER TABLE scan_tasks ADD COLUMN scan_interval TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN request TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN response TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN mark TEXT DEFAULT ''`) // confirmed/false_positive/ignored
	if s.dialect == DialectSQLite {                                         // 存量格式修复仅 SQLite 历史库需要
		s.backfillVulnPackets()
		s.migrateTimestampsToLocal()
	}
	s.migrateTaskPhases()
	s.migrateLegacyDeletedWebs()  // 旧版 Web 拉黑记录并入统一 deleted_assets（幂等）
	s.migrateCanonicalSlashURLs() // 根斜杠归一：合并 https://host 与 https://host/ 并存的重复资产（幂等）
	s.migrateWeaknessSplit()      // 旧弱点单表按类型拆分为独立分表（幂等）
	s.MigrateLogSplit()           // 旧日志单表拆分：Console → console_logs / 审计 → audit_logs（幂等）
	s.migrateIPShapedDomains()    // 域名表 IP 形态记录清理（测绘 host 字段裸 IP 误入，幂等）
	s.migrateRootDotAssets()      // DNS 根点形态资产归一：域名/Web host 带根点的重复记录（幂等）
	s.migrateNonNucleiRules()     // 规则库清理：删除 xray/afrog 源规则（自研执行器已移除，仅 nuclei 参与扫描）
	s.migratePlainHTTPtoTLS()     // 明文 http 打到 TLS 端口的 Web 资产：URL 切换为 https（探测层已内置重试）
	s.migrateMojibakeTitles()     // 测绘引擎双重编码标题存量修正（UTF-8 误按 CP1252 解码）
	s.migrateTLSTwinCleanup()     // 测绘 http 行与本地探测 https 行双行并存清理（导入侧已加 TLS 归一）
	return nil
}

// migrateIPShapedDomains 清理域名表中的 IP 形态记录（测绘引擎 host 字段偶发返回裸 IP，
// 曾被误入域名表；IP 归 IP 维度资产，域名表只收域名）。幂等：启动时执行，逐批删除
func (s *Store) migrateIPShapedDomains() {
	rows, err := s.queryDB(`SELECT id, domain FROM asset_domains`)
	if err != nil {
		return
	}
	ids := []any{}
	for rows.Next() {
		var id int64
		var d string
		if rows.Scan(&id, &d) == nil && IsIPStr(d) {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for i := 0; i < len(ids); i += 200 {
		end := i + 200
		if end > len(ids) {
			end = len(ids)
		}
		batch := ids[i:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",")
		s.execDB(`DELETE FROM asset_domains WHERE id IN (`+ph+`)`, batch...)
	}
}

// migrateRootDotAssets DNS 根点形态资产归一：测绘引擎（quake host 字段）偶发返回
// 全限定名根点形态（www.x.edu.cn.），与常规形态（www.x.edu.cn）被当作不同资产产生
// 重复记录。处理：常规形态已存在 → 删除根点行；不存在 → 原地去点改写（幂等）
func (s *Store) migrateRootDotAssets() {
	// 域名表（孪生判断限定同一项目：不同项目允许同名域名）
	if rows, err := s.queryDB(`SELECT id, project_id, domain FROM asset_domains`); err == nil {
		type dfix struct {
			id   int64
			proj int64
			dom  string
		}
		var fixes []dfix
		for rows.Next() {
			var id, proj int64
			var d string
			if rows.Scan(&id, &proj, &d) == nil && strings.HasSuffix(d, ".") && len(d) > 1 {
				fixes = append(fixes, dfix{id, proj, strings.TrimSuffix(d, ".")})
			}
		}
		rows.Close()
		for _, f := range fixes {
			var n int64
			if s.queryRowDB(`SELECT COUNT(*) FROM asset_domains WHERE project_id=? AND domain=? AND id<>?`, f.proj, f.dom, f.id).Scan(&n) != nil {
				continue
			}
			if n > 0 {
				s.execDB(`DELETE FROM asset_domains WHERE id=?`, f.id)
			} else {
				s.execDB(`UPDATE asset_domains SET domain=? WHERE id=?`, f.dom, f.id)
			}
		}
	}
	// Web 表：host 根点 URL 归一（级联清该行的 URL/指纹；孪生判断限定同一项目，
	// twin 已存在则删行，否则原地去点改写）
	if rows, err := s.queryDB(`SELECT id, project_id, url FROM asset_web`); err == nil {
		type wfix struct {
			id   int64
			proj int64
			url  string
			norm string
		}
		var fixes []wfix
		for rows.Next() {
			var id, proj int64
			var u string
			if rows.Scan(&id, &proj, &u) == nil {
				rest := u
				scheme := ""
				for _, sp := range []string{"https://", "http://"} {
					if strings.HasPrefix(rest, sp) {
						scheme, rest = sp, rest[len(sp):]
						break
					}
				}
				host, path := rest, ""
				if i := strings.IndexAny(rest, "/?#"); i >= 0 {
					host, path = rest[:i], rest[i:]
				}
				if strings.HasSuffix(host, ".") && len(host) > 1 {
					fixes = append(fixes, wfix{id, proj, u, scheme + strings.TrimSuffix(host, ".") + path})
				}
			}
		}
		rows.Close()
		for _, f := range fixes {
			var n int64
			if s.queryRowDB(`SELECT COUNT(*) FROM asset_web WHERE project_id=? AND url=? AND id<>?`, f.proj, f.norm, f.id).Scan(&n) != nil {
				continue
			}
			s.execDB(`DELETE FROM asset_urls WHERE web_id=?`, f.id)
			s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, f.proj, f.url)
			if n > 0 {
				s.execDB(`DELETE FROM asset_web WHERE id=?`, f.id)
			} else {
				s.execDB(`UPDATE asset_web SET url=? WHERE id=?`, f.norm, f.id)
			}
		}
	}
}

// migrateNonNucleiRules 规则库清理：删除 xray/afrog 源规则。内置规则库（自研轻量
// 匹配）已移除，漏洞扫描统一由 nuclei 官方引擎执行——非 nuclei 源规则不再参与扫描，
// 留库只会污染规则列表与统计（幂等，启动时执行）
func (s *Store) migrateNonNucleiRules() {
	s.execDB(`DELETE FROM vuln_rules WHERE source<>'nuclei'`)
}

// migratePlainHTTPtoTLS 明文 http 打到 TLS 端口的 Web 资产修正：标题命中网关 400
// 特征页（「The plain HTTP request was sent to HTTPS port」）且协议为 http 的行，
// 该端口实为 TLS 监听——URL 原位切换为 https（协议字段同步）；https 形态孪生行已
// 存在时删除 http 行（级联清其 URL/指纹）。标题/状态码由下次探测（探测层已内置
// https 重试）自然刷新。幂等：切换后 title 不再命中条件
func (s *Store) migratePlainHTTPtoTLS() {
	rows, err := s.queryDB(`SELECT id, project_id, url FROM asset_web WHERE protocol='http' AND title LIKE '%plain http request%sent to https port%'`)
	if err != nil {
		return
	}
	type fix struct {
		id, proj int64
		oldURL   string
		newURL   string
	}
	var fixes []fix
	for rows.Next() {
		var id, proj int64
		var u string
		if rows.Scan(&id, &proj, &u) == nil && strings.HasPrefix(u, "http://") {
			fixes = append(fixes, fix{id, proj, u, "https://" + strings.TrimPrefix(u, "http://")})
		}
	}
	rows.Close()
	for _, f := range fixes {
		var twin int64
		if s.queryRowDB(`SELECT COUNT(*) FROM asset_web WHERE project_id=? AND url=? AND id<>?`, f.proj, f.newURL, f.id).Scan(&twin) != nil {
			continue
		}
		s.execDB(`DELETE FROM asset_urls WHERE web_id=?`, f.id)
		s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, f.proj, f.oldURL)
		if twin > 0 {
			s.execDB(`DELETE FROM asset_web WHERE id=?`, f.id)
		} else {
			s.execDB(`UPDATE asset_web SET url=?, protocol='https' WHERE id=?`, f.newURL, f.id)
			s.execDB(`UPDATE asset_fingerprints SET web_url=? WHERE project_id=? AND web_url=?`, f.newURL, f.proj, f.oldURL)
		}
	}
	// 历史不一致行：URL 已是 https 但 protocol 字段错标为 http（历史多条写入路径的
	// 字段缺口，不限标题——凡 https URL 一律修正协议字段；标题/状态由下次探测刷新）
	s.execDB(`UPDATE asset_web SET protocol='https' WHERE protocol='http' AND url LIKE 'https://%'`)
}

// migrateMojibakeTitles 修正测绘引擎双重编码标题存量：UTF-8 被按 CP1252 误解
// （"万业储能"→"ä¸‡ä¸šå‚¨èƒ½"）。逐行 FixMojibake 还原，仅更新有变化的行（幂等：
// 已还原/正常标题不含触发特征，二次运行无操作）
func (s *Store) migrateMojibakeTitles() {
	rows, err := s.queryDB(`SELECT id, title FROM asset_web WHERE title<>''`)
	if err != nil {
		return
	}
	type fix struct {
		id    int64
		title string
	}
	var fixes []fix
	for rows.Next() {
		var id int64
		var t string
		if rows.Scan(&id, &t) == nil {
			if fixed := charset.FixMojibake(t); fixed != t {
				fixes = append(fixes, fix{id, fixed})
			}
		}
	}
	rows.Close()
	for _, f := range fixes {
		s.execDB(`UPDATE asset_web SET title=? WHERE id=?`, f.title, f.id)
	}
}

// migrateTimestampsToLocal 存量时间戳统一为中国时区 24 小时制。历史数据混存两种格式：
// 1) SQLite CURRENT_TIMESTAMP 写入的 UTC 串 "YYYY-MM-DD HH:MM:SS" —— 统一 +8 小时；
// 2) Go time.Time 写入的本地带偏移 ISO 串 "YYYY-MM-DDTHH:MM:SS...+08:00" —— 去偏移规范为本地串。
// tokens.expires_at 为内部过期比对字段（time.Time 往返），不参与迁移。
// 幂等：settings 键 tz_local=1 标记只跑一次。
func (s *Store) migrateTimestampsToLocal() {
	if flag, _ := s.GetSetting("tz_local"); strings.TrimSpace(flag) == "1" {
		return
	}
	// 普通列：全部为 UTC 串或空
	utcCols := [][2]string{
		{"scan_logs", "created_at"}, {"asset_changes", "created_at"}, {"system_logs", "created_at"},
		{"users", "created_at"}, {"projects", "created_at"}, {"scan_tasks", "created_at"},
		{"vulnerabilities", "first_seen"}, {"vulnerabilities", "last_seen"},
		{"asset_ips", "first_seen"}, {"asset_domains", "first_seen"}, {"asset_ports", "first_seen"},
		{"asset_web", "first_seen"}, {"asset_urls", "first_seen"}, {"asset_fingerprints", "first_seen"},
	}
	// 混存列：started_at/ended_at/last_probe 历史上由 time.Time 写入（ISO+偏移）
	mixedCols := [][2]string{
		{"scan_tasks", "started_at"}, {"scan_tasks", "ended_at"}, {"asset_ips", "last_probe"},
	}
	total := int64(0)
	run := func(q string, args ...any) {
		if res, err := s.execDB(q, args...); err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				total += n
			}
		}
	}
	for _, c := range utcCols {
		run(fmt.Sprintf(`UPDATE %s SET %s = datetime(%s, '+8 hours')
			WHERE %s IS NOT NULL AND %s != '' AND %s NOT LIKE '%%T%%'`, c[0], c[1], c[1], c[1], c[1], c[1]))
	}
	for _, c := range mixedCols {
		// ISO 带偏移（本地墙钟）-> 去偏移规范
		run(fmt.Sprintf(`UPDATE %s SET %s = substr(replace(%s, 'T', ' '), 1, 19)
			WHERE %s IS NOT NULL AND %s LIKE '%%T%%'`, c[0], c[1], c[1], c[1], c[1]))
		// UTC 串 -> +8
		run(fmt.Sprintf(`UPDATE %s SET %s = datetime(%s, '+8 hours')
			WHERE %s IS NOT NULL AND %s != '' AND %s NOT LIKE '%%T%%'`, c[0], c[1], c[1], c[1], c[1], c[1]))
	}
	s.SetSetting("tz_local", "1")
	if total > 0 {
		log.Printf("[迁移] 时间戳已统一为中国时区（UTC+8）24 小时制，共更新 %d 行", total)
	}
}

// backfillVulnPackets 存量修复：早期版本部分 nuclei 漏洞（多请求链/interactsh 模板）报文为空，
// 用命中位置重建请求报文摘要并注明，避免前端报文查看为空
func (s *Store) backfillVulnPackets() {
	res, err := s.execDB(`UPDATE vulnerabilities
		SET request = 'GET ' || url || ' HTTP/1.1' || CHAR(10) || CHAR(10) || '[注] 原始请求报文未被早期版本引擎保留（多请求链/interactsh 模板），此为重建报文。',
		    response = '[注] 原始响应报文未被早期版本引擎保留（多请求链/interactsh 模板）。' || CHAR(10) || '命中位置: ' || COALESCE(evidence,'')
		WHERE COALESCE(request,'')='' AND COALESCE(response,'')='' AND scanner='nuclei-engine'`)
	if err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("[迁移] 已为 %d 条历史 nuclei 漏洞回填重建报文", n)
		}
	}
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS tokens (
  token TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  expires_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  description TEXT DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS asset_ips (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  network TEXT DEFAULT '',
  alive INTEGER DEFAULT 0,
  probe_method TEXT DEFAULT '',
  latency_ms INTEGER DEFAULT 0,
  last_probe DATETIME,
  risk_score INTEGER DEFAULT 0,
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source TEXT DEFAULT '',
  UNIQUE(project_id, ip)
);
CREATE TABLE IF NOT EXISTS asset_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  domain TEXT NOT NULL,
  cname TEXT DEFAULT '',
  ip TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source TEXT DEFAULT '',
  UNIQUE(project_id, domain)
);
CREATE TABLE IF NOT EXISTS asset_ports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  protocol TEXT DEFAULT 'tcp',
  state TEXT DEFAULT 'open',
  service TEXT DEFAULT '',
  version TEXT DEFAULT '',
  banner TEXT DEFAULT '',
  category TEXT DEFAULT '未知资产',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source TEXT DEFAULT '',
  UNIQUE(project_id, ip, port, protocol)
);
CREATE TABLE IF NOT EXISTS asset_web (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  url TEXT NOT NULL,
  ip TEXT DEFAULT '',
  domain TEXT DEFAULT '',
  port INTEGER DEFAULT 0,
  protocol TEXT DEFAULT '',
  status_code INTEGER DEFAULT 0,
  title TEXT DEFAULT '',
  server TEXT DEFAULT '',
  content_type TEXT DEFAULT '',
  resp_size INTEGER DEFAULT 0,
  certificate TEXT DEFAULT '',
  headers TEXT DEFAULT '',
  tech TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source TEXT DEFAULT '',
  UNIQUE(project_id, url)
);
CREATE TABLE IF NOT EXISTS asset_urls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  web_id INTEGER NOT NULL DEFAULT 0,
  url TEXT NOT NULL,
  method TEXT DEFAULT 'GET',
  status_code INTEGER DEFAULT 0,
  content_type TEXT DEFAULT '',
  resp_size INTEGER DEFAULT 0,
  source TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(project_id, url)
);
CREATE TABLE IF NOT EXISTS asset_fingerprints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  web_url TEXT NOT NULL,
  category TEXT DEFAULT '',
  name TEXT NOT NULL,
  detail TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(project_id, web_url, category, name)
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  vuln_id TEXT NOT NULL,
  name TEXT NOT NULL,
  severity TEXT NOT NULL,
  ip TEXT DEFAULT '',
  domain TEXT DEFAULT '',
  port INTEGER DEFAULT 0,
  url TEXT DEFAULT '',
  service TEXT DEFAULT '',
  component TEXT DEFAULT '',
  description TEXT DEFAULT '',
  solution TEXT DEFAULT '',
  evidence TEXT DEFAULT '',
  scanner TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(project_id, ip, port, url, vuln_id)
);
CREATE TABLE IF NOT EXISTS scan_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  mode TEXT DEFAULT 'standard',
  targets TEXT NOT NULL,
  target_type TEXT DEFAULT 'ip',
  ports TEXT DEFAULT '',
  status TEXT DEFAULT 'pending',
  progress INTEGER DEFAULT 0,
  concurrency INTEGER DEFAULT 8,
  timeout_sec INTEGER DEFAULT 5,
  priority INTEGER DEFAULT 5,
  cron_expr TEXT DEFAULT '',
  phases TEXT DEFAULT '',
  subdomain_brute INTEGER DEFAULT 0,
  created_by TEXT DEFAULT '',
  error TEXT DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  started_at DATETIME,
  ended_at DATETIME
);
CREATE TABLE IF NOT EXISTS scan_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL,
  level TEXT DEFAULT 'info',
  message TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS asset_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  task_id INTEGER NOT NULL,
  asset_type TEXT NOT NULL,
  asset TEXT NOT NULL,
  change TEXT NOT NULL,
  detail TEXT DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS console_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_console_created ON console_logs(created_at);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT DEFAULT '',
  action TEXT DEFAULT '',
  object TEXT DEFAULT '',
  client_ip TEXT DEFAULT '',
  result TEXT DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, id);
CREATE TABLE IF NOT EXISTS vuln_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  name TEXT DEFAULT '',
  severity TEXT DEFAULT 'medium',
  tags TEXT DEFAULT '',
  description TEXT DEFAULT '',
  file_path TEXT DEFAULT '',
  supported INTEGER DEFAULT 0,
  enabled INTEGER DEFAULT 1,
  raw TEXT DEFAULT '',
  parsed TEXT DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(source, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_rules_sev ON vuln_rules(severity, enabled);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ports_ip ON asset_ports(project_id, ip);
CREATE INDEX IF NOT EXISTS idx_vuln_proj ON vulnerabilities(project_id, severity);
CREATE INDEX IF NOT EXISTS idx_web_proj ON asset_web(project_id);
CREATE INDEX IF NOT EXISTS idx_tasks_proj ON scan_tasks(project_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action, id);
CREATE INDEX IF NOT EXISTS idx_scanlogs_task ON scan_logs(task_id);
CREATE TABLE IF NOT EXISTS deleted_webs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  url TEXT NOT NULL,
  title TEXT DEFAULT '',
  deleted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(project_id, url)
);
CREATE INDEX IF NOT EXISTS idx_delweb_proj ON deleted_webs(project_id);
CREATE TABLE IF NOT EXISTS deleted_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  asset_type TEXT NOT NULL,       -- ip / domain / port / web / url
  asset TEXT NOT NULL,            -- 端口形如 1.2.3.4:22/tcp
  detail TEXT DEFAULT '',
  deleted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(project_id, asset_type, asset)
);
CREATE INDEX IF NOT EXISTS idx_delasset_proj ON deleted_assets(project_id, asset_type);
CREATE TABLE IF NOT EXISTS asset_digital (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL,
  kind TEXT NOT NULL,             -- miniprogram / official_account / app
  identifier TEXT NOT NULL,       -- 归一唯一键：app_id → wechat_id → name 取首个非空
  name TEXT DEFAULT '',
  app_id TEXT DEFAULT '',
  wechat_id TEXT DEFAULT '',
  fake_id TEXT DEFAULT '',
  platform TEXT DEFAULT '',
  owner TEXT DEFAULT '',
  icp TEXT DEFAULT '',
  service_type TEXT DEFAULT '',
  code TEXT DEFAULT '',
  icon_url TEXT DEFAULT '',
  app_url TEXT DEFAULT '',
  description TEXT DEFAULT '',
  ext_info TEXT DEFAULT '',
  source TEXT DEFAULT '',
  remark TEXT DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_updated DATETIME,
  UNIQUE(project_id, kind, identifier)
);
CREATE INDEX IF NOT EXISTS idx_digital_proj ON asset_digital(project_id, kind);
`

// migrateTaskPhases 旧库补列（已存在时报错忽略）
func (s *Store) migrateTaskPhases() {
	s.execDB(`ALTER TABLE scan_tasks ADD COLUMN phases TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE scan_tasks ADD COLUMN subdomain_brute INTEGER DEFAULT 0`)
	s.execDB(`ALTER TABLE scan_tasks ADD COLUMN weakness_types TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN mark TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN context TEXT DEFAULT ''`)
	// AI 研判结果留存（详情页展示）：标记/置信度/推理依据
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN ai_mark TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN ai_confidence TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN ai_reasoning TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN ai_mark TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN ai_confidence TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE vulnerabilities ADD COLUMN ai_reasoning TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN page_url TEXT DEFAULT ''`)
	s.execDB(`ALTER TABLE weaknesses ADD COLUMN page_title TEXT DEFAULT ''`)
	// 级联删除上线前的存量孤儿：web 已删但 URL/指纹残留（仪表盘计数虚高的根因）
	if res, err := s.execDB(`DELETE FROM asset_urls WHERE web_id != 0 AND web_id NOT IN (SELECT id FROM asset_web)`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("[迁移] 清理孤儿 URL 资产 %d 条（所属 Web 已删除）", n)
		}
	}
	if res, err := s.execDB(`DELETE FROM asset_fingerprints WHERE web_url != '' AND web_url NOT IN (SELECT url FROM asset_web)`); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("[迁移] 清理孤儿指纹 %d 条（所属 Web 已删除）", n)
		}
	}
}

func (s *Store) Exec(query string, args ...any) (sql.Result, error) {
	return s.execDB(query, args...)
}

// execDB/queryDB/queryRowDB 内部执行通道：语句先经 translate 做方言替换
// （MySQL 下 INSERT OR IGNORE → INSERT IGNORE），业务代码写 SQLite 风格即可
func (s *Store) execDB(query string, args ...any) (sql.Result, error) {
	return s.db.Exec(s.translate(query), args...)
}

func (s *Store) queryDB(query string, args ...any) (*sql.Rows, error) {
	return s.db.Query(s.translate(query), args...)
}

func (s *Store) queryRowDB(query string, args ...any) *sql.Row {
	return s.db.QueryRow(s.translate(query), args...)
}

// ---------- 通用查询 ----------

func (s *Store) QueryPage(table string, projectID int64, where string, args []any, order string, limit, offset int) ([]map[string]any, error) {
	q := fmt.Sprintf("SELECT * FROM %s WHERE project_id=?", table)
	if where != "" {
		q += " AND " + where
	}
	if order == "" {
		order = "id DESC"
	}
	q += fmt.Sprintf(" ORDER BY %s LIMIT ? OFFSET ?", order)
	args = append(append([]any{projectID}, args...), limit, offset)
	rows, err := s.queryDB(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

func (s *Store) Count(table string, projectID int64, where string, args []any) (int, error) {
	q := fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE project_id=?", table)
	if where != "" {
		q += " AND " + where
	}
	args = append([]any{projectID}, args...)
	var n int
	err := s.queryRowDB(q, args...).Scan(&n)
	return n, err
}

func scanMaps(rows *sql.Rows) ([]map[string]any, error) {
	cols, _ := rows.Columns()
	out := []map[string]any{}
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := map[string]any{}
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			// DATETIME 列经驱动扫描为 time.Time（本地墙钟数字被按 UTC 解析）；
			// 直接 Format 还原本地数字，避免 JSON 序列化成 T..Z 后前端再加时区
			if tt, ok := v.(time.Time); ok {
				v = tt.Format(localTimeFmt)
			}
			m[c] = v
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---------- 用户 / 令牌 ----------

func (s *Store) GetUser(username string) (*model.User, error) {
	u := &model.User{}
	var created sql.NullString
	err := s.queryRowDB(`SELECT id,username,password,role,created_at FROM users WHERE username=?`, username).
		Scan(&u.ID, &u.Username, &u.Password, &u.Role, &created)
	if err != nil {
		return nil, err
	}
	u.CreatedAt = timeParse(created)
	return u, nil
}

func timeParse(v sql.NullString) time.Time {
	if !v.Valid || v.String == "" {
		return time.Time{}
	}
	// 无偏移墙钟串按平台统一写入时区（UTC+8）解析。
	// 注意驱动陷阱：DATETIME 声明列中的墙钟文本会被 modernc 驱动按 UTC 预解析，
	// 经 database/sql 转成 Z 结尾 RFC3339 字符串再到达这里——其墙钟数字实为 CST，
	// 零偏移结果需按 CST 重新解释（time.Parse 默认 UTC 会让周期到期判断少算 8 小时）。
	if t, err := time.ParseInLocation(time.DateTime, v.String, localLocation); err == nil {
		return t
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05.999999999-07:00"} {
		if t, err := time.Parse(layout, v.String); err == nil {
			if _, off := t.Zone(); off == 0 {
				return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), localLocation)
			}
			return t
		}
	}
	return time.Time{}
}

func (s *Store) CreateUser(u *model.User) error {
	_, err := s.execDB(`INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)`, u.Username, u.Password, u.Role, NowLocal())
	return err
}

func (s *Store) UserCount() (int, error) {
	var n int
	err := s.queryRowDB(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// ListUsers 用户列表（密码哈希不出库——用户管理界面只展示用户名/角色/创建时间）
func (s *Store) ListUsers() ([]model.User, error) {
	rows, err := s.queryDB(`SELECT id,username,role,created_at FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.User{}
	for rows.Next() {
		u := model.User{}
		var created sql.NullString
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &created); err != nil {
			return nil, err
		}
		u.CreatedAt = timeParse(created)
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsersByRole 统计某角色用户数（删除/改角色时保护最后一个管理员）
func (s *Store) CountUsersByRole(role string) (int, error) {
	var n int
	err := s.queryRowDB(`SELECT COUNT(*) FROM users WHERE role=?`, role).Scan(&n)
	return n, err
}

// UpdateUserRole 改角色并吊销该用户全部会话（权限变更后强制重新登录生效）
func (s *Store) UpdateUserRole(username, role string) error {
	if _, err := s.execDB(`UPDATE users SET role=? WHERE username=?`, role, username); err != nil {
		return err
	}
	_, err := s.execDB(`DELETE FROM tokens WHERE username=?`, username)
	return err
}

// DeleteUser 删除用户并吊销其全部会话
func (s *Store) DeleteUser(username string) error {
	if _, err := s.execDB(`DELETE FROM users WHERE username=?`, username); err != nil {
		return err
	}
	_, err := s.execDB(`DELETE FROM tokens WHERE username=?`, username)
	return err
}

func (s *Store) UpdateUserPassword(username, hash string) error {
	_, err := s.execDB(`UPDATE users SET password=? WHERE username=?`, hash, username)
	return err
}

// DeleteUserTokensExcept 吊销该用户除 keep 外的全部会话（改密后踢掉其他登录态）
func (s *Store) DeleteUserTokensExcept(username, keep string) error {
	_, err := s.execDB(`DELETE FROM tokens WHERE username=? AND token<>?`, username, keep)
	return err
}

func (s *Store) SaveToken(t model.Token) error {
	_, err := s.execDB(`INSERT OR REPLACE INTO tokens(token,username,expires_at) VALUES(?,?,?)`, t.Token, t.Username, t.ExpiresAt)
	return err
}

func (s *Store) GetToken(token string) (model.Token, error) {
	t := model.Token{}
	var exp sql.NullString
	err := s.queryRowDB(`SELECT token,username,expires_at FROM tokens WHERE token=?`, token).
		Scan(&t.Token, &t.Username, &exp)
	if err != nil {
		if err != sql.ErrNoRows {
			log.Printf("[auth] 读取会话失败: %v", err) // 排障可见性：锁/IO 类错误不再静默 401
		}
		return t, err
	}
	t.ExpiresAt = timeParse(exp)
	return t, nil
}

func (s *Store) DeleteToken(token string) error {
	_, err := s.execDB(`DELETE FROM tokens WHERE token=?`, token)
	return err
}

// ---------- 项目 ----------

func (s *Store) CreateProject(p *model.Project) (int64, error) {
	res, err := s.execDB(`INSERT INTO projects(name,description,created_at) VALUES(?,?,?)`, p.Name, p.Description, NowLocal())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// DeleteProject 删除项目及其全部数据（各类资产、漏洞、弱点、指纹、变化、任务与任务日志、
// 项目级误报资产配置）
func (s *Store) DeleteProject(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	tables := []string{"asset_ips", "asset_domains", "asset_ports", "asset_web", "asset_urls",
		"asset_fingerprints", "asset_digital", "vulnerabilities", "asset_changes", "deleted_webs", "deleted_assets",
		"weakness_darklink", "weakness_brokenlink", "weakness_sensword", "weakness_wih",
		"weakness_codeleak", "weakness_panleak"}
	for _, t := range tables {
		if _, err := tx.Exec(`DELETE FROM `+t+` WHERE project_id=?`, id); err != nil {
			tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM scan_logs WHERE task_id IN (SELECT id FROM scan_tasks WHERE project_id=?)`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM scan_tasks WHERE project_id=?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM projects WHERE id=?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec("DELETE FROM settings WHERE `key`=?", fmt.Sprintf("fp_assets:%d", id)); err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.InvalidateStats(id)
	return nil
}

// ProjectWantsVulnScan 项目级漏洞扫描意图：该项目下是否存在勾选了"漏洞扫描"阶段的任务
// （含旧版 standard/deep 模式任务——其语义本就包含漏洞扫描）。
// 新增 Web 资产是否扫描、规则库新增时是否对该项目存量补扫，均由该意图决定。
func (s *Store) ProjectWantsVulnScan(projectID int64) bool {
	var n int
	s.queryRowDB(`SELECT COUNT(*) FROM scan_tasks
		WHERE project_id=? AND (phases LIKE '%vulnscan%' OR (COALESCE(phases,'')='' AND mode IN ('standard','deep')))`,
		projectID).Scan(&n)
	return n > 0
}

// ProjectWantsWeaknessScan 项目级弱点检测意图：该项目下是否存在勾选了"弱点检测"阶段的任务
// （含旧版 standard/deep 模式任务）。实时扫描的合成任务据此决定是否执行弱点检测——
// 用户任务未勾选弱点时，新增 Web 资产的兜底扫描不得绕过该意图产出弱点记录。
func (s *Store) ProjectWantsWeaknessScan(projectID int64) bool {
	var n int
	s.queryRowDB(`SELECT COUNT(*) FROM scan_tasks
		WHERE project_id=? AND (phases LIKE '%weakness%' OR (COALESCE(phases,'')='' AND mode IN ('standard','deep')))`,
		projectID).Scan(&n)
	return n > 0
}

func (s *Store) ListProjects() ([]map[string]any, error) {
	rows, err := s.queryDB(`SELECT * FROM projects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

func (s *Store) GetProject(id int64) (map[string]any, error) {
	rows, err := s.queryDB(`SELECT * FROM projects WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ms, err := scanMaps(rows)
	if err != nil || len(ms) == 0 {
		return nil, ErrNotFound
	}
	return ms[0], nil
}

// ---------- 资产 Upsert（去重核心） ----------

func (s *Store) UpsertIP(a model.AssetIP) (bool, error) { // returns isNew
	if s.IsAssetDeleted(a.ProjectID, "ip", a.IP) { // 项目级删除拉黑：不再入库
		return false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_ips(project_id,ip,network,source,first_seen) VALUES(?,?,?,?,?)`,
		a.ProjectID, a.IP, a.Network, a.Source, NowLocal())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) UpdateIPAlive(ip string, projectID int64, alive bool, method string, latency int64) error {
	_, err := s.execDB(`UPDATE asset_ips SET alive=?,probe_method=?,latency_ms=?,last_probe=? WHERE project_id=? AND ip=?`,
		alive, method, latency, NowLocal(), projectID, ip)
	return err
}

func (s *Store) UpdateIPScore(projectID int64, ip string, score int) error {
	_, err := s.execDB(`UPDATE asset_ips SET risk_score=? WHERE project_id=? AND ip=?`, score, projectID, ip)
	return err
}

// DomainIPMap 批量查询域名当前记录的解析 IP（域名+端口拼接探测用）
func (s *Store) DomainIPMap(projectID int64, domains []string) map[string]string {
	out := map[string]string{}
	if len(domains) == 0 {
		return out
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(domains)), ",")
	args := make([]any, 0, len(domains)+1)
	args = append(args, projectID)
	for _, d := range domains {
		args = append(args, d)
	}
	rows, err := s.queryDB(`SELECT domain, ip FROM asset_domains WHERE project_id=? AND domain IN (`+ph+`)`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d, ip string
		if rows.Scan(&d, &ip) == nil && ip != "" {
			out[d] = ip
		}
	}
	return out
}

// OpenPortServices 返回某 IP 全部开放端口的（端口, 服务）列表
func (s *Store) OpenPortServices(projectID int64, ip string) []model.AssetPort {
	out := []model.AssetPort{}
	rows, err := s.queryDB(`SELECT port, service FROM asset_ports WHERE project_id=? AND ip=? AND state='open'`, projectID, ip)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var p model.AssetPort
		if rows.Scan(&p.Port, &p.Service) == nil {
			out = append(out, p)
		}
	}
	return out
}

func (s *Store) UpsertDomain(d model.AssetDomain) (bool, error) {
	// DNS 根点归一：全限定名尾点（www.x.edu.cn.）与常规形态视为同一资产（quake 等引擎
	// host 字段偶发携带根点，不归一会产生重复资产）
	d.Domain = strings.TrimSuffix(strings.TrimSpace(d.Domain), ".")
	if s.IsAssetDeleted(d.ProjectID, "domain", d.Domain) { // 项目级删除拉黑：不再入库
		return false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_domains(project_id,domain,cname,ip,source,first_seen) VALUES(?,?,?,?,?,?)`,
		d.ProjectID, d.Domain, d.CNAME, d.IP, d.Source, NowLocal())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	_, err = s.execDB(`UPDATE asset_domains SET cname=?, ip=? WHERE project_id=? AND domain=?`, d.CNAME, d.IP, d.ProjectID, d.Domain)
	return false, err
}

func (s *Store) UpsertPort(p model.AssetPort) (bool, error) {
	// 项目级删除拉黑：端口自身或所属 IP 删除后不再入库（与删除 IP 级联清端口同口径）
	if s.IsAssetDeleted(p.ProjectID, "port", PortKey(p.IP, p.Port, p.Protocol)) || s.IsIPDeleted(p.ProjectID, p.IP) {
		return false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_ports(project_id,ip,port,protocol,state,service,version,banner,category,source,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		p.ProjectID, p.IP, p.Port, p.Protocol, p.State, p.Service, p.Version, p.Banner, p.Category, p.Source, NowLocal())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	_, err = s.execDB(`UPDATE asset_ports SET state=?,service=?,version=?,banner=?,category=? WHERE project_id=? AND ip=? AND port=? AND protocol=?`,
		p.State, p.Service, p.Version, p.Banner, p.Category, p.ProjectID, p.IP, p.Port, p.Protocol)
	return false, err
}

// UpsertPortsBatch 端口批量入库（单事务）：单 IP 端口扫描结果一次写完，
// 与逐条 UpsertPort 等价，返回每条是否新增
// UpsertPortsBatch 端口批量入库：单事务批量；并发扫同站/同网段时可能在唯一索引上
// 死锁/锁等待导致整批回滚（同暗链批量丢数据同款结构）——锁类错误整批重试 3 次，
// 仍失败降级为逐条自动提交入库（互不牵连），全部失败才返回错误（调用方有任务告警）。
func (s *Store) UpsertPortsBatch(ps []model.AssetPort) ([]bool, error) {
	flags, err := s.upsertPortsBatchTx(ps)
	for attempt := 0; err != nil && isWeakLockErr(err) && attempt < 3; attempt++ {
		time.Sleep(time.Duration(500*(attempt+1)) * time.Millisecond)
		flags, err = s.upsertPortsBatchTx(ps)
	}
	if err != nil {
		ok, fail := 0, 0
		for i := range ps {
			isNew, ferr := s.UpsertPort(ps[i])
			if ferr != nil {
				fail++
				continue
			}
			flags[i] = isNew
			ok++
		}
		log.Printf("[端口入库] 批量事务失败，已降级为逐条入库：%d 成功 / %d 失败（原因: %v）", ok, fail, err)
		if ok == 0 && fail > 0 {
			return flags, fmt.Errorf("端口批量入库与逐条降级均失败（%d 条未入库）: %w", fail, err)
		}
		return flags, nil
	}
	return flags, nil
}

// upsertPortsBatchTx 单事务端口批量 upsert（供重试）
func (s *Store) upsertPortsBatchTx(ps []model.AssetPort) ([]bool, error) {
	newFlags := make([]bool, len(ps))
	if len(ps) == 0 {
		return newFlags, nil
	}
	// 项目级删除拉黑过滤在开事务前完成：SQLite 单连接池下事务内再发查询会
	// 等待唯一连接而死锁（端口自身或所属 IP 删除后不再入库）
	idxMap := make([]int, 0, len(ps))
	kept := make([]model.AssetPort, 0, len(ps))
	for i, p := range ps {
		if s.IsAssetDeleted(p.ProjectID, "port", PortKey(p.IP, p.Port, p.Protocol)) || s.IsIPDeleted(p.ProjectID, p.IP) {
			continue
		}
		idxMap = append(idxMap, i)
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return newFlags, nil
	}
	ps = kept
	tx, err := s.db.Begin()
	if err != nil {
		return newFlags, err
	}
	defer tx.Rollback()
	for j, p := range ps {
		args := []any{p.ProjectID, p.IP, p.Port, p.Protocol, p.State, p.Service, p.Version, p.Banner, p.Category, p.Source, NowLocal()}
		var res sql.Result
		var err error
		if s.dialect == DialectMySQL {
			res, err = tx.Exec(`INSERT IGNORE INTO asset_ports(project_id,ip,port,protocol,state,service,version,banner,category,source,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, args...)
		} else {
			res, err = tx.Exec(`INSERT OR IGNORE INTO asset_ports(project_id,ip,port,protocol,state,service,version,banner,category,source,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, args...)
		}
		if err != nil {
			return newFlags, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			newFlags[idxMap[j]] = true
			continue
		}
		if _, err := tx.Exec(`UPDATE asset_ports SET state=?,service=?,version=?,banner=?,category=? WHERE project_id=? AND ip=? AND port=? AND protocol=?`,
			p.State, p.Service, p.Version, p.Banner, p.Category, p.ProjectID, p.IP, p.Port, p.Protocol); err != nil {
			return newFlags, err
		}
	}
	return newFlags, tx.Commit()
}

func (s *Store) UpsertWeb(w model.AssetWeb) (int64, bool, error) {
	// URL 归一（根路径补斜杠）：唯一键按字符串比对，https://host 与 https://host/
	// 是同一站点，必须统一形式入库，否则同一站点以两条资产并存
	w.URL = CanonicalURL(w.URL)
	// 项目级删除拉黑：被用户删除过的站点（或其所属 IP）不再重新入库
	//（id 返回 0，调用方跳过后续指纹/URL 关联）
	if s.IsWebDeleted(w.ProjectID, w.URL) || (w.IP != "" && s.IsIPDeleted(w.ProjectID, w.IP)) {
		return 0, false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_web(project_id,url,ip,domain,port,protocol,status_code,title,server,content_type,resp_size,certificate,headers,tech,source,first_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		w.ProjectID, w.URL, w.IP, w.Domain, w.Port, w.Protocol, w.StatusCode, w.Title, w.Server, w.ContentType, w.RespSize, w.Certificate, w.Headers, w.Tech, w.Source, NowLocal())
	if err != nil {
		return 0, false, err
	}
	isNew := false
	if n, _ := res.RowsAffected(); n > 0 {
		isNew = true
	} else {
		s.execDB(`UPDATE asset_web SET ip=?,domain=?,port=?,status_code=?,title=?,server=?,content_type=?,resp_size=?,certificate=?,tech=? WHERE project_id=? AND url=?`,
			w.IP, w.Domain, w.Port, w.StatusCode, w.Title, w.Server, w.ContentType, w.RespSize, w.Certificate, w.Tech, w.ProjectID, w.URL)
	}
	var id int64
	s.queryRowDB(`SELECT id FROM asset_web WHERE project_id=? AND url=?`, w.ProjectID, w.URL).Scan(&id)
	return id, isNew, nil
}

func (s *Store) UpsertURL(u model.AssetURL) (bool, error) {
	u.URL = CanonicalURL(u.URL)                      // 根路径补斜杠（与 Web 资产同口径，防同站两键）
	if s.IsAssetDeleted(u.ProjectID, "url", u.URL) { // 项目级删除拉黑：不再入库
		return false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_urls(project_id,web_id,url,method,status_code,content_type,resp_size,source,first_seen) VALUES(?,?,?,?,?,?,?,?,?)`,
		u.ProjectID, u.WebID, u.URL, u.Method, u.StatusCode, u.ContentType, u.RespSize, u.Source, NowLocal())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return true, nil
	}
	_, err = s.execDB(`UPDATE asset_urls SET status_code=?,content_type=?,resp_size=? WHERE project_id=? AND url=?`,
		u.StatusCode, u.ContentType, u.RespSize, u.ProjectID, u.URL)
	return false, err
}

func (s *Store) UpsertFingerprint(f model.AssetFingerprint) error {
	f.WebURL = CanonicalURL(f.WebURL) // 与 Web 资产 URL 同口径归一
	_, err := s.execDB(`INSERT OR IGNORE INTO asset_fingerprints(project_id,web_url,category,name,detail,first_seen) VALUES(?,?,?,?,?,?)`,
		f.ProjectID, f.WebURL, f.Category, f.Name, f.Detail, NowLocal())
	return err
}

// UpsertVuln 漏洞去重: 资产+端口+URL+漏洞ID
// UpsertVuln 漏洞统一入库去重（资产+端口+URL+漏洞ID），返回（库内 ID，是否新增）
func (s *Store) UpsertVuln(v model.Vulnerability) (int64, bool, error) {
	res, err := s.execDB(`INSERT OR IGNORE INTO vulnerabilities(project_id,vuln_id,name,severity,ip,domain,port,url,service,component,description,solution,evidence,request,response,scanner,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.ProjectID, v.VulnID, v.Name, v.Severity, v.IP, v.Domain, v.Port, v.URL, v.Service, v.Component, v.Description, v.Solution, v.Evidence, v.Request, v.Response, v.Scanner, NowLocal(), NowLocal())
	if err != nil {
		return 0, false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		id, _ := res.LastInsertId()
		return id, true, nil
	}
	_, err = s.execDB(`UPDATE vulnerabilities SET last_seen=?, evidence=?, request=?, response=? WHERE project_id=? AND ip=? AND port=? AND url=? AND vuln_id=?`,
		NowLocal(), v.Evidence, v.Request, v.Response, v.ProjectID, v.IP, v.Port, v.URL, v.VulnID)
	if err != nil {
		return 0, false, err
	}
	var id int64
	s.queryRowDB(`SELECT id FROM vulnerabilities WHERE project_id=? AND ip=? AND port=? AND url=? AND vuln_id=?`,
		v.ProjectID, v.IP, v.Port, v.URL, v.VulnID).Scan(&id)
	return id, false, nil
}

// GetVulnerability 漏洞详情（含请求/响应报文）
func (s *Store) GetVulnerability(id int64) (*model.Vulnerability, error) {
	v := &model.Vulnerability{}
	// 时间列按库内约定扫 sql.NullString 再 timeParse：MySQL DSN 为 parseTime=false，
	// datetime 直接 Scan 进 time.Time 会报 unsupported Scan → 详情/标记/AI 研判全 404
	var firstSeen, lastSeen sql.NullString
	err := s.queryRowDB(`SELECT id,project_id,vuln_id,name,severity,ip,domain,port,url,service,component,description,solution,evidence,coalesce(request,''),coalesce(response,''),coalesce(mark,''),scanner,coalesce(ai_mark,''),coalesce(ai_confidence,''),coalesce(ai_reasoning,''),first_seen,last_seen
		FROM vulnerabilities WHERE id=?`, id).
		Scan(&v.ID, &v.ProjectID, &v.VulnID, &v.Name, &v.Severity, &v.IP, &v.Domain, &v.Port, &v.URL,
			&v.Service, &v.Component, &v.Description, &v.Solution, &v.Evidence, &v.Request, &v.Response,
			&v.Mark, &v.Scanner, &v.AIMark, &v.AIConfidence, &v.AIReasoning, &firstSeen, &lastSeen)
	if err != nil {
		return nil, err
	}
	v.FirstSeen = timeParse(firstSeen)
	v.LastSeen = timeParse(lastSeen)
	return v, nil
}

// SetVulnAI AI 研判结果留存（标记照旧写 mark，AI 明细单独留存供详情页展示）
func (s *Store) SetVulnAI(id int64, mark, confidence, reasoning string) error {
	_, err := s.execDB(`UPDATE vulnerabilities SET ai_mark=?, ai_confidence=?, ai_reasoning=? WHERE id=?`, mark, confidence, reasoning, id)
	return err
}

// ---------- 任务 ----------

func (s *Store) CreateTask(t *model.ScanTask) (int64, error) {
	res, err := s.execDB(`INSERT INTO scan_tasks(project_id,name,mode,targets,target_type,ports,status,concurrency,timeout_sec,priority,cron_expr,created_by,scan_interval,phases,weakness_types,subdomain_brute,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ProjectID, t.Name, t.Mode, t.Targets, t.TargetType, t.Ports, "pending", t.Concurrency, t.TimeoutSec, t.Priority, t.CronExpr, t.CreatedBy, t.ScanInterval, t.Phases, t.WeaknessTypes, boolInt(t.SubdomainBrute), NowLocal())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// scanTaskColumns UpdateTask 允许更新的列白名单（列名会拼入 SQL，禁止外部输入）
var scanTaskColumns = map[string]bool{
	"status": true, "progress": true, "error": true, "started_at": true, "ended_at": true,
	"name": true, "targets": true, "mode": true, "ports": true,
	"concurrency": true, "timeout_sec": true, "priority": true, "scan_interval": true,
	"phases": true, "subdomain_brute": true, "weakness_types": true,
}

func (s *Store) UpdateTask(id int64, fields map[string]any) error {
	if len(fields) == 0 {
		return nil
	}
	sets := []string{}
	args := []any{}
	for k, v := range fields {
		if !scanTaskColumns[k] {
			return fmt.Errorf("非法更新字段: %s", k)
		}
		sets = append(sets, k+"=?")
		args = append(args, v)
	}
	args = append(args, id)
	_, err := s.execDB(fmt.Sprintf(`UPDATE scan_tasks SET %s WHERE id=?`, strings.Join(sets, ",")), args...)
	return err
}

func (s *Store) GetTask(id int64) (*model.ScanTask, error) {
	t := &model.ScanTask{}
	var started, ended, created sql.NullString
	var sb int
	err := s.queryRowDB(`SELECT id,project_id,name,mode,targets,target_type,ports,status,progress,concurrency,timeout_sec,priority,coalesce(cron_expr,''),created_by,coalesce(error,''),created_at,started_at,ended_at,coalesce(scan_interval,''),coalesce(phases,''),coalesce(weakness_types,''),coalesce(subdomain_brute,0) FROM scan_tasks WHERE id=?`, id).
		Scan(&t.ID, &t.ProjectID, &t.Name, &t.Mode, &t.Targets, &t.TargetType, &t.Ports, &t.Status, &t.Progress, &t.Concurrency, &t.TimeoutSec, &t.Priority, &t.CronExpr, &t.CreatedBy, &t.Error, &created, &started, &ended, &t.ScanInterval, &t.Phases, &t.WeaknessTypes, &sb)
	t.SubdomainBrute = sb == 1
	if err != nil {
		return nil, err
	}
	t.CreatedAt = timeParse(created)
	if started.Valid {
		if ts := timeParse(started); !ts.IsZero() {
			t.StartedAt = &ts
		}
	}
	if ended.Valid {
		if te := timeParse(ended); !te.IsZero() {
			t.EndedAt = &te
		}
	}
	return t, nil
}

// NextPendingTask 取下一个待执行任务（优先级高者优先）
func (s *Store) NextPendingTask() (int64, bool) {
	var id int64
	err := s.queryRowDB(`SELECT id FROM scan_tasks WHERE status='pending' ORDER BY priority ASC, id ASC LIMIT 1`).Scan(&id)
	if err != nil {
		return 0, false
	}
	return id, true
}

// DeleteTask 删除任务及其日志
func (s *Store) DeleteTask(id int64) error {
	s.execDB(`DELETE FROM scan_logs WHERE task_id=?`, id)
	_, err := s.execDB(`DELETE FROM scan_tasks WHERE id=?`, id)
	return err
}

// LogTask 任务日志落库，并镜像到控制台（console 运行日志：资产采集 / 漏洞引擎全程可见）。
// 合成任务（ID<=0：实时扫描、手动导入触发的检测链）不落库，仅输出控制台。
// stderrf 入库失败告警直写标准错误：绕过 Console 镜像采集器（log.Printf 会被
// 重新镜像入库，DB 故障期间失败告警再入失败队列形成放大回环）
func stderrf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[入库告警] "+format+"\n", args...)
}

func (s *Store) LogTask(taskID int64, level, msg string) {
	tag := ""
	switch level {
	case "warn":
		tag = "[警告]"
	case "error":
		tag = "[错误]"
	}
	if taskID <= 0 {
		log.Printf("[实时扫描]%s %s", tag, msg)
		return
	}
	if _, err := s.execDB(`INSERT INTO scan_logs(task_id,level,message,created_at) VALUES(?,?,?,?)`, taskID, level, msg, NowLocal()); err != nil {
		// 任务日志写入失败不再静默：直写 stderr 留痕（原文一并保留）
		stderrf("任务日志写入失败 task=%d: %v（内容: %.200s）", taskID, err, msg)
	}
	log.Printf("[任务#%d]%s %s", taskID, tag, msg)
}

func (s *Store) TaskLogs(taskID int64, limit int) ([]map[string]any, error) {
	rows, err := s.queryDB(`SELECT * FROM scan_logs WHERE task_id=? ORDER BY id DESC LIMIT ?`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

func (s *Store) AddChange(c model.AssetChange) {
	if _, err := s.execDB(`INSERT INTO asset_changes(project_id,task_id,asset_type,asset,`+"`change`"+`,detail,created_at) VALUES(?,?,?,?,?,?,?)`,
		c.ProjectID, c.TaskID, c.AssetType, c.Asset, c.Change, c.Detail, NowLocal()); err != nil {
		// 变化记录是资产变动的审计轨迹，写入失败不再静默
		stderrf("变化记录写入失败 project=%d %s %s: %v", c.ProjectID, c.Change, c.Asset, err)
	}
}

// RecurringTasks 所有配置了扫描周期的任务
func (s *Store) RecurringTasks() ([]*model.ScanTask, error) {
	rows, err := s.queryDB(`SELECT id FROM scan_tasks WHERE coalesce(scan_interval,'') != '' ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	out := []*model.ScanTask{}
	for _, id := range ids {
		if t, err := s.GetTask(id); err == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

// RequeueTask 周期任务到期重新排队
func (s *Store) RequeueTask(id int64) error {
	_, err := s.execDB(`UPDATE scan_tasks SET status='pending', progress=0, error='' WHERE id=?`, id)
	return err
}

// RecoverOrphanRunning 启动恢复：上次进程退出时仍处于 running 的任务没有存活执行协程，
// 复位为 pending 重新执行（否则永久卡死：轮询只取 pending、周期调度只认 done/failed，
// 周期任务会就此停止周期扫描）。返回恢复的任务 ID。
func (s *Store) RecoverOrphanRunning() []int64 {
	rows, err := s.queryDB(`SELECT id FROM scan_tasks WHERE status='running'`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		s.execDB(`UPDATE scan_tasks SET status='pending', progress=0 WHERE id=?`, id)
		s.LogTask(id, "warn", "检测到进程重启，任务上次被中断：已自动恢复排队重新执行")
	}
	return ids
}

// ClearAssets 清空项目全部资产（各类资产表；web 级联清理其 URL 与指纹；
// 数字资产按 kind 只清对应类别）
func (s *Store) ClearAssets(projectID int64, assetType string) (int64, error) {
	if DigitalKinds[assetType] {
		return s.ClearDigitals(projectID, assetType)
	}
	tableMap := map[string]string{"ip": "asset_ips", "domain": "asset_domains", "port": "asset_ports", "web": "asset_web", "url": "asset_urls"}
	tbl, ok := tableMap[assetType]
	if !ok {
		return 0, fmt.Errorf("无效资产类型: %s", assetType)
	}
	if assetType == "web" {
		// 级联：web 衍生的 URL（web_id 挂钩的）与指纹一并清理；独立导入的 URL（web_id=0）保留
		s.execDB(`DELETE FROM asset_urls WHERE project_id=? AND web_id IN (SELECT id FROM asset_web WHERE project_id=?)`, projectID, projectID)
		s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url IN (SELECT url FROM asset_web WHERE project_id=?)`, projectID, projectID)
	}
	res, err := s.execDB(fmt.Sprintf("DELETE FROM %s WHERE project_id=?", tbl), projectID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	s.InvalidateStats(projectID)
	return n, nil
}

// DeleteWebCascade 删除单个 Web 资产并级联清理其 URL 与指纹，返回删除的 URL 数

// DeleteWebCascade 删除单个 Web 资产并级联清理其 URL 与指纹，返回删除的 URL 数
func (s *Store) DeleteWebCascade(projectID, webID int64) (int64, error) {
	var url string
	if err := s.queryRowDB(`SELECT url FROM asset_web WHERE id=? AND project_id=?`, webID, projectID).Scan(&url); err != nil {
		return 0, err
	}
	if _, err := s.execDB(`DELETE FROM asset_urls WHERE project_id=? AND web_id=?`, projectID, webID); err != nil {
		return 0, err
	}
	s.execDB(`DELETE FROM asset_fingerprints WHERE project_id=? AND web_url=?`, projectID, url)
	res, err := s.execDB(`DELETE FROM asset_web WHERE id=? AND project_id=?`, webID, projectID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) ListChanges(projectID int64, limit int) ([]map[string]any, error) {
	rows, err := s.queryDB(`SELECT * FROM asset_changes WHERE project_id=? ORDER BY id DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

// ListChangesPaged 变化记录分页查询（按 id 倒序），q 匹配资产/详情，typ/change 为可选过滤，返回当前页与总数
func (s *Store) ListChangesPaged(projectID int64, q, typ, change string, limit, offset int) ([]map[string]any, int, error) {
	where, args := `project_id=?`, []any{projectID}
	if q != "" {
		where += ` AND (asset LIKE ? OR detail LIKE ?)`
		args = append(args, "%"+q+"%", "%"+q+"%")
	}
	if typ != "" {
		where += ` AND asset_type=?`
		args = append(args, typ)
	}
	if change != "" {
		where += " AND `change`=?"
		args = append(args, change)
	}
	var total int
	if err := s.queryRowDB(`SELECT COUNT(*) FROM asset_changes WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.queryDB(`SELECT * FROM asset_changes WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	ms, err := scanMaps(rows)
	return ms, total, err
}

// SystemLog 审计日志写入（登录/操作/代理切换等低频记录 → audit_logs；
// Console 运行日志走高频专属表 console_logs，与审计分表互不锁冲突）
func (s *Store) SystemLog(l model.SystemLog) {
	if l.Action == "console" {
		if _, err := s.execDB(`INSERT INTO console_logs(message,created_at) VALUES(?,?)`, l.Result, NowLocal()); err != nil {
			stderrf("Console 日志写入失败: %v", err)
		}
		return
	}
	if _, err := s.execDB(`INSERT INTO audit_logs(username,action,object,client_ip,result,created_at) VALUES(?,?,?,?,?,?)`,
		l.Username, l.Action, l.Object, l.ClientIP, l.Result, NowLocal()); err != nil {
		// 审计日志（登录/清空/配置变更等）写入失败不再静默
		stderrf("审计日志写入失败 action=%s user=%s: %v", l.Action, l.Username, err)
	}
}

func (s *Store) ListSystemLogs(limit int) ([]map[string]any, error) {
	rows, err := s.queryDB(`SELECT * FROM system_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMaps(rows)
}

// ---------- 系统设置 ----------

// GetSetting 读取系统设置（不存在返回空串）
func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.queryRowDB("SELECT `value` FROM settings WHERE `key`=?", key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// SetSetting 写入系统设置（如运行时修改的代理配置）。
// key/value/change 均为 MySQL 关键字，反引号在两种方言下都合法；
// upsert 语法两方言不同，按方言分流。
func (s *Store) SetSetting(key, value string) error {
	if s.dialect == DialectMySQL {
		_, err := s.execDB("INSERT INTO settings(`key`,`value`) VALUES(?,?)"+
			" ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)", key, value)
		return err
	}
	_, err := s.execDB(`INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---------- 统计 / 搜索 ----------

// statsCacheEntry 仪表盘统计短缓存：多表 COUNT/GROUP BY 聚合在 5s 轮询下重复执行，
// 缓存 2 秒（扫描高峰 UI 数据最多滞后 2s，轮询命中率 ~60%）；返回值为共享只读 map
type statsCacheEntry struct {
	data map[string]any
	at   time.Time
}

var (
	statsCacheMu sync.Mutex
	statsCache   = map[int64]statsCacheEntry{}
)

func (s *Store) ProjectStats(projectID int64) (map[string]any, error) {
	statsCacheMu.Lock()
	if e, ok := statsCache[projectID]; ok && time.Since(e.at) < 2*time.Second {
		statsCacheMu.Unlock()
		return e.data, nil
	}
	statsCacheMu.Unlock()
	stats := map[string]any{}
	counts := map[string]string{
		"ips": "asset_ips", "domains": "asset_domains", "ports": "asset_ports",
		"web": "asset_web", "urls": "asset_urls", "vulns": "vulnerabilities",
		"digitals": "asset_digital",
	}
	for k, table := range counts {
		var n int
		if err := s.queryRowDB(fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE project_id=?`, table), projectID).Scan(&n); err != nil {
			return nil, err
		}
		stats[k] = n
	}
	bySev := map[string]any{}
	rows, err := s.queryDB(`SELECT severity, COUNT(*) FROM vulnerabilities WHERE project_id=? GROUP BY severity`, projectID)
	if err == nil {
		for rows.Next() {
			var sev string
			var n int
			rows.Scan(&sev, &n)
			bySev[sev] = n
		}
		rows.Close()
	}
	stats["vuln_by_severity"] = bySev
	// 数字资产按类别计数（小程序/公众号/APP，仪表盘展示）
	digByKind := map[string]any{}
	if drows, err := s.queryDB(`SELECT kind, COUNT(*) FROM asset_digital WHERE project_id=? GROUP BY kind`, projectID); err == nil {
		for drows.Next() {
			var k string
			var n int
			drows.Scan(&k, &n)
			digByKind[k] = n
		}
		drows.Close()
	}
	stats["digital_by_kind"] = digByKind
	// 等级 × 标记 分组计数（仪表盘每行内联实报/误报/未标记细分）
	bySevMarks := map[string]map[string]int{}
	if mrows, err := s.queryDB(`SELECT severity, COALESCE(mark,''), COUNT(*) FROM vulnerabilities WHERE project_id=? GROUP BY severity, mark`, projectID); err == nil {
		for mrows.Next() {
			var sev, mk string
			var n int
			mrows.Scan(&sev, &mk, &n)
			if bySevMarks[sev] == nil {
				bySevMarks[sev] = map[string]int{}
			}
			bySevMarks[sev][mk] = n
		}
		mrows.Close()
	}
	stats["vuln_by_severity_marks"] = bySevMarks
	// 弱点按类型统计 + 未处置（未标记）计数（仪表盘实时展示；弱点按类型分表，
	// 逐表累加，type 值由表名注入——保持与单表时期相同的返回口径）
	wkTotal, wkUnmarked := 0, 0
	byType := map[string]any{}
	byTypeMarks := map[string]map[string]int{}
	wkConfirmed, wkFalse := 0, 0
	for typ := range weaknessTypeBand {
		tbl := weaknessTableOf(typ)
		var t, u, cf, fl int
		s.queryRowDB(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN COALESCE(mark,'')='' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN mark='confirmed' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN mark='false_positive' THEN 1 ELSE 0 END),0)
			FROM `+tbl+` WHERE project_id=?`, projectID).Scan(&t, &u, &cf, &fl)
		wkTotal += t
		wkUnmarked += u
		wkConfirmed += cf
		wkFalse += fl
		if t > 0 {
			byType[typ] = t
		}
		if mrows, err := s.queryDB(`SELECT COALESCE(mark,''), COUNT(*) FROM `+tbl+` WHERE project_id=? GROUP BY mark`, projectID); err == nil {
			for mrows.Next() {
				var mk string
				var n int
				mrows.Scan(&mk, &n)
				if byTypeMarks[typ] == nil {
					byTypeMarks[typ] = map[string]int{}
				}
				byTypeMarks[typ][mk] = n
			}
			mrows.Close()
		}
	}
	stats["weaknesses"] = wkTotal
	stats["weakness_unmarked"] = wkUnmarked
	stats["weakness_by_type"] = byType
	// 类型 × 标记 分组计数（同漏洞口径）
	stats["weakness_by_type_marks"] = byTypeMarks
	var vulnUnmarked int
	s.queryRowDB(`SELECT COUNT(*) FROM vulnerabilities WHERE project_id=? AND COALESCE(mark,'')=''`, projectID).Scan(&vulnUnmarked)
	stats["vuln_unmarked"] = vulnUnmarked
	// 标记维度计数（仪表盘实报/误报/未标记展示，漏洞与弱点各一组）
	var vulnConfirmed, vulnFalse int
	s.queryRowDB(`SELECT COALESCE(SUM(CASE WHEN mark='confirmed' THEN 1 ELSE 0 END),0), COALESCE(SUM(CASE WHEN mark='false_positive' THEN 1 ELSE 0 END),0) FROM vulnerabilities WHERE project_id=?`, projectID).Scan(&vulnConfirmed, &vulnFalse)
	stats["vuln_confirmed"] = vulnConfirmed
	stats["vuln_false_positive"] = vulnFalse
	stats["weakness_confirmed"] = wkConfirmed
	stats["weakness_false_positive"] = wkFalse
	statsCacheMu.Lock()
	statsCache[projectID] = statsCacheEntry{data: stats, at: time.Now()}
	statsCacheMu.Unlock()
	return stats, nil
}

// InvalidateStats 项目数据整体变化（删除项目/清空资产）时失效统计缓存
func (s *Store) InvalidateStats(projectID int64) {
	statsCacheMu.Lock()
	delete(statsCache, projectID)
	statsCacheMu.Unlock()
}

func (s *Store) Search(projectID int64, keyword string) ([]map[string]any, error) {
	kw := "%" + keyword + "%"
	results := []map[string]any{}
	// || 拼接与 CAST AS TEXT 为 SQLite 方言；MySQL 用 CONCAT/CHAR
	portQ := `SELECT ip||':'||port AS value, 'port' AS type FROM asset_ports WHERE project_id=? AND (ip LIKE ? OR CAST(port AS TEXT) LIKE ?)`
	vulnQ := `SELECT name||' @ '||coalesce(url,ip) AS value, 'vulnerability' AS type FROM vulnerabilities WHERE project_id=? AND (name LIKE ? OR vuln_id LIKE ? OR component LIKE ?)`
	digitalQ := `SELECT name||'（'||kind||'）' AS value, 'digital' AS type FROM asset_digital WHERE project_id=? AND (name LIKE ? OR app_id LIKE ? OR wechat_id LIKE ? OR owner LIKE ?)`
	if s.dialect == DialectMySQL {
		portQ = `SELECT CONCAT(ip,':',port) AS value, 'port' AS type FROM asset_ports WHERE project_id=? AND (ip LIKE ? OR port LIKE ?)`
		vulnQ = `SELECT CONCAT(name,' @ ',coalesce(url,ip)) AS value, 'vulnerability' AS type FROM vulnerabilities WHERE project_id=? AND (name LIKE ? OR vuln_id LIKE ? OR component LIKE ?)`
		digitalQ = `SELECT CONCAT(name,'（',kind,'）') AS value, 'digital' AS type FROM asset_digital WHERE project_id=? AND (name LIKE ? OR app_id LIKE ? OR wechat_id LIKE ? OR owner LIKE ?)`
	}
	queries := map[string]string{
		"ip":       `SELECT ip AS value, 'ip' AS type FROM asset_ips WHERE project_id=? AND ip LIKE ?`,
		"domain":   `SELECT domain AS value, 'domain' AS type FROM asset_domains WHERE project_id=? AND domain LIKE ?`,
		"url":      `SELECT url AS value, 'web' AS type FROM asset_web WHERE project_id=? AND (url LIKE ? OR title LIKE ?)`,
		"port":     portQ,
		"vulnerab": vulnQ,
		"digital":  digitalQ,
	}
	for typ, q := range queries {
		args := []any{projectID}
		n := strings.Count(q, "?") - 1
		for i := 0; i < n; i++ {
			args = append(args, kw)
		}
		rows, err := s.queryDB(q, args...)
		if err != nil {
			continue
		}
		ms, _ := scanMaps(rows)
		rows.Close()
		for _, m := range ms {
			m["category"] = typ
			results = append(results, m)
		}
	}
	return results, nil
}

// IPDetail IP 资产详情：关联域名/端口/Web/漏洞（资产关联与画像）
func (s *Store) IPDetail(projectID int64, ip string) (map[string]any, error) {
	out := map[string]any{"ip": ip}
	rows, _ := s.queryDB(`SELECT * FROM asset_ips WHERE project_id=? AND ip=?`, projectID, ip)
	ms, _ := scanMaps(rows)
	rows.Close()
	if len(ms) > 0 {
		out["info"] = ms[0]
	}
	for key, q := range map[string]string{
		"domains":         `SELECT * FROM asset_domains WHERE project_id=? AND ip=?`,
		"ports":           `SELECT * FROM asset_ports WHERE project_id=? AND ip=? ORDER BY port`,
		"web":             `SELECT * FROM asset_web WHERE project_id=? AND ip=?`,
		"vulnerabilities": `SELECT * FROM vulnerabilities WHERE project_id=? AND ip=? ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END`,
	} {
		rows, err := s.queryDB(q, projectID, ip)
		if err != nil {
			return nil, err
		}
		list, _ := scanMaps(rows)
		rows.Close()
		out[key] = list
	}
	return out, nil
}

// migrateTLSTwinCleanup 清理测绘来源的 http 行当同项目已存在 https 孪生行：
// 测绘导入曾把 http://host:port 直接入库（探测层 TLS 重试只覆盖本地探测路径），
// 本地探测随后又生成 https 行——两行并存且 http 行会被每次测绘查询反复写回。
// 现导入侧已加 TLS 探测归一（新数据不再产生 http 行），本迁移清理存量双行
func (s *Store) migrateTLSTwinCleanup() {
	// MySQL 限制：DELETE 目标表不能直接出现在子查询——包一层派生表绕过（SQLite 同样兼容）
	s.execDB(`DELETE FROM asset_web WHERE id IN (
		SELECT id FROM (
			SELECT a.id AS id FROM asset_web a
			WHERE a.protocol='http' AND a.url LIKE 'http://%'
			AND a.source IN ('fofa','quake','shodan','0.zone','zoomeye')
			AND EXISTS (SELECT 1 FROM asset_web b
				WHERE b.project_id = a.project_id
				AND b.url = CONCAT('https://', SUBSTRING(a.url, 8))
				AND b.id <> a.id)
		) t)`)
}
