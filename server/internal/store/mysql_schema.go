// MySQL 建表与增量迁移（schemaMySQL 一次执行、失败不阻断——列已存在等可忽略）。
// 与 SQLite schema 字段一一对应，类型映射：INTEGER→BIGINT、TEXT→VARCHAR/TEXT/LONGTEXT、
// DATETIME 默认值用 CURRENT_TIMESTAMP（MySQL 语义为会话时区当前时间，连接串已固定 Asia/Shanghai）。
package store

import (
	"fmt"
	"log"
	"strings"
)

// schemaMySQL 与 SQLite schema 等价的 MySQL DDL。
// 宽体文本列（报文/规则原文/日志）用 LONGTEXT/MEDIUMTEXT，索引列与唯一键保持同名。
const schemaMySQL = `
CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(128) NOT NULL UNIQUE,
  password VARCHAR(256) NOT NULL,
  role VARCHAR(32) NOT NULL DEFAULT 'viewer',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS tokens (
  token VARCHAR(128) NOT NULL PRIMARY KEY,
  username VARCHAR(128) NOT NULL,
  expires_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS projects (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(256) NOT NULL UNIQUE,
  description TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_ips (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  ip VARCHAR(64) NOT NULL,
  network VARCHAR(64) DEFAULT '',
  alive BIGINT DEFAULT 0,
  probe_method VARCHAR(32) DEFAULT '',
  latency_ms BIGINT DEFAULT 0,
  last_probe DATETIME NULL,
  risk_score BIGINT DEFAULT 0,
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source VARCHAR(64) DEFAULT '',
  UNIQUE KEY uq_ips (project_id, ip)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_domains (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  domain VARCHAR(256) NOT NULL,
  cname VARCHAR(256) DEFAULT '',
  ip VARCHAR(64) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source VARCHAR(64) DEFAULT '',
  UNIQUE KEY uq_domains (project_id, domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_ports (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  ip VARCHAR(64) NOT NULL,
  port INT NOT NULL,
  protocol VARCHAR(16) DEFAULT 'tcp',
  state VARCHAR(16) DEFAULT 'open',
  service VARCHAR(64) DEFAULT '',
  version VARCHAR(256) DEFAULT '',
  banner TEXT,
  category VARCHAR(64) DEFAULT '未知资产',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source VARCHAR(64) DEFAULT '',
  UNIQUE KEY uq_ports (project_id, ip, port, protocol)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_web (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  url VARCHAR(768) NOT NULL,
  ip VARCHAR(64) DEFAULT '',
  domain VARCHAR(256) DEFAULT '',
  port INT DEFAULT 0,
  protocol VARCHAR(16) DEFAULT '',
  status_code INT DEFAULT 0,
  title VARCHAR(512) DEFAULT '',
  server VARCHAR(256) DEFAULT '',
  content_type VARCHAR(256) DEFAULT '',
  resp_size BIGINT DEFAULT 0,
  certificate TEXT,
  headers MEDIUMTEXT,
  tech VARCHAR(512) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  source VARCHAR(64) DEFAULT '',
  UNIQUE KEY uq_web (project_id, url(750))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_urls (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  web_id BIGINT NOT NULL DEFAULT 0,
  url VARCHAR(768) NOT NULL,
  method VARCHAR(16) DEFAULT 'GET',
  status_code INT DEFAULT 0,
  content_type VARCHAR(256) DEFAULT '',
  resp_size BIGINT DEFAULT 0,
  source VARCHAR(64) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_urls (project_id, url(750))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_fingerprints (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  web_url VARCHAR(768) NOT NULL,
  category VARCHAR(64) DEFAULT '',
  name VARCHAR(256) NOT NULL,
  detail VARCHAR(512) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_fps (project_id, web_url(256), category, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS vulnerabilities (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  vuln_id VARCHAR(128) NOT NULL,
  name VARCHAR(512) NOT NULL,
  severity VARCHAR(16) NOT NULL,
  ip VARCHAR(64) DEFAULT '',
  domain VARCHAR(256) DEFAULT '',
  port INT DEFAULT 0,
  url VARCHAR(768) DEFAULT '',
  service VARCHAR(64) DEFAULT '',
  component VARCHAR(256) DEFAULT '',
  description TEXT,
  solution TEXT,
  evidence MEDIUMTEXT,
  scanner VARCHAR(64) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_vulns (project_id, ip, port, url(256), vuln_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scan_tasks (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  name VARCHAR(256) NOT NULL,
  mode VARCHAR(32) DEFAULT 'standard',
  targets MEDIUMTEXT NOT NULL,
  target_type VARCHAR(16) DEFAULT 'ip',
  ports VARCHAR(256) DEFAULT '',
  status VARCHAR(32) DEFAULT 'pending',
  progress INT DEFAULT 0,
  concurrency INT DEFAULT 8,
  timeout_sec INT DEFAULT 5,
  priority INT DEFAULT 5,
  cron_expr VARCHAR(64) DEFAULT '',
  phases VARCHAR(256) DEFAULT '',
  subdomain_brute BIGINT DEFAULT 0,
  created_by VARCHAR(128) DEFAULT '',
  error TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  started_at DATETIME NULL,
  ended_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS scan_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  task_id BIGINT NOT NULL,
  level VARCHAR(16) DEFAULT 'info',
  message TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS asset_changes (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  task_id BIGINT NOT NULL,
  asset_type VARCHAR(32) NOT NULL,
  asset VARCHAR(768) NOT NULL,
  ` + "`change`" + ` VARCHAR(16) NOT NULL,
  detail VARCHAR(512) DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS console_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  message TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_console_created ON console_logs(created_at);
CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(128) DEFAULT '',
  action VARCHAR(64) DEFAULT '',
  object VARCHAR(512) DEFAULT '',
  client_ip VARCHAR(64) DEFAULT '',
  result TEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_audit_action ON audit_logs(action, id);
CREATE TABLE IF NOT EXISTS vuln_rules (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  source VARCHAR(32) NOT NULL,
  rule_id VARCHAR(256) NOT NULL,
  name VARCHAR(512) DEFAULT '',
  severity VARCHAR(16) DEFAULT 'medium',
  tags VARCHAR(512) DEFAULT '',
  description TEXT,
  file_path VARCHAR(768) DEFAULT '',
  supported BIGINT DEFAULT 0,
  enabled BIGINT DEFAULT 1,
  raw MEDIUMTEXT,
  parsed LONGTEXT,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_rules (source, rule_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS settings (
  ` + "`key`" + ` VARCHAR(128) NOT NULL PRIMARY KEY,
  ` + "`value`" + ` LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_rules_sev ON vuln_rules(severity, enabled);
CREATE INDEX idx_ports_ip ON asset_ports(project_id, ip);
CREATE INDEX idx_vuln_proj ON vulnerabilities(project_id, severity);
CREATE INDEX idx_web_proj ON asset_web(project_id);
CREATE INDEX idx_tasks_proj ON scan_tasks(project_id, status);
CREATE INDEX idx_audit_action ON audit_logs(action, id);
CREATE INDEX idx_scanlogs_task ON scan_logs(task_id);
CREATE TABLE IF NOT EXISTS deleted_webs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  url VARCHAR(768) NOT NULL,
  title VARCHAR(512) DEFAULT '',
  deleted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_delweb (project_id, url(750))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_delweb_proj ON deleted_webs(project_id);
CREATE TABLE IF NOT EXISTS deleted_assets (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  asset_type VARCHAR(16) NOT NULL,
  asset VARCHAR(768) NOT NULL,
  detail VARCHAR(512) DEFAULT '',
  deleted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_delasset (project_id, asset_type, asset(750))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_delasset_proj ON deleted_assets(project_id, asset_type);
CREATE TABLE IF NOT EXISTS asset_digital (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT NOT NULL,
  kind VARCHAR(32) NOT NULL,
  identifier VARCHAR(256) NOT NULL,
  name VARCHAR(256) DEFAULT '',
  app_id VARCHAR(256) DEFAULT '',
  wechat_id VARCHAR(128) DEFAULT '',
  fake_id VARCHAR(128) DEFAULT '',
  platform VARCHAR(64) DEFAULT '',
  owner VARCHAR(256) DEFAULT '',
  icp VARCHAR(128) DEFAULT '',
  service_type VARCHAR(128) DEFAULT '',
  code VARCHAR(256) DEFAULT '',
  icon_url VARCHAR(768) DEFAULT '',
  app_url VARCHAR(768) DEFAULT '',
  description TEXT,
  ext_info TEXT,
  source VARCHAR(64) DEFAULT '',
  remark VARCHAR(512) DEFAULT '',
  first_seen DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_updated DATETIME NULL,
  UNIQUE KEY uq_digital (project_id, kind, identifier(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE INDEX idx_digital_proj ON asset_digital(project_id, kind);
`

// mysqlIncremental 增量补列（已存在报错忽略——MySQL 的 ADD COLUMN IF NOT EXISTS 8.0 不支持）
var mysqlIncremental = []string{
	`ALTER TABLE scan_tasks ADD COLUMN scan_interval VARCHAR(16) DEFAULT ''`,
	`ALTER TABLE scan_tasks ADD COLUMN weakness_types VARCHAR(256) DEFAULT ''`,
	`ALTER TABLE vulnerabilities ADD COLUMN request LONGTEXT`,
	`ALTER TABLE vulnerabilities ADD COLUMN response LONGTEXT`,
	`ALTER TABLE vulnerabilities ADD COLUMN mark VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE vulnerabilities ADD COLUMN ai_mark VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE vulnerabilities ADD COLUMN ai_confidence VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE vulnerabilities ADD COLUMN ai_reasoning TEXT`,
	`ALTER TABLE weaknesses ADD COLUMN mark VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE weaknesses ADD COLUMN context MEDIUMTEXT`,
	`ALTER TABLE weaknesses ADD COLUMN ai_mark VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE weaknesses ADD COLUMN ai_confidence VARCHAR(32) DEFAULT ''`,
	`ALTER TABLE weaknesses ADD COLUMN ai_reasoning TEXT`,
	`ALTER TABLE weaknesses ADD COLUMN page_url VARCHAR(768) DEFAULT ''`,
	`ALTER TABLE weaknesses ADD COLUMN page_title VARCHAR(512) DEFAULT ''`,
}

// migrateMySQL MySQL 建表 + 增量补列。schema 按分号拆分为单条 DDL 逐个执行
//（database/sql 不支持一次发多条语句）；表已存在时 CREATE IF NOT EXISTS 静默成功，
// 增量列存在会报 duplicate column——统一忽略该类错误。
func (s *Store) migrateMySQL() error {
	stmts := strings.Split(schemaMySQL, ";")
	// 弱点按类型分表建表（CREATE IF NOT EXISTS，幂等）
	for _, ddl := range weaknessTablesDDL(DialectMySQL) {
		stmts = append(stmts, strings.Split(ddl, ";")...)
	}
	for _, stmt := range stmts {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := s.db.Exec(stmt); err != nil {
			// 重启时索引重复创建报 1061（MySQL 无 CREATE INDEX IF NOT EXISTS），幂等跳过
			if strings.Contains(err.Error(), "Duplicate key name") {
				continue
			}
			return fmt.Errorf("MySQL 建表失败: %v（语句: %.80s…）", err, strings.TrimSpace(stmt))
		}
	}
	for _, q := range mysqlIncremental {
		s.db.Exec(q) // 列已存在忽略；其余错误在建表阶段已暴露
	}
	s.migrateMySQLCharset()
	// 旧弱点单表按类型拆分为独立分表（幂等；需在增量补列后执行——
	// 先保证旧表 ai_mark/page_url 等列齐全，迁移才不丢列）
	s.migrateWeaknessSplit()
	return nil
}

// migrateMySQLCharset 旧库字符集修复：早期版本建的表可能非 utf8mb4，中文证据/详情
// 入库报 Error 1366 Incorrect string value。启动时把库内全部非 utf8mb4 表 CONVERT
// 过来（幂等：已合规的表不出现在待修清单）
func (s *Store) migrateMySQLCharset() {
	rows, err := s.db.Query(`SELECT table_name FROM information_schema.tables
		WHERE table_schema = DATABASE() AND table_collation IS NOT NULL
		  AND table_collation NOT LIKE 'utf8mb4%'`)
	if err != nil {
		return
	}
	var names []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			names = append(names, n)
		}
	}
	rows.Close()
	for _, n := range names {
		if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE `%s` CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci", n)); err == nil {
			log.Printf("[迁移] 表 %s 已转换为 utf8mb4（修复中文入库 Error 1366）", n)
		}
	}
}
