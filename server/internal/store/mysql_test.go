// MySQL 方言单元测试（翻译层 + schema 完整性；无需真实 MySQL 实例）
package store

import (
	"strings"
	"testing"
)

// 翻译层：OR IGNORE 替换、SQLite 语句直通
func TestTranslateMySQL(t *testing.T) {
	s := &Store{dialect: DialectMySQL}
	q := "INSERT OR IGNORE INTO weaknesses(project_id) VALUES(?)"
	if got := s.translate(q); !strings.Contains(got, "INSERT IGNORE INTO weaknesses") {
		t.Fatalf("OR IGNORE 未替换: %q", got)
	}
	// OR REPLACE -> REPLACE INTO（tokens 会话写入路径）
	if got := s.translate("INSERT OR REPLACE INTO tokens(token) VALUES(?)"); !strings.Contains(got, "REPLACE INTO tokens") || strings.Contains(got, "INSERT OR") {
		t.Fatalf("OR REPLACE 未替换: %q", got)
	}
	// 普通 SELECT 不受影响
	if got := s.translate("SELECT * FROM asset_web WHERE id=?"); got != "SELECT * FROM asset_web WHERE id=?" {
		t.Fatalf("普通语句被误改: %q", got)
	}
	// SQLite 方言直通
	sq := &Store{dialect: DialectSQLite}
	if got := sq.translate(q); got != q {
		t.Fatalf("SQLite 语句不应改动: %q", got)
	}
}

// MySQL schema 关键要素：全部表存在、AUTO_INCREMENT 主键、唯一键、settings 反引号、
// 弱点按类型分表（6 张 weakness_* 由 weaknessTablesDDL 生成，单表 weaknesses 已移除）
func TestSchemaMySQL(t *testing.T) {
	tables := []string{"users", "tokens", "projects", "asset_ips", "asset_domains",
		"asset_ports", "asset_web", "asset_urls", "asset_fingerprints", "vulnerabilities",
		"scan_tasks", "scan_logs", "asset_changes", "console_logs", "audit_logs", "vuln_rules", "settings"}
	for _, tb := range tables {
		if !strings.Contains(schemaMySQL, "CREATE TABLE IF NOT EXISTS "+tb+" ") {
			t.Errorf("MySQL schema 缺表: %s", tb)
		}
	}
	if strings.Contains(schemaMySQL, "CREATE TABLE IF NOT EXISTS weaknesses ") {
		t.Error("弱点单表应已移除（按类型分表）")
	}
	// 分表 DDL 覆盖全部 6 类型（含 2 个泄露类型）
	ddlAll := strings.Join(weaknessTablesDDL(DialectMySQL), "\n")
	for _, wt := range []string{"darklink", "brokenlink", "sensword", "wih", "codeleak", "panleak"} {
		if !strings.Contains(ddlAll, "weakness_"+wt+" ") {
			t.Errorf("分表 DDL 缺: weakness_%s", wt)
		}
	}
	if !strings.Contains(ddlAll, "UNIQUE KEY uq_weak") || !strings.Contains(ddlAll, "AUTO_INCREMENT") {
		t.Error("分表 DDL 缺唯一键/自增主键")
	}
	if strings.Contains(schemaMySQL, "AUTOINCREMENT") || strings.Contains(schemaMySQL, "INTEGER PRIMARY KEY") {
		t.Error("MySQL schema 残留 SQLite 语法")
	}
	if !strings.Contains(schemaMySQL, "`key`") || !strings.Contains(schemaMySQL, "`value`") {
		t.Error("settings 表保留字未用反引号")
	}
	for _, key := range []string{"uq_ips", "uq_domains", "uq_ports", "uq_web", "uq_vulns"} {
		if !strings.Contains(schemaMySQL, key) {
			t.Errorf("缺少唯一键 %s", key)
		}
	}
	// 与 SQLite schema 列数抽样对齐（核心表关键列在两种方言都存在）
	for _, col := range []string{"weakness_types", "scan_interval", "ai_mark", "ai_reasoning", "page_url"} {
		if strings.Contains(schemaMySQL, col) {
			continue
		}
		// 这些在增量列里
		found := false
		for _, q := range mysqlIncremental {
			if strings.Contains(q, col) {
				found = true
			}
		}
		if !strings.Contains(ddlAll, col) && !found {
			t.Errorf("列 %s 在 schema/分表/增量列中均缺失", col)
		}
	}
}

// DSN 组装：默认端口/库名、时区参数
func TestMySQLDSN(t *testing.T) {
	c := MySQLConfig{User: "cysec", Password: "p@ss"}
	dsn := c.DSN()
	if !strings.Contains(dsn, "tcp(127.0.0.1:3306)/cysec") {
		t.Fatalf("默认主机端口库: %s", dsn)
	}
	if !strings.Contains(dsn, "loc=Asia%2FShanghai") {
		t.Fatalf("缺时区: %s", dsn)
	}
	c2 := MySQLConfig{Host: "mysql", Port: 3307, User: "u", Password: "x", Database: "other"}
	if d2 := c2.DSN(); !strings.Contains(d2, "tcp(mysql:3307)/other") {
		t.Fatalf("自定义参数: %s", d2)
	}
}
