// Package store 方言层：同一份业务 SQL 在 SQLite 与 MySQL 间保持兼容。
// SQLite 与 MySQL 的占位符（?）相同，差异集中在 DDL 语法与少量函数，
// 在此集中翻译，业务文件不感知后端类型。
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// Dialect 当前数据库方言
type Dialect int

const (
	DialectSQLite Dialect = iota
	DialectMySQL
)

// --- MySQL DSN ---

// MySQLConfig 连接参数（界面/config.yaml 可配）
type MySQLConfig struct {
	Host     string `yaml:"host" json:"host"`
	Port     int    `yaml:"port" json:"port"`
	User     string `yaml:"user" json:"user"`
	Password string `yaml:"password" json:"password"`
	Database string `yaml:"database" json:"database"`
}

// DSN go-sql-driver/mysql 连接串：时区东八区、utf8mb4、解析时间为本地串
func (m MySQLConfig) DSN() string {
	host := m.Host
	if host == "" {
		host = "127.0.0.1"
	}
	port := m.Port
	if port == 0 {
		port = 3306
	}
	db := m.Database
	if db == "" {
		db = "cysec"
	}
	return fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=false&loc=Asia%%2FShanghai&timeout=10s&readTimeout=60s&writeTimeout=60s", m.User, m.Password, host, port, db)
}

// OpenMySQL 打开 MySQL 连接并初始化全部数据表
func OpenMySQL(cfg MySQLConfig) (*Store, error) {
	db, err := sql.Open("mysql", cfg.DSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("MySQL 连接失败: %v", err)
	}
	s := &Store{db: db, dialect: DialectMySQL}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// --- SQL 翻译（执行前透明替换） ---

// sqliteOnlyStmts 仅 SQLite 使用的语句在 MySQL 下的等价替换（全字匹配替换，执行前透明应用）
var sqliteToMySQL = [][2]string{
	{"INSERT OR IGNORE INTO", "INSERT IGNORE INTO"},
	{"INSERT OR REPLACE INTO", "REPLACE INTO"},
	// SQLite CAST(x AS TEXT) 在 MySQL 中为非法目标类型（应为 CHAR）；
	// 仅在 MySQL 方言下替换，SQLite 侧保持原句
	{"CAST(port AS TEXT)", "CAST(port AS CHAR)"},
}

// translate 运行时翻译 SQLite 语法到 MySQL。项目内 SQLite 专属写法已收敛为：
// INSERT OR IGNORE（8 处，逐字替换即可）与两条存量修复语句（backfillVulnPackets/
// migrateTimestamps 的 || 拼接与 datetime +8h），后者在 migrate 阶段按方言直接发 MySQL 版，
// 不走本通用通道。
func (s *Store) translate(q string) string {
	if s.dialect == DialectSQLite {
		return q
	}
	for _, pair := range sqliteToMySQL {
		if strings.Contains(q, pair[0]) {
			q = strings.ReplaceAll(q, pair[0], pair[1])
		}
	}
	return q
}
