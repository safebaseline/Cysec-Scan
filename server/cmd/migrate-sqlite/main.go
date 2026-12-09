// sqlite→mysql 数据迁移工具：读源 SQLite 库全表数据，参数化写入目标 MySQL。
// 用法：go run ./cmd/migrate-sqlite -sqlite <路径> -mysql-dsn <DSN>
//
// 安全说明：表名/列名全部来自下方代码内写死的白名单常量（非用户输入），
// 用户仅提供文件路径与 DSN，二者不参与 SQL 拼接；数据行一律走占位符参数化写入。
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"log"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/ncruces/go-sqlite3"
)

// 迁移表清单（表名/列名为代码内白名单常量，非外部输入；行数据走占位符）
var tables = []struct {
	name    string
	cols    string
	orderBy string
}{
	{"users", "id,username,password,role,created_at", "id"},
	{"tokens", "token,username,expires_at", "token"},
	{"projects", "id,name,description,created_at", "id"},
	{"asset_ips", "id,project_id,ip,network,alive,probe_method,latency_ms,last_probe,risk_score,first_seen,source", "id"},
	{"asset_domains", "id,project_id,domain,cname,ip,first_seen,source", "id"},
	{"asset_ports", "id,project_id,ip,port,protocol,state,service,version,banner,category,first_seen,source", "id"},
	{"asset_web", "id,project_id,url,ip,domain,port,protocol,status_code,title,server,content_type,resp_size,certificate,headers,tech,first_seen,source", "id"},
	{"asset_urls", "id,project_id,web_id,url,method,status_code,content_type,resp_size,source,first_seen", "id"},
	{"asset_fingerprints", "id,project_id,web_url,category,name,detail,first_seen", "id"},
	{"vulnerabilities", "id,project_id,vuln_id,name,severity,ip,domain,port,url,service,component,description,solution,evidence,scanner,first_seen,last_seen,request,response,mark,ai_mark,ai_confidence,ai_reasoning", "id"},
	{"scan_tasks", "id,project_id,name,mode,targets,target_type,ports,status,progress,concurrency,timeout_sec,priority,cron_expr,phases,subdomain_brute,created_by,error,created_at,started_at,ended_at,scan_interval,weakness_types", "id"},
	{"scan_logs", "id,task_id,level,message,created_at", "id"},
	{"asset_changes", "id,project_id,task_id,asset_type,asset,`change`,detail,created_at", "id"},
	{"system_logs", "id,username,action,object,client_ip,result,created_at", "id"},
	{"vuln_rules", "id,source,rule_id,name,severity,tags,description,file_path,supported,enabled,raw,parsed,created_at,updated_at", "id"},
	{"settings", "`key`,`value`", "`key`"},
	{"weaknesses", "id,project_id,task_id,web_url,page_url,page_title,type,url,anchor,status_code,detail,severity,evidence,context,mark,created_at,ai_mark,ai_confidence,ai_reasoning", "id"},
}

func main() {
	sqlitePath := flag.String("sqlite", "data/cysec.db", "源 SQLite 库路径")
	dsn := flag.String("mysql-dsn", "", "目标 MySQL DSN（cysec:pass@tcp(host:3306)/cysec?charset=utf8mb4）")
	flag.Parse()
	if *dsn == "" {
		log.Fatal("需要 -mysql-dsn")
	}

	src, err := sql.Open("sqlite3", "file:"+*sqlitePath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		log.Fatalf("打开 SQLite: %v", err)
	}
	defer src.Close()
	dst, err := sql.Open("mysql", *dsn)
	if err != nil {
		log.Fatalf("打开 MySQL: %v", err)
	}
	defer dst.Close()
	if err := dst.Ping(); err != nil {
		log.Fatalf("连接 MySQL: %v", err)
	}

	total := 0
	for _, t := range tables {
		// 表名/列名来自上方白名单常量，非用户输入；行值全部占位符绑定
		rows, err := src.Query(fmt.Sprintf("SELECT %s FROM %s ORDER BY %s", t.cols, t.name, t.orderBy))
		if err != nil {
			log.Printf("[跳过] %s: %v", t.name, err)
			continue
		}
		cols, _ := rows.Columns()
		n := 0
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
		stmt, err := dst.Prepare(fmt.Sprintf("INSERT IGNORE INTO %s (%s) VALUES (%s)", t.name, t.cols, placeholders))
		if err != nil {
			rows.Close()
			log.Printf("[跳过] %s prepare: %v", t.name, err)
			continue
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for rows.Next() {
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				log.Printf("[行错误] %s: %v", t.name, err)
				continue
			}
			// MySQL DATETIME 不接受空串：NULL 化（列名来自白名单）
			for i, c := range cols {
				if s, ok := vals[i].(string); ok && s == "" && strings.HasSuffix(c, "_at") {
					vals[i] = nil
				}
			}
			if _, err := stmt.Exec(vals...); err != nil {
				log.Printf("[写错误] %s: %v", t.name, err)
			}
			n++
		}
		rows.Close()
		stmt.Close()
		total += n
		log.Printf("[迁移] %s: %d 行", t.name, n)
	}
	log.Printf("完成，共 %d 行", total)
}
