// 存量重复资产合并（一次性，幂等）：
// 根路径缺斜杠的 URL（https://host）与规范形式（https://host/）在唯一键下曾作为
// 两条记录并存；启动时统一为规范形式——已有规范孪生时合并（子表引用改指保留行）后删除
// 重复行，否则原地补斜杠。覆盖 asset_web（含 asset_urls.web_id 改指）、asset_urls、
// asset_fingerprints.web_url。弱点表已按类型拆分且入库时归一，无需此处处理。
package store

import "log"

// migrateCanonicalSlashURLs 见文件头说明；逐表处理，单行失败跳过不阻断启动
func (s *Store) migrateCanonicalSlashURLs() {
	merged, fixed := s.mergeWebSlashDupes()
	if n := s.mergeSlashDupesSimple("asset_urls", "url"); n > 0 {
		merged += n
	}
	if n := s.mergeFingerprintSlashDupes(); n > 0 {
		merged += n
	}
	if merged > 0 || fixed > 0 {
		log.Printf("[迁移] URL 根斜杠归一完成：合并重复资产 %d 条、补斜杠 %d 条", merged, fixed)
	}
}

// mergeWebSlashDupes asset_web：无斜杠行有规范孪生时把 asset_urls.web_id 改指孪生并删行；无孪生则补斜杠
func (s *Store) mergeWebSlashDupes() (merged, fixed int) {
	rows, err := s.queryDB(`SELECT id, project_id, url FROM asset_web`)
	if err != nil {
		return 0, 0
	}
	defer rows.Close()
	type job struct {
		id, pid int64
		url     string
	}
	var jobs []job
	for rows.Next() {
		var j job
		if rows.Scan(&j.id, &j.pid, &j.url) == nil {
			if CanonicalURL(j.url) != j.url {
				jobs = append(jobs, j)
			}
		}
	}
	rows.Close()
	for _, j := range jobs {
		canonical := CanonicalURL(j.url)
		var twin int64
		err := s.queryRowDB(`SELECT id FROM asset_web WHERE project_id=? AND url=?`, j.pid, canonical).Scan(&twin)
		if err == nil && twin != j.id && twin > 0 {
			// 孪生保留：URL 子表引用改指保留行，删除重复行
			s.execDB(`UPDATE asset_urls SET web_id=? WHERE project_id=? AND web_id=?`, twin, j.pid, j.id)
			if _, err := s.execDB(`DELETE FROM asset_web WHERE id=?`, j.id); err == nil {
				merged++
			}
			continue
		}
		if _, err := s.execDB(`UPDATE asset_web SET url=? WHERE id=? AND project_id=?`, canonical, j.id, j.pid); err == nil {
			fixed++
		}
	}
	return merged, fixed
}

// mergeSlashDupesSimple 单列唯一键表（asset_urls：project_id+url）：孪生在则删行，否则补斜杠
func (s *Store) mergeSlashDupesSimple(table, col string) int {
	rows, err := s.queryDB(`SELECT id, project_id, ` + col + ` FROM ` + table)
	if err != nil {
		return 0
	}
	defer rows.Close()
	type job struct {
		id, pid int64
		val     string
	}
	var jobs []job
	for rows.Next() {
		var j job
		if rows.Scan(&j.id, &j.pid, &j.val) == nil {
			if CanonicalURL(j.val) != j.val {
				jobs = append(jobs, j)
			}
		}
	}
	rows.Close()
	merged := 0
	for _, j := range jobs {
		canonical := CanonicalURL(j.val)
		var twin int64
		err := s.queryRowDB(`SELECT id FROM `+table+` WHERE project_id=? AND `+col+`=?`, j.pid, canonical).Scan(&twin)
		if err == nil && twin != j.id && twin > 0 {
			if _, err := s.execDB(`DELETE FROM `+table+` WHERE id=?`, j.id); err == nil {
				merged++
			}
			continue
		}
		s.execDB(`UPDATE `+table+` SET `+col+`=? WHERE id=? AND project_id=?`, canonical, j.id, j.pid)
	}
	return merged
}

// mergeFingerprintSlashDupes 指纹表（project_id+web_url+category+name 唯一）：web_url 归一并合并
func (s *Store) mergeFingerprintSlashDupes() int {
	rows, err := s.queryDB(`SELECT id, project_id, web_url, category, name FROM asset_fingerprints`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	type job struct {
		id, pid        int64
		webURL, cat, n string
	}
	var jobs []job
	for rows.Next() {
		var j job
		if rows.Scan(&j.id, &j.pid, &j.webURL, &j.cat, &j.n) == nil {
			if CanonicalURL(j.webURL) != j.webURL {
				jobs = append(jobs, j)
			}
		}
	}
	rows.Close()
	merged := 0
	for _, j := range jobs {
		canonical := CanonicalURL(j.webURL)
		var twin int64
		err := s.queryRowDB(`SELECT id FROM asset_fingerprints WHERE project_id=? AND web_url=? AND category=? AND name=?`,
			j.pid, canonical, j.cat, j.n).Scan(&twin)
		if err == nil && twin != j.id && twin > 0 {
			if _, err := s.execDB(`DELETE FROM asset_fingerprints WHERE id=?`, j.id); err == nil {
				merged++
			}
			continue
		}
		s.execDB(`UPDATE asset_fingerprints SET web_url=? WHERE id=? AND project_id=?`, canonical, j.id, j.pid)
	}
	return merged
}
