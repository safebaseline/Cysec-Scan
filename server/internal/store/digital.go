// 数字资产（小程序/公众号/APP）：无法由扫描器自动发现，人工登记管理。
// 字段口径对齐零零信安(0.zone) app 查询返回结构；删除即拉黑——与扫描型资产共用
// deleted_assets 体系（asset_type 存 kind，键形如 "miniprogram:wx1234..."），
// 拉黑后同标识数据不再入库，在"不再采集的资产"中可恢复。
package store

import (
	"fmt"
	"strings"

	"cysec/internal/model"
)

// DigitalKinds 数字资产类别（kind 合法值，与前端资产页三个 tab 一一对应）
var DigitalKinds = map[string]bool{"miniprogram": true, "official_account": true, "app": true}

// digitalIdentifier 归一唯一键：app_id → wechat_id → name 依次取首个非空，
// 保证同类资产重复登记（如仅有名称的小程序）也能去重
func digitalIdentifier(d model.AssetDigital) string {
	for _, v := range []string{strings.TrimSpace(d.AppID), strings.TrimSpace(d.WechatID), strings.TrimSpace(d.Name)} {
		if v != "" {
			return v
		}
	}
	return ""
}

// IsDigitalDeleted 该数字资产是否已被项目级删除（拉黑）
func (s *Store) IsDigitalDeleted(projectID int64, kind, identifier string) bool {
	return s.IsAssetDeleted(projectID, kind, kind+":"+identifier)
}

// UpsertDigital 新增/更新数字资产：identifier 命中已有行则刷新可变字段（幂等登记）。
// 返回 (id, isNew)；kind 非法或唯一标识缺失报错，已拉黑的项目静默拒绝入库。
func (s *Store) UpsertDigital(d model.AssetDigital) (int64, bool, error) {
	d.Name = strings.TrimSpace(d.Name)
	idf := digitalIdentifier(d)
	if !DigitalKinds[d.Kind] || idf == "" {
		return 0, false, fmt.Errorf("无效数字资产: kind 必须为 miniprogram/official_account/app，且名称/AppID/微信号至少填一项")
	}
	if s.IsDigitalDeleted(d.ProjectID, d.Kind, idf) {
		return 0, false, nil
	}
	res, err := s.execDB(`INSERT OR IGNORE INTO asset_digital(project_id,kind,identifier,name,app_id,wechat_id,fake_id,platform,owner,icp,service_type,code,icon_url,app_url,description,ext_info,source,remark,first_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ProjectID, d.Kind, idf, d.Name, d.AppID, d.WechatID, d.FakeID, d.Platform, d.Owner,
		d.ICP, d.ServiceType, d.Code, d.IconURL, d.AppURL, d.Description, d.ExtInfo, d.Source, d.Remark, NowLocal())
	if err != nil {
		return 0, false, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		id, _ := res.LastInsertId()
		return id, true, nil
	}
	// 已存在：刷新字段（identifier 不变，故不参与 UPDATE）
	if _, err := s.execDB(`UPDATE asset_digital SET name=?,app_id=?,wechat_id=?,fake_id=?,platform=?,owner=?,icp=?,service_type=?,code=?,icon_url=?,app_url=?,description=?,ext_info=?,remark=?,last_updated=?
		WHERE project_id=? AND kind=? AND identifier=?`,
		d.Name, d.AppID, d.WechatID, d.FakeID, d.Platform, d.Owner, d.ICP, d.ServiceType, d.Code,
		d.IconURL, d.AppURL, d.Description, d.ExtInfo, d.Remark, NowLocal(), d.ProjectID, d.Kind, idf); err != nil {
		return 0, false, err
	}
	var id int64
	s.queryRowDB(`SELECT id FROM asset_digital WHERE project_id=? AND kind=? AND identifier=?`, d.ProjectID, d.Kind, idf).Scan(&id)
	return id, false, nil
}

// UpdateDigital 按编辑保存（identifier 随 app_id/wechat_id/name 重算；与他人冲突时由
// UNIQUE 约束报错上抛）。返回是否存在。
func (s *Store) UpdateDigital(projectID, id int64, d model.AssetDigital) (bool, error) {
	d.Name = strings.TrimSpace(d.Name)
	idf := digitalIdentifier(d)
	if !DigitalKinds[d.Kind] || idf == "" {
		return false, fmt.Errorf("无效数字资产: kind 必须为 miniprogram/official_account/app，且名称/AppID/微信号至少填一项")
	}
	res, err := s.execDB(`UPDATE asset_digital SET kind=?,identifier=?,name=?,app_id=?,wechat_id=?,fake_id=?,platform=?,owner=?,icp=?,service_type=?,code=?,icon_url=?,app_url=?,description=?,ext_info=?,remark=?,last_updated=?
		WHERE id=? AND project_id=?`,
		d.Kind, idf, d.Name, d.AppID, d.WechatID, d.FakeID, d.Platform, d.Owner, d.ICP, d.ServiceType,
		d.Code, d.IconURL, d.AppURL, d.Description, d.ExtInfo, d.Remark, NowLocal(), id, projectID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetDigital 单条详情
func (s *Store) GetDigital(projectID, id int64) (map[string]any, error) {
	rows, err := s.QueryPage("asset_digital", projectID, "id=?", []any{id}, "", 1, 0)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}
	return rows[0], nil
}

// ListDigitalsPaged 数字资产分页：kind 可选过滤（空=全部类别），q 匹配
// 名称/AppID/微信号/主体/备案号/简介
func (s *Store) ListDigitalsPaged(projectID int64, kind, q string, limit, offset int) ([]map[string]any, int, error) {
	where, args := "", []any{}
	if kind != "" {
		if !DigitalKinds[kind] {
			return nil, 0, fmt.Errorf("无效数字资产类别: %s", kind)
		}
		where, args = "kind=?", append(args, kind)
	}
	if qq := strings.TrimSpace(q); qq != "" {
		kw := "%" + qq + "%"
		if where != "" {
			where += " AND "
		}
		where += `(name LIKE ? OR app_id LIKE ? OR wechat_id LIKE ? OR owner LIKE ? OR icp LIKE ? OR description LIKE ?)`
		args = append(args, kw, kw, kw, kw, kw, kw)
	}
	total, err := s.Count("asset_digital", projectID, where, args)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.QueryPage("asset_digital", projectID, where, args, "id DESC", limit, offset)
	if err != nil {
		return nil, 0, err
	}
	return rows, total, nil
}

// ClearDigitals 清空项目某类别（或全部类别，kind 空）的数字资产，返回清除条数
func (s *Store) ClearDigitals(projectID int64, kind string) (int64, error) {
	q, args := `DELETE FROM asset_digital WHERE project_id=?`, []any{projectID}
	if kind != "" {
		if !DigitalKinds[kind] {
			return 0, fmt.Errorf("无效数字资产类别: %s", kind)
		}
		q += ` AND kind=?`
		args = append(args, kind)
	}
	res, err := s.execDB(q, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	s.InvalidateStats(projectID)
	return n, nil
}

// DigitalRowKey 资产行 → 拉黑键/详情（router 删除路径复用）
func DigitalRowKey(kind string, row map[string]any) (key, detail string) {
	idf, _ := row["identifier"].(string)
	name, _ := row["name"].(string)
	return kind + ":" + idf, name
}
