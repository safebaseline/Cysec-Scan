// 项目级已删除资产（删除即拉黑，全类型 ip/domain/port/web/url）：
// 用户在资产管理页删除的资产记录在 deleted_assets 表，后续采集/扫描命中同资产
// 不再入库（各 Upsert 入口拦截）；界面可查看"不再采集的资产"并按条恢复采集。
// 注意：仅用户主动删除才记录——存活检测自动退库、过滤规则清理不拉黑。
package store

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"cysec/internal/model"
)

// PortKey 端口资产的拉黑键（与资产行一一对应）
func PortKey(ip string, port int, protocol string) string {
	if protocol == "" {
		protocol = "tcp"
	}
	return fmt.Sprintf("%s:%d/%s", ip, port, protocol)
}

// ParsePortKey 解析端口拉黑键 "ip:port/proto"（proto 可省略默认 tcp）
func ParsePortKey(key string) (ip string, port int, protocol string, ok bool) {
	slash := strings.LastIndex(key, "/")
	protocol = "tcp"
	if slash >= 0 {
		protocol = strings.ToLower(strings.TrimSpace(key[slash+1:]))
		key = key[:slash]
	}
	colon := strings.LastIndex(key, ":")
	if colon <= 0 || colon == len(key)-1 {
		return "", 0, "", false
	}
	ip = strings.TrimSpace(key[:colon])
	p, err := strconv.Atoi(strings.TrimSpace(key[colon+1:]))
	if err != nil || p < 1 || p > 65535 || net.ParseIP(ip) == nil || protocol == "" {
		return "", 0, "", false
	}
	return ip, p, protocol, true
}

// AddDeletedAssets 批量记录已删除资产（同键重复静默忽略），返回新增条数。
// web/url 键做根斜杠归一（与资产唯一键同口径）：拉黑任一写法都拦得住两种形式的入库。
func (s *Store) AddDeletedAssets(projectID int64, items []model.DeletedAsset) int {
	n := 0
	for _, it := range items {
		if it.Asset == "" || it.AssetType == "" {
			continue
		}
		if it.AssetType == "web" || it.AssetType == "url" {
			it.Asset = CanonicalURL(it.Asset)
		}
		res, err := s.execDB(`INSERT OR IGNORE INTO deleted_assets(project_id,asset_type,asset,detail,deleted_at) VALUES(?,?,?,?,?)`,
			projectID, it.AssetType, it.Asset, it.Detail, NowLocal())
		if err == nil {
			if k, _ := res.RowsAffected(); k > 0 {
				n++
			}
		}
	}
	return n
}

// IsAssetDeleted 该资产是否已被项目级删除（拉黑）
func (s *Store) IsAssetDeleted(projectID int64, assetType, asset string) bool {
	var one int
	return s.queryRowDB(`SELECT 1 FROM deleted_assets WHERE project_id=? AND asset_type=? AND asset=?`,
		projectID, assetType, asset).Scan(&one) == nil
}

// ListDeletedAssets 删除记录分页（按删除时间倒序）
func (s *Store) ListDeletedAssets(projectID int64, limit, offset int) ([]map[string]any, int, error) {
	var total int
	if err := s.queryRowDB(`SELECT COUNT(*) FROM deleted_assets WHERE project_id=?`, projectID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.queryDB(`SELECT id,asset_type,asset,detail,deleted_at FROM deleted_assets WHERE project_id=? ORDER BY id DESC LIMIT ? OFFSET ?`,
		projectID, limit, offset)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	ms, err := scanMaps(rows)
	return ms, total, err
}

// RestoreDeletedAsset 恢复采集：移除单条删除记录（下次扫描重新入库）
func (s *Store) RestoreDeletedAsset(projectID, id int64) (bool, error) {
	res, err := s.execDB(`DELETE FROM deleted_assets WHERE project_id=? AND id=?`, projectID, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClearDeletedAssets 清空项目的全部删除记录（全部恢复采集），返回清除条数
func (s *Store) ClearDeletedAssets(projectID int64) (int64, error) {
	res, err := s.execDB(`DELETE FROM deleted_assets WHERE project_id=?`, projectID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// IsWebDeleted 该 URL 是否已被项目级删除（Web 拉黑；含旧版 deleted_webs 记录）。
// 入参做根斜杠归一，保证拉黑 https://host 与 https://host/ 任一写法都拦得住。
func (s *Store) IsWebDeleted(projectID int64, url string) bool {
	url = CanonicalURL(url)
	if s.IsAssetDeleted(projectID, "web", url) {
		return true
	}
	var one int
	return s.queryRowDB(`SELECT 1 FROM deleted_webs WHERE project_id=? AND url=?`, projectID, url).Scan(&one) == nil
}

// IsIPDeleted IP 是否已拉黑（端口/Web 入库按 IP 级联判定，与删除 IP 时级联清端口同口径）
func (s *Store) IsIPDeleted(projectID int64, ip string) bool {
	return s.IsAssetDeleted(projectID, "ip", ip)
}

// migrateLegacyDeletedWebs 旧版 deleted_webs（仅 Web）一次性并入统一 deleted_assets（幂等）
func (s *Store) migrateLegacyDeletedWebs() {
	s.execDB(`INSERT OR IGNORE INTO deleted_assets(project_id,asset_type,asset,detail,deleted_at)
		SELECT project_id,'web',url,title,deleted_at FROM deleted_webs`)
}
