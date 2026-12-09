package store

import (
	"testing"

	"cysec/internal/model"
)

// TestDigitalUpsertDedupe 登记幂等：同类别同唯一标识只保留一行，重复登记刷新字段；
// 唯一标识按 app_id → wechat_id → name 归一
func TestDigitalUpsertDedupe(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	d := model.AssetDigital{ProjectID: 1, Kind: "miniprogram", Name: "充电服务",
		AppID: "wx1234567890abcdef", Owner: "某公司", Description: "v1"}
	id, isNew, err := s.UpsertDigital(d)
	if err != nil || !isNew || id <= 0 {
		t.Fatalf("首次登记: id=%d isNew=%v err=%v", id, isNew, err)
	}
	// 同标识重复登记：不新增，刷新字段
	d.Owner = "某公司（更新）"
	id2, isNew2, err := s.UpsertDigital(d)
	if err != nil || isNew2 || id2 != id {
		t.Fatalf("重复登记: id=%d isNew=%v err=%v", id2, isNew2, err)
	}
	got, err := s.GetDigital(1, id)
	if err != nil {
		t.Fatal(err)
	}
	if got["owner"] != "某公司（更新）" {
		t.Fatalf("重复登记未刷新字段: owner=%v", got["owner"])
	}
	// 仅名称（无 AppID/微信号）：以 name 为唯一标识，同名去重
	d2 := model.AssetDigital{ProjectID: 1, Kind: "app", Name: "口袋校园", Platform: "安卓APK"}
	id3, isNew3, err := s.UpsertDigital(d2)
	if err != nil || !isNew3 {
		t.Fatalf("仅名称登记: err=%v", err)
	}
	id4, isNew4, _ := s.UpsertDigital(d2)
	if isNew4 || id4 != id3 {
		t.Fatalf("仅名称去重失败: id=%d isNew=%v", id4, isNew4)
	}
}

// TestDigitalIdentifierPriority 唯一标识优先级：app_id 优先于 wechat_id 优先于 name
func TestDigitalIdentifierPriority(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := model.AssetDigital{ProjectID: 1, Kind: "official_account", Name: "号A",
		WechatID: "gh_aaaaaaaaaaaa", Owner: "x"}
	if _, isNew, _ := s.UpsertDigital(base); !isNew {
		t.Fatal("首次登记应为新增")
	}
	// 名称变更（微信号相同）：identifier 仍为 wechat_id，刷新而非新增
	base.Name = "号A（改名）"
	if _, isNew, _ := s.UpsertDigital(base); isNew {
		t.Fatal("wechat_id 相同（名称不同）应识别为同一资产行并刷新")
	}
	// 再登记另一微信号：identifier 不同 → 新增
	base.WechatID = "gh_bbbbbbbbbbbb"
	base.Name = "号B"
	if _, isNew, _ := s.UpsertDigital(base); !isNew {
		t.Fatal("identifier 变化应新增")
	}
	if n, _ := s.Count("asset_digital", 1, "", nil); n != 2 {
		t.Fatalf("预期 2 行，实际 %d", n)
	}
}

// TestDigitalListFilter 分页过滤：kind 过滤 + q 模糊匹配
func TestDigitalListFilter(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	items := []model.AssetDigital{
		{ProjectID: 1, Kind: "miniprogram", Name: "充电小程序", AppID: "wx1111111111111111"},
		{ProjectID: 1, Kind: "miniprogram", Name: "缴费小程序", AppID: "wx2222222222222222"},
		{ProjectID: 1, Kind: "official_account", Name: "企业公众号", WechatID: "gh_333333333333"},
		{ProjectID: 1, Kind: "app", Name: "安卓门户", Platform: "安卓APK", Owner: "某集团"},
		{ProjectID: 2, Kind: "app", Name: "别项目的APP"},
	}
	for _, d := range items {
		if _, _, err := s.UpsertDigital(d); err != nil {
			t.Fatal(err)
		}
	}
	// kind 过滤（不含其他项目）
	rows, total, err := s.ListDigitalsPaged(1, "miniprogram", "", 50, 0)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("kind 过滤: total=%d len=%d err=%v", total, len(rows), err)
	}
	// 全类别
	if _, total, _ = s.ListDigitalsPaged(1, "", "", 50, 0); total != 4 {
		t.Fatalf("全类别: total=%d", total)
	}
	// q 匹配 owner
	if _, total, _ = s.ListDigitalsPaged(1, "", "某集团", 50, 0); total != 1 {
		t.Fatalf("q 匹配: total=%d", total)
	}
	// 非法 kind 报错
	if _, _, err = s.ListDigitalsPaged(1, "weixin", "", 50, 0); err == nil {
		t.Fatal("非法 kind 应报错")
	}
}

// TestDigitalDeleteBlacklist 删除即拉黑：删除后 Upsert 被拦截，恢复后可再入库。
// 删除流程与 router.deleteAsset 数字资产路径同口径：先记拉黑再删行。
func TestDigitalDeleteBlacklist(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	d := model.AssetDigital{ProjectID: 1, Kind: "app", Name: "泄露APP", AppID: "com.bad.app"}
	id, _, err := s.UpsertDigital(d)
	if err != nil {
		t.Fatal(err)
	}
	if s.IsAssetDeleted(1, "app", "app:com.bad.app") {
		t.Fatal("删除前不应已拉黑")
	}
	// 记拉黑（router 删除路径同款：DigitalRowKey 产出键）
	row, err := s.GetDigital(1, id)
	if err != nil {
		t.Fatal(err)
	}
	key, detail := DigitalRowKey("app", row)
	if key != "app:com.bad.app" || detail != "泄露APP" {
		t.Fatalf("拉黑键异常: key=%q detail=%q", key, detail)
	}
	s.AddDeletedAssets(1, []model.DeletedAsset{{ProjectID: 1, AssetType: "app", Asset: key, Detail: detail}})
	if _, err := s.execDB(`DELETE FROM asset_digital WHERE id=? AND project_id=?`, id, 1); err != nil {
		t.Fatal(err)
	}
	// 拉黑拦截重新登记
	id2, isNew, err := s.UpsertDigital(d)
	if err != nil || id2 != 0 || isNew {
		t.Fatalf("拉黑后登记应被拦截: id=%d isNew=%v err=%v", id2, isNew, err)
	}
	// 恢复采集后可再入库
	la, _, _ := s.ListDeletedAssets(1, 10, 0)
	if len(la) != 1 {
		t.Fatalf("拉黑记录应 1 条，实际 %d", len(la))
	}
	delID, _ := la[0]["id"].(int64)
	if ok, _ := s.RestoreDeletedAsset(1, delID); !ok {
		t.Fatal("恢复失败")
	}
	if id3, isNew3, _ := s.UpsertDigital(d); id3 == 0 || !isNew3 {
		t.Fatalf("恢复后应可入库: id=%d isNew=%v", id3, isNew3)
	}
}

// TestDigitalUpdateAndClear 编辑重算唯一标识；清空按 kind 只清对应类别
func TestDigitalUpdateAndClear(t *testing.T) {
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	id, _, err := s.UpsertDigital(model.AssetDigital{ProjectID: 1, Kind: "miniprogram", Name: "旧名", AppID: "wx0000000000000001"})
	if err != nil {
		t.Fatal(err)
	}
	// 编辑：改名后 identifier 重算（仍有 app_id，不变）
	ok, err := s.UpdateDigital(1, id, model.AssetDigital{Kind: "miniprogram", Name: "新名", AppID: "wx0000000000000001", Owner: "y"})
	if err != nil || !ok {
		t.Fatalf("编辑: ok=%v err=%v", ok, err)
	}
	got, _ := s.GetDigital(1, id)
	if got["name"] != "新名" || got["owner"] != "y" {
		t.Fatalf("编辑未生效: %v", got)
	}
	// 编辑改 kind：类别可迁移
	if ok, err := s.UpdateDigital(1, id, model.AssetDigital{Kind: "app", Name: "新名", AppID: "wx0000000000000001"}); err != nil || !ok {
		t.Fatalf("改类别: ok=%v err=%v", ok, err)
	}
	// 清空：只清指定 kind
	s.UpsertDigital(model.AssetDigital{ProjectID: 1, Kind: "miniprogram", Name: "保留的小程序"})
	if n, err := s.ClearAssets(1, "app"); err != nil || n != 1 {
		t.Fatalf("按 kind 清空: n=%d err=%v", n, err)
	}
	if _, total, _ := s.ListDigitalsPaged(1, "", "", 50, 0); total != 1 {
		t.Fatalf("其他类别应保留: total=%d", total)
	}
	// 非法 kind 的 Upsert 报错
	if _, _, err := s.UpsertDigital(model.AssetDigital{ProjectID: 1, Kind: "weixin", Name: "x"}); err == nil {
		t.Fatal("非法 kind 应报错")
	}
}
