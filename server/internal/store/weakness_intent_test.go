package store

import (
	"testing"

	"cysec/internal/model"
)

// 项目级弱点检测意图：存在勾选弱点阶段的任务或旧版 standard/deep 任务才视为需要弱点检测；
// 仅勾选采集/端口/漏洞的任务不触发（实时扫描合成任务据此跳过弱点，修复未勾选仍产出记录）
func TestProjectWantsWeaknessScan(t *testing.T) {
	s, err := Open(t.TempDir()+"/t.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer s.Close()
	mk := func(name, mode, phases string) int64 {
		id, err := s.CreateTask(&model.ScanTask{ProjectID: 1, Name: name, Mode: mode, Targets: "127.0.0.1", Phases: phases})
		if err != nil {
			t.Fatalf("造任务 %s: %v", name, err)
		}
		return id
	}
	// 项目 1：仅采集+端口（用户场景：未勾弱点）
	mk("collect-only", "custom", "collect,portscan")
	if s.ProjectWantsWeaknessScan(1) {
		t.Fatal("未勾选弱点不应视为需要弱点检测")
	}
	// 项目 1：加入勾选弱点的任务 → true
	mk("with-weak", "custom", "collect,weakness")
	if !s.ProjectWantsWeaknessScan(1) {
		t.Fatal("勾选弱点应视为需要弱点检测")
	}
	// 项目 2：旧版 standard（空 phases，语义含弱点）→ true
	s.CreateTask(&model.ScanTask{ProjectID: 2, Name: "legacy", Mode: "standard", Targets: "127.0.0.1"})
	if !s.ProjectWantsWeaknessScan(2) {
		t.Fatal("旧版 standard 应视为需要弱点检测")
	}
	// 项目 3：quick 模式空 phases → 不含弱点
	s.CreateTask(&model.ScanTask{ProjectID: 3, Name: "quick", Mode: "quick", Targets: "127.0.0.1"})
	if s.ProjectWantsWeaknessScan(3) {
		t.Fatal("quick 模式不含弱点检测")
	}
	// 空项目 → false
	if s.ProjectWantsWeaknessScan(99) {
		t.Fatal("无任务项目不应需要弱点检测")
	}
}
