package engine

import (
	"testing"

	"cysec/internal/config"
	"cysec/internal/model"
	"cysec/internal/store"
)

// 状态机守卫：已取消（收尾中）的执行不可暂停——协程退出后状态会永久卡在 paused；
// 执行协程消失后的 paused 任务，Resume 复位 pending 重新调度（自愈），否则 pollLoop 永不拉起。
func TestPauseGuardAndResumeHeal(t *testing.T) {
	// taskRun 级：isCanceled 语义（Pause 据此拒绝收尾中的执行）
	run := &taskRun{cancel: make(chan struct{}), pause: make(chan struct{}), resume: make(chan struct{})}
	if run.isCanceled() {
		t.Fatal("初始不应视为已取消")
	}
	run.cancelBroadcast()
	if !run.isCanceled() {
		t.Fatal("广播后应视为已取消")
	}
	// 取代暂停：已取消通道下 waitIfPaused 立即返回 true（worker 退出而非 park）
	if !run.waitIfPaused() {
		t.Fatal("已取消的执行 waitIfPaused 应返回退出")
	}

	// Engine 级：执行协程不存在 + 任务 paused → Resume 复位 pending（自愈）
	db, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	const pid int64 = 1
	tid, err := db.CreateTask(&model.ScanTask{ProjectID: pid, Name: "孤儿暂停", Targets: "127.0.0.1", Status: "paused"})
	if err != nil {
		t.Fatalf("造任务: %v", err)
	}
	db.Exec(`UPDATE scan_tasks SET status='paused' WHERE id=?`, tid)

	e := New(db, &config.Config{})
	if err := e.Resume(tid); err != nil {
		t.Fatalf("自愈 Resume 应成功: %v", err)
	}
	task, err := db.GetTask(tid)
	if err != nil || task.Status != "pending" {
		t.Fatalf("应复位 pending: status=%s err=%v", task.Status, err)
	}

	// 非 paused 且不在执行中的任务：Resume 报错且不改状态
	tid2, _ := db.CreateTask(&model.ScanTask{ProjectID: pid, Name: "已完成", Targets: "127.0.0.1"})
	db.Exec(`UPDATE scan_tasks SET status='done' WHERE id=?`, tid2)
	if err := e.Resume(tid2); err == nil {
		t.Fatal("非 paused 任务 Resume 应报错")
	}
	task2, _ := db.GetTask(tid2)
	if task2.Status != "done" {
		t.Fatalf("状态不应被改: %s", task2.Status)
	}
}
