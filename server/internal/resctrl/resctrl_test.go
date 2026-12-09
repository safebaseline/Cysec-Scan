package resctrl

import (
	"runtime"
	"testing"
)

// 应用与恢复：各字段 0 = Go 默认；软内存上限按系统内存百分比换算（保底 256MB）；返回值为实际生效值
func TestApplyLimits(t *testing.T) {
	orig := runtime.GOMAXPROCS(0)
	defer Apply(Limits{}) // 恢复默认

	total := TotalMemMB()
	if total <= 0 {
		t.Skipf("系统内存未识别（total=%d），跳过百分比语义断言", total)
	}

	// 百分比语义：30% → 系统内存 × 30%，低于 256MB 抬到下限
	applied := Apply(Limits{MemoryLimitPct: 30, GCPercent: 50, MaxProcs: 2})
	wantMB := int(total) * 30 / 100
	if wantMB < 256 {
		wantMB = 256
	}
	if applied.MemoryLimitPct != 30 || applied.MemoryLimitMB != wantMB || applied.GCPercent != 50 || applied.MaxProcs != 2 {
		t.Fatalf("生效值: %+v（期望 pct=30 mb=%d）", applied, wantMB)
	}
	if runtime.GOMAXPROCS(0) != 2 {
		t.Fatalf("GOMAXPROCS 未生效: %d", runtime.GOMAXPROCS(0))
	}
	s := Snapshot()
	if s.MemoryLimitMB != int64(wantMB) || s.GCPercent != 50 || s.MaxProcs != 2 {
		t.Fatalf("运行时实际值: %+v", s)
	}
	if s.TotalMemMB != total {
		t.Fatalf("系统内存: %d != %d", s.TotalMemMB, total)
	}

	// 保护下限：百分比换算低于 256MB 抬升；GOGC 10 / 并行 2（保证检测引擎运转，不影响检测效果）
	applied = Apply(Limits{MemoryLimitPct: 1, GCPercent: 1, MaxProcs: 1})
	lowMB := int(total) / 100
	if lowMB < 256 {
		lowMB = 256
	}
	if applied.MemoryLimitMB != lowMB || applied.GCPercent != 10 || applied.MaxProcs != 2 {
		t.Fatalf("下限抬升: %+v（期望 mb=%d）", applied, lowMB)
	}

	// 超上限百分比收敛到 95
	if applied = Apply(Limits{MemoryLimitPct: 200}); applied.MemoryLimitPct != 95 {
		t.Fatalf("百分比应收敛 95: %+v", applied)
	}

	// 旧版绝对值自动换算为百分比（512MB → 按系统内存取整百分比，保底 256MB）
	applied = Apply(Limits{MemoryLimitMB: 512})
	wantPct := 512 * 100 / int(total)
	if wantPct < 1 {
		wantPct = 1
	}
	if wantPct > 95 {
		wantPct = 95
	}
	wantMB = int(total) * wantPct / 100
	if wantMB < 256 {
		wantMB = 256
	}
	if applied.MemoryLimitPct != wantPct || applied.MemoryLimitMB != wantMB {
		t.Fatalf("旧值换算: %+v（期望 pct=%d mb=%d, total=%d）", applied, wantPct, wantMB, total)
	}

	// 全 0 恢复默认
	applied = Apply(Limits{})
	if applied != (Limits{}) {
		t.Fatalf("应恢复默认: %+v", applied)
	}
	if runtime.GOMAXPROCS(0) != orig && runtime.GOMAXPROCS(0) != numCPU() {
		t.Fatalf("GOMAXPROCS 应回到默认: %d", runtime.GOMAXPROCS(0))
	}
	if s := Snapshot(); s.MemoryLimitMB != -1 || s.GCPercent != 100 {
		t.Fatalf("默认应为 无限制/GOGC100: %+v", s)
	}
}
