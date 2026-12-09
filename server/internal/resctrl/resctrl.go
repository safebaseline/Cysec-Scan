// Package resctrl 运行资源调控（内存/CPU 优化机制）：
//   - 软内存上限（debug.SetMemoryLimit / GOMEMLIMIT）
//   - GC 触发比例（debug.SetGCPercent / GOGC）
//   - 并行线程数（runtime.GOMAXPROCS）
//
// 配置随启动应用；系统设置界面可热调并持久化（settings 表 resctrl 键）。
package resctrl

import (
	"math"
	"runtime"
	"runtime/debug"
	"sync"
)

// Limits 当前生效的资源限制（0 表示该项不限制，保持 Go 默认）。
// 软内存上限按"系统内存百分比"配置（MemoryLimitPct）；MemoryLimitMB 为换算后的
// 实际生效值（兼容历史绝对值配置：Pct=0 且 MB>0 时按当前系统内存换算为百分比）。
type Limits struct {
	MemoryLimitPct int `json:"memory_limit_pct"`
	MemoryLimitMB  int `json:"memory_limit_mb"`
	GCPercent      int `json:"gc_percent"`
	MaxProcs       int `json:"max_procs"`
}

var (
	mu      sync.Mutex
	current Limits
)

// 各限制项的下限：检测引擎（端口扫描/爬虫/nuclei）依赖充足的调度与内存余量，
// 过低取值会间接影响检测效果（GC 死循环拖停扫描 / 单线程诱发探测超时误判），
// 因此设置保护下限——只做资源"优化"，不改变检测结果。
const (
	minMemoryLimitMB  = 256 // 软内存上限下限（低于此值活跃堆极易超限，GC 抖动拖慢全部引擎）
	maxMemoryLimitPct = 95  // 百分比上限（给系统与其他进程留出余量）
	minMaxProcs       = 2   // 并行线程数下限（单线程下并发探测/解析会相互排队，诱发超时与漏检）
)

// Apply 应用资源限制（各项 0 = 恢复 Go 默认：不限内存 / GOGC 100 / 全核）。
// 返回应用后的实际生效值（百分比换算结果低于 256MB 自动抬到下限；GOGC 下限 10 防极端）。
func Apply(l Limits) Limits {
	mu.Lock()
	defer mu.Unlock()
	total := TotalMemMB()
	if l.MemoryLimitPct > 0 {
		if l.MemoryLimitPct > maxMemoryLimitPct {
			l.MemoryLimitPct = maxMemoryLimitPct
		}
		mb := int(total) * l.MemoryLimitPct / 100
		if total <= 0 {
			// 系统内存识别失败：无法按百分比换算，退回不限（界面展示 total_mem_mb=0 提示）
			l.MemoryLimitPct, l.MemoryLimitMB = 0, 0
			debug.SetMemoryLimit(math.MaxInt64)
		} else {
			if mb < minMemoryLimitMB {
				mb = minMemoryLimitMB
			}
			l.MemoryLimitMB = mb
			debug.SetMemoryLimit(int64(mb) << 20)
		}
	} else if l.MemoryLimitMB > 0 {
		// 历史绝对值配置：换算为百分比语义（识别失败时保持原绝对值）
		if total > 0 {
			pct := l.MemoryLimitMB * 100 / int(total)
			if pct < 1 {
				pct = 1
			}
			if pct > maxMemoryLimitPct {
				pct = maxMemoryLimitPct
			}
			l.MemoryLimitPct = pct
			mb := int(total) * pct / 100
			if mb < minMemoryLimitMB {
				mb = minMemoryLimitMB
			}
			l.MemoryLimitMB = mb
			debug.SetMemoryLimit(int64(mb) << 20)
		} else {
			if l.MemoryLimitMB < minMemoryLimitMB {
				l.MemoryLimitMB = minMemoryLimitMB
			}
			debug.SetMemoryLimit(int64(l.MemoryLimitMB) << 20)
		}
	} else {
		l.MemoryLimitMB = 0
		debug.SetMemoryLimit(math.MaxInt64) // 恢复默认（无软上限；负数入参是只读语义，不会清除限制）
	}
	if l.GCPercent > 0 {
		if l.GCPercent < 10 {
			l.GCPercent = 10
		}
		debug.SetGCPercent(l.GCPercent)
	} else {
		debug.SetGCPercent(100)
	}
	if l.MaxProcs > 0 {
		if l.MaxProcs < minMaxProcs {
			l.MaxProcs = minMaxProcs
		}
		runtime.GOMAXPROCS(l.MaxProcs)
	} else {
		runtime.GOMAXPROCS(numCPU())
	}
	current = l
	return current
}

// Current 返回当前生效的限制
func Current() Limits {
	mu.Lock()
	defer mu.Unlock()
	return current
}

// Stats 运行时实时指标（界面监控卡展示）
type Stats struct {
	Limits         Limits `json:"limits"`
	TotalMemMB     int64  `json:"total_mem_mb"` // 系统物理内存总量（0=未识别）
	Goroutines     int    `json:"goroutines"`
	NumCPU         int    `json:"num_cpu"`
	MaxProcs       int    `json:"max_procs"`
	HeapAllocMB    int64  `json:"heap_alloc_mb"`
	HeapInUseMB    int64  `json:"heap_in_use_mb"`
	SysMB          int64  `json:"sys_mb"`
	NumGC          uint32 `json:"num_gc"`
	MemoryLimitMB  int64  `json:"runtime_memory_limit_mb"` // debug 实际生效值（-1 表示未设）
	GCPercent      int    `json:"runtime_gc_percent"`
	LastGCUnixNano int64  `json:"last_gc_unix_nano"`
}

// Snapshot 采样当前运行时指标
func Snapshot() Stats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	limitBytes := debug.SetMemoryLimit(-1) // 读当前值：负数入参只读不修改
	limitMB := int64(-1)                   // 未设软上限（Go 默认即 MaxInt64）
	if limitBytes > 0 && limitBytes != math.MaxInt64 {
		limitMB = limitBytes >> 20
	}
	return Stats{
		Limits:         Current(),
		TotalMemMB:     TotalMemMB(),
		Goroutines:     runtime.NumGoroutine(),
		NumCPU:         numCPU(),
		MaxProcs:       runtime.GOMAXPROCS(0),
		HeapAllocMB:    int64(ms.HeapAlloc >> 20),
		HeapInUseMB:    int64(ms.HeapInuse >> 20),
		SysMB:          int64(ms.Sys >> 20),
		NumGC:          ms.NumGC,
		MemoryLimitMB:  limitMB,                // debug 实际生效值（-1 表示未设）
		GCPercent:      debug.SetGCPercent(-1), // 同上：-1 只读
		LastGCUnixNano: int64(ms.LastGC),
	}
}

// numCPU 缓存核心数（GOMAXPROCS 恢复默认时使用，避免进程内被改后取错）
var numCPUOnce sync.Once
var numCPUCached int

func numCPU() int {
	numCPUOnce.Do(func() { numCPUCached = runtime.NumCPU() })
	return numCPUCached
}

// TotalMemMB 系统物理内存总量（MB；0=未识别，百分比配置将退回不限）
func TotalMemMB() int64 { return totalMemMB() }
