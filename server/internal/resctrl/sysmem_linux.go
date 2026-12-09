//go:build linux

package resctrl

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

// totalMemMB Linux：解析 /proc/meminfo 的 MemTotal（kB）
var totalMemOnce sync.Once
var totalMemCached int64

func totalMemMB() int64 {
	totalMemOnce.Do(func() {
		data, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(strings.TrimPrefix(line, "MemTotal:"))
				if len(fields) >= 1 {
					if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
						totalMemCached = kb / 1024
					}
				}
				return
			}
		}
	})
	return totalMemCached
}
