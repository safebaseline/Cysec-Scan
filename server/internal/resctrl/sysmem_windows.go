//go:build windows

package resctrl

import (
	"sync"
	"syscall"
	"unsafe"
)

// totalMemMB Windows：GlobalMemoryStatusEx 的 ullTotalPhys
var totalMemOnce sync.Once
var totalMemCached int64

func totalMemMB() int64 {
	totalMemOnce.Do(func() {
		type memoryStatusEx struct {
			dwLength                uint32
			dwMemoryLoad            uint32
			ullTotalPhys            uint64
			ullAvailPhys            uint64
			ullTotalPageFile        uint64
			ullAvailPageFile        uint64
			ullTotalVirtual         uint64
			ullAvailVirtual         uint64
			ullAvailExtendedVirtual uint64
		}
		proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
		var s memoryStatusEx
		s.dwLength = uint32(unsafe.Sizeof(s))
		if r, _, _ := proc.Call(uintptr(unsafe.Pointer(&s))); r != 0 {
			totalMemCached = int64(s.ullTotalPhys >> 20)
		}
	})
	return totalMemCached
}
