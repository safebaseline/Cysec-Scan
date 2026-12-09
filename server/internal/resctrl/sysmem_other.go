//go:build !linux && !windows

package resctrl

// totalMemMB 其他平台暂不识别（返回 0：界面显示"未识别"，百分比配置退回不限）
func totalMemMB() int64 { return 0 }
