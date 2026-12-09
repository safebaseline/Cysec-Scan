package engine

import (
	_ "embed"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// defaultPortsRaw 默认扫描端口集（任务未填端口范围时使用）：
// 6.5 万上限内精选的 687 个高风险/常见服务端口，按升序排列。
//
//go:embed default_ports.txt
var defaultPortsRaw string

var (
	defaultPortsCached []int
	defaultPortsOnce   sync.Once
)

// DefaultScanPorts 默认端口集（懒解析 + 排序去重，并发 worker 共用）
func DefaultScanPorts() []int {
	defaultPortsOnce.Do(func() {
		seen := map[int]bool{}
		out := make([]int, 0, 800)
		for _, part := range strings.Split(defaultPortsRaw, ",") {
			p, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || p < 1 || p > 65535 || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
		sort.Ints(out)
		defaultPortsCached = out
	})
	return defaultPortsCached
}

// defaultCustomPorts 任务选择「自定义端口」且系统设置未保存时的内置默认值（38 个
// Web/管理服务端口）；系统设置卡片手动保存后以保存值为准
var defaultCustomPorts = []int{
	80, 81, 82, 83, 85, 88, 443, 888, 3443, 4430, 4433, 4443, 5443,
	7001, 8000, 8001, 8002, 8003, 8008, 8009, 8010,
	8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090,
	8443, 8888, 9000, 9043, 9100, 9200, 9443, 9999, 10443,
}

// DefaultCustomPorts 内置默认自定义端口集（返回副本，防止调用方修改）
func DefaultCustomPorts() []int {
	out := make([]int, len(defaultCustomPorts))
	copy(out, defaultCustomPorts)
	return out
}

// DefaultCustomPortsSpec 内置默认自定义端口集的可解析字符串（逗号分隔）
func DefaultCustomPortsSpec() string {
	parts := make([]string, 0, len(defaultCustomPorts))
	for _, p := range defaultCustomPorts {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ",")
}

// FullPorts 1-65535 全端口（深度模式默认）
func FullPorts() []int {
	ports := make([]int, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, p)
	}
	return ports
}

// DefaultPortsByMode 各模式默认端口集：
// quick=常见端口（配置 top_ports）；standard/自定义（任务未填端口）=内置默认端口集；
// deep=全端口。任务显式指定端口时由 ParsePorts 优先使用。
func DefaultPortsByMode(mode string, topPorts []int) []int {
	switch mode {
	case "deep":
		return FullPorts()
	case "quick":
		return topPorts
	default: // standard / custom / 其他：空端口范围时使用内置默认端口集
		return DefaultScanPorts()
	}
}