package builtin

import "testing"

// 端口扫描单 IP 并发设置：默认 256、负/零回退默认、上限 4096 收敛
func TestSetPortScanConcurrency(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{0, 256},     // 未配置 → 默认
		{-5, 256},    // 非法 → 默认
		{256, 256},   // 显式默认
		{512, 512},   // 正常值
		{1024, 1024},  // 内网加速档
		{99999, 4096}, // 上限收敛
	}
	for _, c := range cases {
		SetPortScanConcurrency(c.in)
		if portScanConcurrency != c.want {
			t.Fatalf("in=%d got %d want %d", c.in, portScanConcurrency, c.want)
		}
	}
	SetPortScanConcurrency(256) // 还原默认，避免影响同包其他用例
}
