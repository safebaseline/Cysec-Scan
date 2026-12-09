package auth

import (
	"fmt"
	"testing"
	"time"
)

// TestLoginThrottleBlockAndReset 验证失败计数达上限后拦截、成功登录清零（分级阈值语义）：
// IP 维度 maxFails 次触发；用户名维度 userMaxFails（50）次触发——公网扫描器轮换 IP
// 爆破常见用户名（admin）时不再锁死真实用户，bcrypt 慢哈希兜底分布式爆破
func TestLoginThrottleBlockAndReset(t *testing.T) {
	th := newLoginThrottle(50*time.Millisecond, 3)
	for i := 0; i < 3; i++ {
		if th.blocked("1.2.3.4", "admin") {
			t.Fatalf("第 %d 次失败前不应被拦截", i+1)
		}
		th.recordFailure("1.2.3.4", "admin")
	}
	if !th.blocked("1.2.3.4", "admin") {
		t.Fatal("同 IP 达到上限后应被拦截（IP 维度）")
	}
	if !th.blocked("1.2.3.4", "other") {
		t.Fatal("同 IP 达到上限时，其他用户名也应被拦截（来源维度）")
	}
	// 用户名维度未达 50：其他 IP 用同名账号登录不受影响（不再被扫描器锁死）
	if th.blocked("5.6.7.8", "admin") {
		t.Fatal("用户名维度未达上限（50）时，其他 IP 不应被拦截")
	}
	if th.blocked("5.6.7.8", "other") {
		t.Fatal("无关的 IP 与用户名组合不应被拦截")
	}
	// 成功登录清零
	th.reset("1.2.3.4", "admin")
	if th.blocked("1.2.3.4", "admin") {
		t.Fatal("reset 后不应再拦截")
	}
}

// TestLoginThrottleUserDimension 极端针对性爆破单账号（50 次，跨多 IP）才触发用户名维度锁定
func TestLoginThrottleUserDimension(t *testing.T) {
	th := newLoginThrottle(10*time.Minute, 3)
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
		if th.blocked(ip, "admin") {
			t.Fatalf("第 %d 次不应在 IP 维度被拦截（每次换 IP）", i+1)
		}
		th.recordFailure(ip, "admin")
	}
	if !th.blocked("99.99.99.99", "admin") {
		t.Fatal("单用户名失败达 50 次后应触发账号维度锁定")
	}
	if th.blocked("99.99.99.99", "operator") {
		t.Fatal("账号维度锁定不应波及其他用户名")
	}
}

// TestLoginThrottleWindowExpiry 验证窗口滑动后计数过期
func TestLoginThrottleWindowExpiry(t *testing.T) {
	th := newLoginThrottle(30*time.Millisecond, 2)
	th.recordFailure("1.2.3.4", "admin")
	th.recordFailure("1.2.3.4", "admin")
	if !th.blocked("1.2.3.4", "admin") {
		t.Fatal("窗口内达到上限应被拦截")
	}
	time.Sleep(60 * time.Millisecond)
	if th.blocked("1.2.3.4", "admin") {
		t.Fatal("窗口外旧失败应过期，不再拦截")
	}
}
