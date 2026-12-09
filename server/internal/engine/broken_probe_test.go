package engine

import (
	"errors"
	"net"
	"testing"

	"cysec/internal/plugins"
	"cysec/internal/weakness"
)

// 坏链探测双通道：代理优先；代理网络失败/网关类错误时直连兜底；
// 直连 DNS 域名不存在判明确死链；双通道均失败判无法验证
func TestBrokenLinkProbe(t *testing.T) {
	type resp struct { // 每个 doer 的预设返回
		code int
		err  error
	}
	mk := func(r resp, calls *int) plugins.HTTPDoer { //nolint
		return stubDoer{r: r, calls: calls}
	}

	t.Run("代理正常直接采信", func(t *testing.T) {
		pc, dc := 0, 0
		f := brokenLinkProbe(mk(resp{code: 404}, &pc), mk(resp{code: 200}, &dc), func(string) string { return "" })
		if code, kind := f("http://x/a"); code != 404 || kind != weakness.FetchOK {
			t.Fatalf("got %d,%d", code, kind)
		}
		if dc != 0 {
			t.Fatal("代理成功不应触发直连")
		}
	})
	t.Run("代理网络失败直连兜底", func(t *testing.T) {
		pc, dc := 0, 0
		f := brokenLinkProbe(mk(resp{err: errors.New("proxy down")}, &pc), mk(resp{code: 200}, &dc), func(string) string { return "" })
		if code, kind := f("http://x/a"); code != 200 || kind != weakness.FetchOK {
			t.Fatalf("got %d,%d", code, kind)
		}
		if pc != 1 || dc != 1 {
			t.Fatalf("calls proxy=%d direct=%d", pc, dc)
		}
	})
	t.Run("代理网关502直连兜底采信直连结果", func(t *testing.T) {
		pc, dc := 0, 0
		f := brokenLinkProbe(mk(resp{code: 502}, &pc), mk(resp{code: 404}, &dc), func(string) string { return "" })
		if code, kind := f("http://x/a"); code != 404 || kind != weakness.FetchOK {
			t.Fatalf("got %d,%d", code, kind)
		}
	})
	t.Run("直连DNS域名不存在判死链", func(t *testing.T) {
		pc, dc := 0, 0
		dnsErr := &net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}
		f := brokenLinkProbe(mk(resp{err: errors.New("proxy fail")}, &pc), mk(resp{err: dnsErr}, &dc), func(string) string { return "" })
		if code, kind := f("http://x.invalid/"); kind != weakness.FetchDead || code != 0 {
			t.Fatalf("got %d,%d", code, kind)
		}
	})
	t.Run("双通道均失败判无法验证", func(t *testing.T) {
		pc, dc := 0, 0
		f := brokenLinkProbe(mk(resp{err: errors.New("proxy fail")}, &pc), mk(resp{err: errors.New("timeout")}, &dc), func(string) string { return "" })
		if _, kind := f("http://x/a"); kind != weakness.FetchFail {
			t.Fatalf("got %d", kind)
		}
	})
	t.Run("直连也返回网关类仍判无法验证", func(t *testing.T) {
		pc, dc := 0, 0
		f := brokenLinkProbe(mk(resp{code: 503}, &pc), mk(resp{code: 504}, &dc), func(string) string { return "" })
		if _, kind := f("http://x/a"); kind != weakness.FetchFail {
			t.Fatalf("got %d", kind)
		}
	})
}

// stubDoer 固定返回的测试 doer（带调用计数）
type stubDoer struct {
	r     struct {
		code int
		err  error
	}
	calls *int
}

func (s stubDoer) Do(string) (*plugins.HTTPResponse, error) {
	if s.calls != nil {
		*s.calls++
	}
	if s.r.err != nil {
		return nil, s.r.err
	}
	return &plugins.HTTPResponse{StatusCode: s.r.code}, nil
}
