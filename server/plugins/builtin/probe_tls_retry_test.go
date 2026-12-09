package builtin

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// localTestCert 动态生成自签证书（127.0.0.1），测试 TLS 分流用
func localTestCert(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("生成证书失败: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// oneShotLn 单连接监听器：把已接受的连接交给 http.Server.Serve
type oneShotLn struct {
	conn net.Conn
	done chan struct{}
}

func (l *oneShotLn) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
		close(l.done)
		return l.conn, nil
	}
}
func (l *oneShotLn) Close() error   { return nil }
func (l *oneShotLn) Addr() net.Addr { return l.conn.LocalAddr() }

// bufferedConn 带 Peek 缓冲的连接（首字节已预读，读时须从缓冲开始）
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// muxListener 按首字节分流：0x16（TLS ClientHello）→ TLS 服务；其余 → 明文服务。
// 模拟 nginx 在 TLS 监听上对明文请求回 400 特征页的真实行为
func muxListener(t *testing.T, tlsHandler, plainHandler http.Handler) string {
	t.Helper()
	tlsSrv := &http.Server{Handler: tlsHandler, TLSConfig: &tls.Config{}}
	plainSrv := &http.Server{Handler: plainHandler}
	tlsSrv.TLSConfig.Certificates = []tls.Certificate{*localTestCert(t)}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(conn)
			b, err := br.Peek(1)
			if err != nil {
				conn.Close()
				continue
			}
			bc := &bufferedConn{conn, br}
			if b[0] == 0x16 {
				go tlsSrv.ServeTLS(&oneShotLn{bc, make(chan struct{})}, "", "")
			} else {
				go plainSrv.Serve(&oneShotLn{bc, make(chan struct{})})
			}
		}
	}()
	return "http://" + ln.Addr().String()
}

// TestProbeWebTLSRetry 明文 http 打到 TLS 端口（400 特征页）：自动改用 https 重探，
// 采用 TLS 结果（真实标题/协议 https/证书字段）
func TestProbeWebTLSRetry(t *testing.T) {
	tlsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<html><head><title>真实站点</title></head><body>ok</body></html>"))
	})
	plainHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte("<html><head><title>400 The plain HTTP request was sent to HTTPS port</title></head><body>400</body></html>"))
	})
	url := muxListener(t, tlsHandler, plainHandler)

	w := ProbeWeb(url, "", 5)
	if w == nil {
		t.Fatal("探测失败")
	}
	if w.Protocol != "https" {
		t.Fatalf("应重试并采用 https 结果，实际 protocol=%q", w.Protocol)
	}
	if w.Title != "真实站点" {
		t.Fatalf("应取 TLS 真实标题，实际 title=%q", w.Title)
	}
}

// TestProbeWebTLSRetryFallback 重探失败（目标端口非 TLS）时保留原 400 结果，
// 不因重试失败而丢探测结果
func TestProbeWebTLSRetryFallback(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte("<html><head><title>400 The plain HTTP request was sent to HTTPS port</title></head></html>"))
	}))
	defer plain.Close()
	w := ProbeWeb(plain.URL, "", 5)
	if w == nil {
		t.Fatal("探测失败")
	}
	if w.Title != "400 The plain HTTP request was sent to HTTPS port" || w.Protocol != "http" {
		t.Fatalf("重探失败应保留原结果，实际 protocol=%q title=%q", w.Protocol, w.Title)
	}
}
