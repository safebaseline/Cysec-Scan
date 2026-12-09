package builtin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 读体上限生效：默认 512KB 截断大响应；NewDoerLimit 指定 2MB 可完整读取
func TestDoerBodyLimit(t *testing.T) {
	big := strings.Repeat("a", 768*1024) // 768KB 响应：超默认上限、在 2MB 之内
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(big))
	}))
	defer srv.Close()

	def, err := NewDoer(5).Do(srv.URL)
	if err != nil || def == nil {
		t.Fatalf("default doer request failed: %v", err)
	}
	if len(def.Body) != 512*1024 {
		t.Fatalf("默认上限应截断到 512KB: got %d", len(def.Body))
	}

	big2m, err := NewDoerLimit(5, 2<<20).Do(srv.URL)
	if err != nil || big2m == nil {
		t.Fatalf("2MB doer request failed: %v", err)
	}
	if len(big2m.Body) != len(big) {
		t.Fatalf("2MB 上限应完整读取 512KB 响应: got %d want %d", len(big2m.Body), len(big))
	}
}
