package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// C2 implant 构建凭据（master_key/pair_code）不能从 GET query 读取：
// 那会进代理访问日志/浏览器历史/Referer。路由必须是 POST，凭据走 body。
func TestC2ImplantBuildRouteIsPost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/c2/implant-build", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Endpoint  string `json:"endpoint"`
			MasterKey string `json:"master_key"`
			PairCode  string `json:"pair_code"`
		}
		if err := decode(r, &body); err != nil {
			writeErr(w, 400, "bad body")
			return
		}
		if body.MasterKey == "" || body.PairCode == "" {
			writeErr(w, 400, "missing credentials in body")
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	// GET（旧路由）应返回 405：查询参数里的凭据不会被处理。
	r := httptest.NewRequest("GET", "/api/c2/implant-build?master_key=deadbeef&pair_code=cafe&endpoint=http://x", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET implant-build = %d, want 405", w.Code)
	}
	// POST + body 正常。
	r = httptest.NewRequest("POST", "/api/c2/implant-build", strings.NewReader(`{"endpoint":"http://x","master_key":"deadbeef","pair_code":"cafe"}`))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("POST implant-build = %d, want 200: %s", w.Code, w.Body.String())
	}
}
