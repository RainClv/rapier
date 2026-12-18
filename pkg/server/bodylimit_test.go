package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 统一请求体上限中间件：超限请求在 handler 读取时被 MaxBytesReader 截断。
func TestLimitAPIBodyCapsOversizedJSON(t *testing.T) {
	big := `{"x":"` + strings.Repeat("a", defaultAPIBodyLimit+1024) + `"}`
	var readErr error
	h := limitAPIBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var dst map[string]any
		readErr = decode(r, &dst)
		if readErr != nil {
			writeErr(w, http.StatusRequestEntityTooLarge, "too large")
		}
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(big))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || readErr == nil {
		t.Fatalf("oversized body not capped: code=%d err=%v", rec.Code, readErr)
	}
}

// 上传端点自行管理更大的上限，必须豁免统一上限。
func TestLimitAPIBodyExemptsUploads(t *testing.T) {
	for _, path := range []string{"/api/workspace/upload", "/api/chat/upload", "/api/skills/upload", "/api/exploration/findings/1/reproduction/0/shot"} {
		if !bodyLimitExempt(path) {
			t.Errorf("bodyLimitExempt(%q) = false, want true", path)
		}
	}
	if bodyLimitExempt("/api/tasks") {
		t.Error("normal JSON endpoint must not be exempt")
	}
}

// 正常大小请求不受影响。
func TestLimitAPIBodyPassesNormalJSON(t *testing.T) {
	var got string
	h := limitAPIBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var dst struct {
			X string `json:"x"`
		}
		if err := decode(r, &dst); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		got = dst.X
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"x":"ok"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || got != "ok" {
		t.Fatalf("normal body rejected: code=%d got=%q", rec.Code, got)
	}
}
