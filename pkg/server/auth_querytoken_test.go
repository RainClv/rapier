package server

import (
	"net/http/httptest"
	"testing"
)

// ?token= 只能出现在 EventSource 无法设置 header 的 4 个 SSE 端点。
// 普通 JSON 接口（尤其 /api/governance/events 这类敏感数据）必须忽略 URL token，
// 否则 JWT 会进代理访问日志 / 浏览器历史 / Referer。
func TestExtractTokenQueryParamScope(t *testing.T) {
	allow := []string{
		"/api/exploration/activity/stream",
		"/api/update/stream",
		"/api/logs/stream",
		"/api/side-questions/42/events",
	}
	for _, p := range allow {
		r := httptest.NewRequest("GET", p+"?token=SSE_TOKEN", nil)
		if got := extractToken(r); got != "SSE_TOKEN" {
			t.Errorf("extractToken(%q) = %q, want SSE_TOKEN", p, got)
		}
	}
	deny := []string{
		"/api/governance/events", // 曾是后缀模糊匹配的受害者
		"/api/tasks/events",      // 普通资源名以 events 结尾
		"/api/tasks",             // 普通 API
		"/api/logs/stream/extra", // 前缀相同但不是精确端点
		"/api/side-questions/42/events/extra",
	}
	for _, p := range deny {
		r := httptest.NewRequest("GET", p+"?token=LEAK_TOKEN", nil)
		if got := extractToken(r); got != "" {
			t.Errorf("extractToken(%q) = %q, want empty (token must not leak via URL)", p, got)
		}
	}
}
