package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func hexBytes(s string) []string {
	out := make([]string, 0, len(s))
	for _, c := range []byte(s) {
		out = append(out, fmt.Sprintf("0x%02x", c))
	}
	return out
}

// PreToolUse 自保护闸门必须覆盖所有 shell 出口的载荷字段：
// Bash / shell_open / job_start 用 command；shell_send 用 text/paste。
// 交互 shell 里送入 curl 127.0.0.1:8091 同样能打平台自己，不能被漏过。
func TestPreToolUseSelfProtectCoversShellSend(t *testing.T) {
	h := steerHooks{label: "test"}
	cases := []struct {
		tool  string
		input map[string]any
		block bool
	}{
		{"Bash", map[string]any{"command": "curl http://127.0.0.1:8091/api/tasks"}, true},
		{"shell_open", map[string]any{"command": "curl http://127.0.0.1:8091/api/tasks"}, true},
		{"shell_send", map[string]any{"session_id": "s1", "text": "curl http://127.0.0.1:8091/api/tasks\n"}, true},
		{"shell_send", map[string]any{"session_id": "s1", "paste": "curl http://127.0.0.1:8091/api/tasks"}, true},
		{"shell_send", map[string]any{"session_id": "s1", "hex": hexBytes("curl http://127.0.0.1:8091/api/tasks\n")}, true},
		{"shell_send", map[string]any{"session_id": "s1", "text": "curl http://example.com/ ok"}, false},
		{"job_start", map[string]any{"command": "curl http://127.0.0.1:8099/ && echo x"}, true},
		{"shell_send", map[string]any{"session_id": "s1", "text": "echo hello"}, false},
	}
	for _, c := range cases {
		b, _ := json.Marshal(c.input)
		blocked, reason, _ := h.PreToolUse(context.Background(), c.tool, b)
		if blocked != c.block {
			t.Errorf("%s %v: blocked=%v want %v (reason=%q)", c.tool, c.input, blocked, c.block, reason)
		}
		if blocked && !strings.Contains(reason, "自保护") {
			t.Errorf("%s: reason %q missing 自保护 marker", c.tool, reason)
		}
	}
}

// 行为纪律（curl -k 绕记录代理）也要覆盖 shell_send 的 text/paste。
func TestPreToolUseHygieneCoversShellSend(t *testing.T) {
	h := steerHooks{label: "test"}
	for _, field := range []string{"text", "paste"} {
		b, _ := json.Marshal(map[string]any{"session_id": "s1", field: "curl -k https://example.com\n"})
		blocked, reason, _ := h.PreToolUse(context.Background(), "shell_send", b)
		if !blocked || !strings.Contains(reason, "工具纪律") {
			t.Errorf("shell_send %s with curl -k: blocked=%v reason=%q", field, blocked, reason)
		}
	}
}
