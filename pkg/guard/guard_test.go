package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/RainClv/rapier/internal/norma/hook"
)

// shell_send 的实际载荷可能来自 text / paste / hex 三个字段，审计日志必须记录全部，
// 否则 paste 大段命令或 hex 编码命令在审计里完全不可见。
func TestGuardAuditsAllShellSendPayloadFields(t *testing.T) {
	g := newGuard(nil)
	hex := func(s string) []string {
		out := make([]string, 0, len(s))
		for _, c := range []byte(s) {
			out = append(out, fmt.Sprintf("0x%02x", c))
		}
		return out
	}
	input, _ := json.Marshal(map[string]any{
		"session_id": "s1",
		"text":       "echo from-text",
		"paste":      "cat /etc/passwd",
		"hex":        hex("whoami"),
	})
	g.preToolUse(context.Background(), hook.Event{ToolName: "shell_send", Input: input})
	audit := g.Audit()
	if len(audit) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(audit))
	}
	cmd := audit[0].Command
	for _, want := range []string{"echo from-text", "cat /etc/passwd", "whoami"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("audit command %q missing %q", cmd, want)
		}
	}
}
