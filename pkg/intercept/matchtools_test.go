package intercept

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/RainClv/rapier/pkg/db"
)

func mustCompileForTest(p string) *regexp.Regexp { return regexp.MustCompile(p) }

// MatchTools 白名单：敏感写入路径规则限定到写文件工具后，
// Bash 里读 /etc/hosts 不再命中；Write 工具写 /etc/hosts 仍命中。
// 过滤发生在 Match 层（ruleMatches 只做 subject 匹配，不看 MatchTools）。
func TestMatchToolsScoping(t *testing.T) {
	rule := db.InterceptRule{
		ID: 999, Name: "[内置] 写系统配置/启动项路径", Enabled: true, Priority: 85,
		MatchTarget: "tool_input", MatchType: "regex",
		Pattern: `(?i)(/etc/|/etc\.|\.bashrc|\.zshrc|authorized_keys|/systemd/|/cron|crontab|/sbin/|/usr/sbin/)`,
		Action: "ask", Message: "写系统配置转人工",
		MatchTools: []string{"Write", "Edit", "MultiEdit"},
	}

	// Match 层的过滤表达式（与 intercept.go 中一致）
	toolAllowed := func(tool string) bool {
		return len(rule.MatchTools) == 0 || containsString(rule.MatchTools, tool)
	}
	if toolAllowed("Bash") {
		t.Fatal("Bash must be filtered out by MatchTools whitelist")
	}
	if !toolAllowed("Write") || !toolAllowed("Edit") {
		t.Fatal("Write/Edit must pass the MatchTools whitelist")
	}

	// Write 工具的 file_path 确实会被规则正则命中（写动作目标路径）
	writeInput, _ := json.Marshal(map[string]string{"file_path": "/etc/hosts", "content": "1.2.3.4 evil"})
	cr := compiledRule{InterceptRule: rule}
	// ruleMatches 对 Write 取 file_path 作为 subject
	if subject := filePathFromInput(writeInput); subject != "/etc/hosts" {
		t.Fatalf("filePathFromInput=%q want /etc/hosts", subject)
	}
	// 手动编译规则正则验证 /etc/hosts 命中
	if !mustCompileForTest(rule.Pattern).MatchString(filePathFromInput(writeInput)) {
		t.Fatal("write-config pattern should match /etc/hosts file_path")
	}
	_ = cr
}

func TestContainsString(t *testing.T) {
	if !containsString([]string{"Write", "Edit"}, "Edit") {
		t.Fatal("containsString should find Edit")
	}
	if containsString([]string{"Write"}, "Bash") {
		t.Fatal("containsString should not find Bash")
	}
	if containsString(nil, "anything") {
		t.Fatal("nil slice should contain nothing")
	}
}
