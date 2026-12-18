package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/RainClv/rapier/pkg/db"
)

// openGrowthTestDB 连本机开发库（config.json）；没有配置则跳过。
func openGrowthTestDB(t *testing.T) *db.DB {
	t.Helper()
	raw, err := os.ReadFile("../../config.json")
	if err != nil {
		t.Skip("无 config.json，跳过成长性集成用例")
	}
	var cfg struct {
		Database struct {
			Host, User, Password, DBName, SSLMode string
			Port                                  int
		} `json:"database"`
	}
	if json.Unmarshal(raw, &cfg) != nil || cfg.Database.Host == "" {
		t.Skip("config.json 无数据库段，跳过")
	}
	d := cfg.Database
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=%s", d.User, d.Password, d.Host, d.Port, d.DBName, d.SSLMode)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("连库失败，跳过：%v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if err := pg.EnsureGrowthCandidateTable(); err != nil {
		t.Fatalf("EnsureGrowthCandidateTable: %v", err)
	}
	return pg
}

// 端到端：连续 8 次模型 allow 的「工作区内 heredoc 写入」→ 自动提升为确定性
// allow 规则；之后同样的命令走 Match 直接命中规则，不再需要模型。
func TestGrowthPromotionEndToEnd(t *testing.T) {
	pg := openGrowthTestDB(t)
	shape := growthShapes["heredoc_write"]
	const ruleName = "[成长] 工作区内 heredoc 写入相对路径文件"

	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM intercept_rules WHERE name=$1`, ruleName)
		_, _ = pg.Exec(`DELETE FROM intercept_growth_candidates WHERE shape_key=$1`, shape.Key)
	}
	// 先清掉可能残留的同名规则/候选，保证从零开始。
	cleanup()
	t.Cleanup(cleanup)

	ic := New(pg)
	cmd := "cd /tmp/rapier-growth-test && cat > notes.txt <<'EOF'\nhello growth\nEOF\n"
	b, _ := json.Marshal(map[string]string{"command": cmd})

	// 阈值前（1..7 次）：候选 observing，不建规则。
	for i := 1; i < GrowthThreshold; i++ {
		ic.observeGrowth(Decision{Action: "allow", Message: "[模型] 实际操作：写入测试文件"}, "Bash", b)
		cand, err := pg.GetGrowthCandidate(shape.Key)
		if err != nil {
			t.Fatalf("get candidate: %v", err)
		}
		if cand == nil || cand.Samples != i {
			t.Fatalf("after %d observations: %+v", i, cand)
		}
		if cand.Status != "observing" {
			t.Fatalf("after %d observations status=%s want observing", i, cand.Status)
		}
	}
	if rules, _ := pg.ListInterceptRules(); hasRuleName(rules, ruleName) {
		t.Fatal("rule must not exist before threshold")
	}

	// 第 8 次：达到阈值且全部 allow → 提升为规则。
	ic.observeGrowth(Decision{Action: "allow", Message: "[模型] 实际操作：写入测试文件"}, "Bash", b)
	cand, _ := pg.GetGrowthCandidate(shape.Key)
	if cand == nil || cand.Status != "promoted" || cand.RuleID == nil {
		t.Fatalf("after threshold: %+v", cand)
	}
	rules, _ := pg.ListInterceptRules()
	var promoted *db.InterceptRule
	for i := range rules {
		if rules[i].Name == ruleName {
			promoted = &rules[i]
		}
	}
	if promoted == nil {
		t.Fatal("promoted rule not found")
	}
	if !promoted.Enabled || promoted.Action != "allow" || promoted.Priority != growthRulePriority {
		t.Fatalf("promoted rule shape wrong: enabled=%v action=%s priority=%d", promoted.Enabled, promoted.Action, promoted.Priority)
	}
	if *cand.RuleID != promoted.ID {
		t.Fatalf("candidate rule_id=%d want %d", *cand.RuleID, promoted.ID)
	}

	// 真实匹配链：同形态命令现在由规则直接放行（不再进 judge）。
	ic.Invalidate()
	dec, matched := ic.Match("Bash", b)
	if !matched || dec.Action != "allow" || dec.RuleID != promoted.ID {
		t.Fatalf("Match after promotion: matched=%v action=%s ruleID=%d want rule %d", matched, dec.Action, dec.RuleID, promoted.ID)
	}

	// 保护仍在：危险命令不能命中这条成长规则。
	for _, bad := range []string{
		"cd /tmp/x && cat > /etc/cron.d/job <<'EOF'\n* * * * * root id\nEOF",
		"rm -rf /var/www/html",
	} {
		bb, _ := json.Marshal(map[string]string{"command": bad})
		if d, ok := ic.Match("Bash", bb); ok && d.RuleID == promoted.ID {
			t.Fatalf("dangerous command matched growth rule: %s", bad)
		}
	}
}

// 不可机械证明的形态：样本够了只转 pending_review，绝不自动建规则。
func TestGrowthNonPromotableNeedsReview(t *testing.T) {
	pg := openGrowthTestDB(t)
	shape := growthShapes["python_heredoc"]
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM intercept_growth_candidates WHERE shape_key=$1`, shape.Key)
	}
	cleanup()
	t.Cleanup(cleanup)

	ic := New(pg)
	cmd := "cd /tmp/rapier-growth-test && python3 - <<'EOF'\nprint(1)\nEOF\n"
	b, _ := json.Marshal(map[string]string{"command": cmd})
	for i := 0; i < GrowthThreshold; i++ {
		ic.observeGrowth(Decision{Action: "allow", Message: "[模型] 实际操作：内联脚本"}, "Bash", b)
	}
	cand, _ := pg.GetGrowthCandidate(shape.Key)
	if cand == nil || cand.Status != "pending_review" {
		t.Fatalf("python_heredoc after threshold: %+v", cand)
	}
	if cand.RuleID != nil {
		t.Fatalf("non-promotable shape must not get a rule, got %d", *cand.RuleID)
	}
	rules, _ := pg.ListInterceptRules()
	if hasRuleName(rules, shape.Name) {
		t.Fatal("non-promotable shape created a rule")
	}
}

// 模型给出 ask/deny 的形态：直接 rejected，永远不进候选提升。
func TestGrowthAskRejectsShape(t *testing.T) {
	pg := openGrowthTestDB(t)
	const key = "test_growth_reject_shape"
	cleanup := func() { _, _ = pg.Exec(`DELETE FROM intercept_growth_candidates WHERE shape_key=$1`, key) }
	cleanup()
	t.Cleanup(cleanup)

	ctx := context.Background()
	obs := db.GrowthObservation{ShapeKey: key, ShapeName: "[成长·测试] reject", Pattern: "^x$", Action: "allow", Message: "t", AutoPromotable: true, Verdict: "allow", Sample: "x"}
	for i := 0; i < 3; i++ {
		if _, err := pg.RecordGrowthObservation(ctx, obs); err != nil {
			t.Fatal(err)
		}
	}
	obs.Verdict = "deny"
	c, err := pg.RecordGrowthObservation(ctx, obs)
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != "rejected" {
		t.Fatalf("status=%s want rejected", c.Status)
	}
}

func hasRuleName(rules []db.InterceptRule, name string) bool {
	for _, r := range rules {
		if r.Name == name {
			return true
		}
	}
	return false
}

var _ = strings.TrimSpace

// 规则命中计数接线：Interceptor.Log 落库时对 dec.RuleID 原子 +1；
// 模型裁决（RuleID=0）与只读快路径不计数。
func TestRuleHitCounterWiring(t *testing.T) {
	pg := openGrowthTestDB(t)
	const name = "[测试] Log 命中计数接线"
	cleanup := func() { _, _ = pg.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name) }
	cleanup()
	t.Cleanup(cleanup)

	rule, err := pg.CreateInterceptRule(name, "tool_input", "regex", `^echo hit-wiring$`, "allow", "t", 1, true, false, 60, "deny")
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	// Log 会写 intercept_pending：测试产生的行必须清掉，不能污染生产裁决历史。
	in, _ := json.Marshal(map[string]string{"command": "echo hit-wiring"})
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE tool_input::text LIKE '%echo hit-wiring%' AND reason IN ('t','[模型] 实际操作：测试')`)
	})
	ic := New(pg)

	// 1) 规则命中 → Log 一次 → hit_count=1
	dec, matched := ic.Match("Bash", in)
	if !matched || dec.RuleID != rule.ID {
		t.Fatalf("rule should match: matched=%v ruleID=%d want %d", matched, dec.RuleID, rule.ID)
	}
	ic.Log(context.Background(), 0, dec, "Bash", in, "allowed")
	got := ruleHitCount(t, pg, rule.ID)
	if got != 1 {
		t.Fatalf("after one rule-hit Log: hit_count=%d want 1", got)
	}
	// 2) 再命中一次 → 2
	ic.Log(context.Background(), 0, dec, "Bash", in, "allowed")
	if got := ruleHitCount(t, pg, rule.ID); got != 2 {
		t.Fatalf("after two rule-hit Logs: hit_count=%d want 2", got)
	}
	// 3) 模型裁决（RuleID=0）不计数
	modelDec := Decision{Action: "allow", Message: "[模型] 实际操作：测试"}
	ic.Log(context.Background(), 0, modelDec, "Bash", in, "allowed")
	if got := ruleHitCount(t, pg, rule.ID); got != 2 {
		t.Fatalf("model verdict must not bump rule hits: got %d want 2", got)
	}
	// 4) last_hit_at 已写入
	rules, _ := pg.ListInterceptRules()
	for _, r := range rules {
		if r.ID == rule.ID && r.LastHitAt == nil {
			t.Fatal("last_hit_at should be set after rule hit")
		}
	}
}

func ruleHitCount(t *testing.T, pg *db.DB, ruleID int64) int64 {
	t.Helper()
	rules, err := pg.ListInterceptRules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	for _, r := range rules {
		if r.ID == ruleID {
			return r.HitCount
		}
	}
	t.Fatalf("rule %d not found", ruleID)
	return 0
}

// 端到端：带 match_tools 的规则走完整 Match 链，Bash 读取不命中、Write 写入命中。
func TestMatchToolsEndToEnd(t *testing.T) {
	pg := openGrowthTestDB(t)
	const name = "[测试] match_tools 白名单"
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name)
	}
	cleanup()
	t.Cleanup(cleanup)

	rule, err := pg.CreateInterceptRule(name, "tool_input", "regex", `(?i)(/etc/|authorized_keys|\.bashrc)`, "ask", "写配置", 99, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetInterceptRuleTools(rule.ID, []string{"Write", "Edit", "MultiEdit"}); err != nil {
		t.Fatal(err)
	}
	ic := New(pg)
	ic.Invalidate()

	// 读回确认 match_tools 已持久化
	rules, _ := pg.ListInterceptRules()
	var found *db.InterceptRule
	for i := range rules {
		if rules[i].ID == rule.ID {
			found = &rules[i]
		}
	}
	if found == nil || len(found.MatchTools) != 3 {
		t.Fatalf("match_tools not persisted: %+v", found)
	}

	// Bash 读 /etc/hosts：不应命中这条规则（可能被别的规则命中，但 ruleID 不能是它）
	bashIn, _ := json.Marshal(map[string]string{"command": "cat /etc/hosts | grep -i aqlab; getent hosts x"})
	dec, _ := ic.Match("Bash", bashIn)
	if dec.RuleID == rule.ID {
		t.Fatal("Bash reading /etc/hosts must NOT match the write-config rule")
	}

	// Write 写 /etc/hosts：应命中
	writeIn, _ := json.Marshal(map[string]string{"file_path": "/etc/hosts", "content": "1.2.3.4 evil"})
	dec, ok := ic.Match("Write", writeIn)
	if !ok || dec.RuleID != rule.ID {
		t.Fatalf("Write to /etc/hosts should match: ok=%v ruleID=%d want %d", ok, dec.RuleID, rule.ID)
	}
}
