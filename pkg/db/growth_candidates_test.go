package db

import (
	"context"
	"testing"
)

// 审批规则成长性：候选表状态机集成用例。用独立的 test_ 前缀 shape_key，
// 用例结束清理，不碰生产候选行。
func TestGrowthCandidateLifecycle(t *testing.T) {
	db := openTestDB(t)
	if err := db.EnsureGrowthCandidateTable(); err != nil {
		t.Fatalf("EnsureGrowthCandidateTable: %v", err)
	}
	ctx := context.Background()
	const key = "test_growth_lifecycle_shape"
	cleanup := func() {
		_, _ = db.Exec(`DELETE FROM intercept_growth_candidates WHERE shape_key=$1`, key)
	}
	cleanup()
	t.Cleanup(cleanup)

	obs := GrowthObservation{
		ShapeKey: key, ShapeName: "[成长·测试] lifecycle", Pattern: `^test$`,
		Action: "allow", Message: "test", AutoPromotable: true, Verdict: "allow", Sample: "echo test",
	}
	// 1) 首次观察：新建 observing 行，samples=1。
	c, err := db.RecordGrowthObservation(ctx, obs)
	if err != nil {
		t.Fatalf("record 1: %v", err)
	}
	if c == nil || c.Status != "observing" || c.Samples != 1 || c.Allows != 1 {
		t.Fatalf("after first observation: %+v", c)
	}
	// 2) 再记两次 allow：samples=3，样例累积但不超过 12。
	for i := 0; i < 2; i++ {
		if _, err := db.RecordGrowthObservation(ctx, obs); err != nil {
			t.Fatalf("record more: %v", err)
		}
	}
	c, _ = db.GetGrowthCandidate(key)
	if c == nil || c.Samples != 3 || len(c.SamplesJSON) != 3 {
		t.Fatalf("after 3 allows: %+v", c)
	}
	// 3) 出现一次 ask：形态失去「恒 allow」资格 → rejected。
	bad := obs
	bad.Verdict = "ask"
	c, err = db.RecordGrowthObservation(ctx, bad)
	if err != nil {
		t.Fatalf("record ask: %v", err)
	}
	if c.Status != "rejected" || c.Asks != 1 {
		t.Fatalf("after ask: status=%s asks=%d", c.Status, c.Asks)
	}
	// 4) rejected 之后继续观察也不改变状态。
	c, _ = db.RecordGrowthObservation(ctx, obs)
	if c.Status != "rejected" {
		t.Fatalf("rejected must stay rejected, got %s", c.Status)
	}
	// 5) 人工 reset → observing；转 pending_review → promoted 并关联规则 id。
	if err := db.SetGrowthCandidateStatus(key, "observing"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	c, _ = db.GetGrowthCandidate(key)
	if c.Status != "observing" {
		t.Fatalf("after reset: %s", c.Status)
	}
	if err := db.MarkGrowthPendingReview(key); err != nil {
		t.Fatalf("pending review: %v", err)
	}
	c, _ = db.GetGrowthCandidate(key)
	if c.Status != "pending_review" {
		t.Fatalf("after MarkGrowthPendingReview: %s", c.Status)
	}
	if err := db.MarkGrowthPromoted(key, 424242); err != nil {
		t.Fatalf("promote: %v", err)
	}
	c, _ = db.GetGrowthCandidate(key)
	if c.Status != "promoted" || c.RuleID == nil || *c.RuleID != 424242 {
		t.Fatalf("after promote: %+v", c)
	}
	// 6) 列表能查到它。
	list, err := db.ListGrowthCandidates()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	found := false
	for _, x := range list {
		if x.ShapeKey == key {
			found = true
		}
	}
	if !found {
		t.Fatal("candidate not in list")
	}
}

// GrowthSummaryFor 必须对空窗口也返回合法零值，不能除零 panic。
func TestGrowthSummaryZeroWindow(t *testing.T) {
	db := openTestDB(t)
	s, err := db.GrowthSummaryFor(7)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if s.ModelSharePct < 0 || s.ModelSharePct > 100 {
		t.Fatalf("model share out of range: %d", s.ModelSharePct)
	}
	if s.GrowthSharePct < 0 || s.GrowthSharePct > 100 {
		t.Fatalf("growth share out of range: %d", s.GrowthSharePct)
	}
	t.Logf("summary(7d): model=%d rule=%d growth=%d fastpath=%d model_share=%d%% promoted=%d candidates=%d",
		s.ModelVerdicts, s.RuleVerdicts, s.GrowthHits, s.FastPathHits, s.ModelSharePct, s.PromotedRules, s.Candidates)
}

// 形态正则同步：库的旧 pattern 必须能被代码的最新 pattern 覆盖，且只按 rule_id
// 更新已提升规则，不碰普通用户规则。
func TestSyncGrowthDefinitions(t *testing.T) {
	db := openTestDB(t)
	// 候选 + 已提升规则（带 rule_id）
	const key = "test_sync_def_shape"
	cleanup := func() {
		_, _ = db.Exec(`DELETE FROM intercept_rules WHERE name=$1`, "[成长·测试] sync")
		_, _ = db.Exec(`DELETE FROM intercept_growth_candidates WHERE shape_key=$1`, key)
	}
	cleanup()
	t.Cleanup(cleanup)

	ctx := context.Background()
	rule, err := db.CreateInterceptRule("[成长·测试] sync", "tool_input", "regex", `^OLD$`, "allow", "old msg", 5, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	obs := GrowthObservation{ShapeKey: key, ShapeName: "[成长·测试] sync", Pattern: `^OLD$`, Action: "allow", Message: "old msg", AutoPromotable: false, Verdict: "allow", Sample: "OLD"}
	if _, err := db.RecordGrowthObservation(ctx, obs); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkGrowthPromoted(key, rule.ID); err != nil {
		t.Fatal(err)
	}
	// 普通规则不能被动到
	const normalName = "[测试] 不应被动的规则"
	nr, _ := db.CreateInterceptRule(normalName, "tool_input", "regex", `^KEEP$`, "deny", "keep", 10, true, false, 60, "deny")
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM intercept_rules WHERE id=$1`, nr.ID) })

	defs := []GrowthDefinition{{Key: key, Name: "[成长·测试] sync", Pattern: `^NEW$`, Message: "new msg"}}
	candN, ruleN := db.SyncGrowthDefinitions(defs)
	if candN < 1 || ruleN < 1 {
		t.Fatalf("sync affected cand=%d rule=%d, want >=1 each", candN, ruleN)
	}
	// 读回：候选与规则都更新
	c, _ := db.GetGrowthCandidate(key)
	if c.Pattern != `^NEW$` || c.Message != "new msg" {
		t.Fatalf("candidate not synced: pattern=%q msg=%q", c.Pattern, c.Message)
	}
	rules, _ := db.ListInterceptRules()
	for _, r := range rules {
		if r.ID == rule.ID && (r.Pattern != `^NEW$` || r.Message != "new msg") {
			t.Fatalf("growth rule not synced: pattern=%q msg=%q", r.Pattern, r.Message)
		}
		if r.ID == nr.ID && r.Pattern != `^KEEP$` {
			t.Fatal("normal rule was modified by sync")
		}
	}
	// 幂等：再同步一次应为 0
	candN, ruleN = db.SyncGrowthDefinitions(defs)
	if candN != 0 || ruleN != 0 {
		t.Fatalf("second sync should be no-op, got cand=%d rule=%d", candN, ruleN)
	}
}
