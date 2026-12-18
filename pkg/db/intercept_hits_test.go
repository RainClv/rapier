package db

import "testing"

// 规则命中计数：+1 原子累加、last_hit_at 刷新、不计入未命中、重置清零。
func TestInterceptRuleHitCounter(t *testing.T) {
	db := openTestDB(t)
	const name = "[测试] 命中计数 lifecycle"
	cleanup := func() { _, _ = db.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name) }
	cleanup()
	t.Cleanup(cleanup)

	rule, err := db.CreateInterceptRule(name, "tool_input", "regex", `^echo hit-test$`, "allow", "test", 1, true, false, 60, "deny")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if rule.HitCount != 0 || rule.LastHitAt != nil {
		t.Fatalf("new rule should start at 0 hits: %+v", rule)
	}
	for i := 1; i <= 3; i++ {
		if err := db.BumpInterceptRuleHit(rule.ID); err != nil {
			t.Fatalf("bump %d: %v", i, err)
		}
	}
	// 读回
	rules, err := db.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	var got *InterceptRule
	for i := range rules {
		if rules[i].ID == rule.ID {
			got = &rules[i]
		}
	}
	if got == nil {
		t.Fatal("rule not found")
	}
	if got.HitCount != 3 {
		t.Fatalf("hit_count=%d want 3", got.HitCount)
	}
	if got.LastHitAt == nil {
		t.Fatal("last_hit_at should be set after bump")
	}
	// ruleID <= 0 不计数、不报错
	if err := db.BumpInterceptRuleHit(0); err != nil {
		t.Fatalf("bump 0 should be no-op: %v", err)
	}
	// 更新规则不应清零命中数
	if _, err := db.UpdateInterceptRule(rule.ID, name, "tool_input", "regex", `^echo hit-test2$`, "allow", "test2", 2, true, false, 60, "deny"); err != nil {
		t.Fatalf("update: %v", err)
	}
	rules, _ = db.ListInterceptRules()
	for i := range rules {
		if rules[i].ID == rule.ID && rules[i].HitCount != 3 {
			t.Fatalf("update must not reset hit_count, got %d", rules[i].HitCount)
		}
	}
	// 重置清零
	if _, err := db.ResetInterceptRuleHits(); err != nil {
		t.Fatalf("reset: %v", err)
	}
	rules, _ = db.ListInterceptRules()
	for i := range rules {
		if rules[i].ID == rule.ID {
			if rules[i].HitCount != 0 || rules[i].LastHitAt != nil {
				t.Fatalf("after reset: hit_count=%d last_hit_at=%v", rules[i].HitCount, rules[i].LastHitAt)
			}
		}
	}
}
