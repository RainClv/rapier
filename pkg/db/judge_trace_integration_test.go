package db

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
)

// 兜底裁决的「前序轮廓」来自三处查询，它们曾经全部返回空：
//   - 会话路径：ConvActivityPage（旧实现用顺序取最早 60 条，最新步骤永远进不来）；
//   - 任务路径：ExplorationStore.ActivityPage（旧实现根本没查 activity 表）；
//   - 规则命中：RecentInterceptRuleIDsForTask（旧实现只按 conversation_id 查，
//     任务路径的 conversation_id 恒为 NULL）。
//
// 这组用例只验证查询本身能拿到数据；端到端接线由 server 层负责。连不上库时
// 自动跳过，不阻塞 CI。
// openTestDB 解析集成测试的目标库，三种情形区别对待：
//
//  1. 设了 RAPIER_TEST_PG_DSN：这是**显式**要求跑集成用例，连不上直接 Fatal，
//     不 Skip——否则 CI 里配错了 DSN 会静默变绿，等于用例不存在。
//  2. 未设 DSN 但存在 config.json：回落到本机开发库，连不上则 Skip（开发者
//     不一定跑着 PG）。
//  3. 两者都没有，或跑了 -short：Skip。
//
// 历史版本只有第 2 种，结果这三条用例在任何自动化环境里都是 Skip，既不
// 会红也不会保护任何东西。显式 DSN 把「有没有真的验过」变成一个可查的事实。
func openTestDB(t *testing.T) *DB {
	t.Helper()
	if testing.Short() {
		t.Skip("-short：跳过数据库集成用例")
	}
	if dsn := strings.TrimSpace(os.Getenv("RAPIER_TEST_PG_DSN")); dsn != "" {
		db, err := Open(dsn)
		if err != nil {
			t.Fatalf("RAPIER_TEST_PG_DSN 已设置但连库失败: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}

	raw, err := os.ReadFile("../../config.json")
	if err != nil {
		t.Skip("未设 RAPIER_TEST_PG_DSN 且无 config.json，跳过集成用例")
	}
	var cfg struct {
		Database struct {
			Host, User, Password, DBName, SSLMode string
			Port                                  int
		} `json:"database"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Skip("config.json 解析失败，跳过集成用例")
	}
	d := cfg.Database
	if d.Host == "" || d.DBName == "" {
		t.Skip("config.json 缺数据库段，跳过集成用例")
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=%s",
		d.User, url.QueryEscape(d.Password), d.Host, d.Port, d.DBName, d.SSLMode)
	db, err := Open(dsn)
	if err != nil {
		t.Skipf("本机库连不上，跳过集成用例: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestRecentInterceptRuleIDsForTaskIntegration(t *testing.T) {
	db := openTestDB(t)
	rows, err := db.Query(`SELECT DISTINCT task_id FROM intercept_pending
		WHERE task_id IS NOT NULL AND rule_id IS NOT NULL LIMIT 1`)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var taskID string
	if !rows.Next() {
		rows.Close()
		t.Skip("库里没有「任务 + 规则命中」的历史记录，跳过")
	}
	_ = rows.Scan(&taskID)
	rows.Close()

	hits, err := db.RecentInterceptRuleIDsForTask(taskID, 10)
	if err != nil {
		t.Fatalf("RecentInterceptRuleIDsForTask: %v", err)
	}
	if len(hits) == 0 {
		t.Fatalf("task %s 有规则命中记录，但 prior_rule_hits 为空", taskID)
	}
	t.Logf("task %s prior_rule_hits=%v", taskID, hits)

	// 会话维度不得把任务维度的记录混进来：两条 SQL 的过滤列不同。
	convHits, err := db.RecentInterceptRuleIDs(0, 10)
	if err == nil && len(convHits) != 0 {
		t.Fatalf("convID=0 应返回空，得到 %v", convHits)
	}
}

func TestTaskScopeWithSourcesIntegration(t *testing.T) {
	db := openTestDB(t)
	rows, err := db.Query(`SELECT DISTINCT task_id FROM task_scope LIMIT 1`)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var taskID int64
	if !rows.Next() {
		rows.Close()
		t.Skip("库里没有 task_scope 记录，跳过")
	}
	if err := rows.Scan(&taskID); err != nil {
		rows.Close()
		t.Fatalf("scan: %v", err)
	}
	rows.Close()

	scopes, err := db.Assets().ListTaskScopeWithSources(taskID)
	if err != nil {
		t.Fatalf("ListTaskScopeWithSources: %v", err)
	}
	if len(scopes) == 0 {
		t.Fatalf("task %d 有 scope 记录，但查询为空", taskID)
	}
	// 至少一条能落到 authorized_scope 里（value/domain/net 三选一非空）。
	nonEmpty := 0
	for _, s := range scopes {
		if s.Value != "" || s.Domain != "" || s.Net != "" {
			nonEmpty++
		}
	}
	if nonEmpty == 0 {
		t.Fatalf("scope 全部为空值: %+v", scopes)
	}
	t.Logf("task %d scopes=%d (非空 %d)", taskID, len(scopes), nonEmpty)
}

func TestTaskActivityPageHasToolUseIntegration(t *testing.T) {
	db := openTestDB(t)
	rows, err := db.Query(`SELECT exploration_id FROM activity
		WHERE kind='tool_use' GROUP BY exploration_id ORDER BY count(*) DESC LIMIT 1`)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var expID int64
	if !rows.Next() {
		rows.Close()
		t.Skip("库里没有 tool_use 活动，跳过")
	}
	_ = rows.Scan(&expID)
	rows.Close()

	items, _, err := db.Exploration(expID).ActivityPage(ActivitySessionFilter{}, 0, 60)
	if err != nil {
		t.Fatalf("ActivityPage: %v", err)
	}
	steps := 0
	for _, a := range items {
		if a.Kind == "tool_use" {
			steps++
		}
	}
	if steps == 0 {
		t.Fatalf("exploration %d 有 tool_use 记录，但最新一页里一个都没取到（旧实现正是这个症状）", expID)
	}
	t.Logf("exploration %d latest page=%d rows, tool_use=%d", expID, len(items), steps)
}

// 兜底诊断的两个聚合查询在真库上必须能跑出数字（空库也返回零值结构，
// 不 panic、不报错）。它们支撑 /api/intercept/judge/insights 面板。
func TestJudgeInsightsIntegration(t *testing.T) {
	db := openTestDB(t)
	in, err := db.JudgeInsights(7)
	if err != nil {
		t.Fatalf("JudgeInsights: %v", err)
	}
	if in.Days != 7 {
		t.Fatalf("Days = %d, want 7", in.Days)
	}
	// 库里今天有裁决，所以 total 必须 > 0；且 by_source 的键只能来自白名单。
	if in.Total == 0 {
		t.Fatal("JudgeInsights total = 0，但库里应有近 7 天裁决")
	}
	for k := range in.BySource {
		switch k {
		case "rule", "model", "unknown":
		default:
			t.Errorf("unexpected by_source key %q", k)
		}
	}
	// 判据编号只能是契约集合内的值。
	for k := range in.RuleCodes {
		switch k {
		case "A1", "A2", "A3", "A4", "A5", "A6", "D1", "D2", "D3", "D4", "D5", "D6", "SCOPE", "ASK", "DEFAULT":
		default:
			t.Errorf("unexpected rule code %q", k)
		}
	}
	if in.PendingNow < 0 {
		t.Errorf("PendingNow = %d", in.PendingNow)
	}
	t.Logf("insights: total=%d model=%d ro=%d fail=%d trace=%d/%d codes=%v",
		in.Total, in.BySource["model"], in.ReadOnlyFastPath, in.ModelFailures,
		in.TraceWithSteps, in.TraceTotal, in.RuleCodes)

	lat, err := db.JudgeLatencyStats(7)
	if err != nil {
		t.Fatalf("JudgeLatencyStats: %v", err)
	}
	if lat.Calls < lat.OKCalls+lat.ErrorCalls {
		t.Errorf("calls=%d < ok=%d + err=%d", lat.Calls, lat.OKCalls, lat.ErrorCalls)
	}
	if lat.P95LatencyMS < lat.P50LatencyMS {
		t.Errorf("p95=%d < p50=%d", lat.P95LatencyMS, lat.P50LatencyMS)
	}
	t.Logf("latency: calls=%d ok=%d err=%d avg=%dms p50=%dms p95=%dms cache_hits=%d",
		lat.Calls, lat.OKCalls, lat.ErrorCalls, lat.AvgLatencyMS, lat.P50LatencyMS, lat.P95LatencyMS, lat.CacheHitCalls)
}
