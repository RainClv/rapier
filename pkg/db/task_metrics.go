package db

import "fmt"

// 过程指标查询用的 activity kind。必须与 agent/capture.go 写入 Activity.Kind 的
// 值一致（harness.KindToolUse = "tool_use"）——曾在测试里误用 "tool_call"，
// 单元测试与生产数据同样错，导致指标恒 0 而测试全绿。
const (
	taskMetricPlannerRoundKind = "round"
	taskMetricToolUseKind      = "tool_use"
)

// TaskMetrics 是任务级过程指标，供 benchmark 与 UI 观察编排效率。
// 与 llm_usage（计量）和 activity（活动流）同源派生，不新增记账点。
type TaskMetrics struct {
	LLMCallCount  int `json:"llm_call_count"`  // 本任务 LLM 调用次数（turns 的可靠代理）
	PlannerRounds int `json:"planner_rounds"`  // planner 唤醒轮次（编排厚度）
	ToolCallCount int `json:"tool_call_count"` // 工具调用次数
}

// GetTaskMetrics 从既有账本派生任务过程指标。
// llm_usage.task_id 是 TEXT，用 CAST 匹配；activity 按 exploration_id + worker/kind 过滤。
func (d *DB) GetTaskMetrics(taskID, explorationID int64) (*TaskMetrics, error) {
	m := &TaskMetrics{}
	// llm_usage.task_id 是 TEXT：显式传字符串，避免 pgx 把 int64 强转 text 的编码错误。
	if err := d.QueryRow(`
SELECT
  (SELECT count(*) FROM llm_usage WHERE task_id = $1),
  (SELECT count(*) FROM activity WHERE exploration_id = $2 AND worker='planner' AND kind=$3),
  (SELECT count(*) FROM activity WHERE exploration_id = $2 AND kind=$4)`,
		fmt.Sprint(taskID), explorationID, taskMetricPlannerRoundKind, taskMetricToolUseKind).Scan(&m.LLMCallCount, &m.PlannerRounds, &m.ToolCallCount); err != nil {
		return nil, err
	}
	return m, nil
}
