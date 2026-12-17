package server

import (
	"context"
	"log"
	"strconv"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// 运行期结构性事件的结构化计数。
//
// 与 llm_usage 的分工：llm_usage 回答「花了多少 token / 多少钱」，本表回答
// 「这一轮为什么没跑成」。后者决定下一步该改提示词、加预算，还是修工具——
// 翻日志给不出答案，只有数字能。
//
// 事件种类见 db/run_events.go 的 kind 常量。

// recordRunEvent appends one structural event for a task. Best-effort: a lost
// counter row must never break a run, so errors are logged and swallowed.
func (e *Engine) recordRunEvent(taskID, worker, kind, detail string) {
	if e == nil || e.m == nil || e.m.pg == nil {
		return
	}
	if err := e.m.pg.InsertRunEvent(&db.RunEvent{
		TaskID: taskID,
		Worker: worker,
		Kind:   kind,
		Detail: detail,
	}); err != nil {
		log.Printf("[run-events] insert %s failed: %v", kind, err)
	}
}

// wireRunEvents connects the agent layer's structural-event sink to the PG
// ledger. The agent package stays dependency-free (it must run without a DB);
// this closure is the single place where the two meet.
//
// The sink resolves the task id from the run info attached to ctx (the same
// attribution mechanism the Skill ledger uses — see agent/runinfo.go), so a
// tool-level panic is charged to the right task without threading parameters
// through the tool layer.
func wireRunEvents(pg *db.DB) {
	agent.RunEventSink = func(ctx context.Context, taskID, worker, kind, detail string) {
		if pg == nil {
			return
		}
		if taskID == "" {
			taskID = agentRunTaskID(ctx)
		}
		if err := pg.InsertRunEvent(&db.RunEvent{
			TaskID: taskID,
			Worker: worker,
			Kind:   kind,
			Detail: detail,
		}); err != nil {
			log.Printf("[run-events] insert %s failed: %v", kind, err)
		}
	}
	// 控制平面：verify_cell 判定 reopened 时自动翻案（cell 回 uncertain）。
	// 与上面同一接线点——agent 层只产出判定，host 执行 DB 写入。
	agent.CellReopenSink = func(_ context.Context, cellID int64, reason string) error {
		if pg == nil {
			return nil // 无 DB（测试/离线）时静默跳过，不影响判定
		}
		return pg.ReopenCell(cellID, reason)
	}
}

// agentRunTaskID renders the ctx's run task id as TEXT (run_events.task_id is
// TEXT, same as llm_usage.task_id). Empty when the run isn't task-scoped.
func agentRunTaskID(ctx context.Context) string {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return ""
	}
	return strconv.FormatInt(ri.TaskID, 10)
}
