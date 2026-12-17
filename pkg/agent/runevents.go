package agent

import (
	"context"
	"log"
	"strconv"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// 运行期结构性事件上报钩子。
//
// 为什么要单独一层：agent 包是纯执行层，不能依赖 db（否则测试、离线运行、
// 被当作库引用的场景全都要拖一个 PG）。因此这里只暴露一个可注入的函数，
// 由 server 层在装配时接到 pg 上（见 server/assembly.go 的 wireRunEvents）。
//
// 事件语义见 db/run_events.go 的 kind 常量：terminal_reason / panic_recovered /
// compression / llm_break。目的是把「这一轮为什么没跑成」变成可聚合的数字，
// 而不是只能翻日志。
//
// 契约：上报必须是 best-effort —— 计数失败绝不能影响主流程。

// RunEventSink reports one structural run event. taskID/worker may be empty.
// The sink must never panic; the caller guards against that.
var RunEventSink func(ctx context.Context, taskID, worker, kind, detail string)

// reportRunEvent sends one structural event to the sink, if wired. A panicking
// sink is swallowed: a broken counter must not take down a run.
func reportRunEvent(ctx context.Context, taskID, worker, kind, detail string) {
	if RunEventSink == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[run-events] sink panicked: %v", r)
		}
	}()
	RunEventSink(ctx, taskID, worker, kind, detail)
}

// ReportPanicRecovered reports a recovered panic. Exported so the server layer
// can report panics it recovers itself (outside the agent package).
func ReportPanicRecovered(ctx context.Context, taskID, worker, detail string) {
	reportRunEvent(ctx, taskID, worker, "panic_recovered", detail)
}

// ReportRunEvent 导出通用结构事件上报，供 server 层记录自己产生的事件
// （如 convergence_divergence 对照诊断）。kind 用 db.RunEvent* 常量。
func ReportRunEvent(ctx context.Context, taskID, worker, kind, detail string) {
	reportRunEvent(ctx, taskID, worker, kind, detail)
}

// runTaskID renders the run's task id as the TEXT form run_events.task_id uses
// (same form llm_usage.task_id carries). Empty when the run isn't task-scoped
// (chat sessions, planner/mainagent runs) — an unknown attribution is better
// than a fabricated one.
func runTaskID(ctx context.Context) string {
	ri := RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return ""
	}
	return strconv.FormatInt(ri.TaskID, 10)
}

// toolWorkerName picks the worker name for attribution: the SDK's AgentID from
// the tool context first (that IS the worker's name), falling back to the run
// info's role-ish fields. Empty when unknown.
func toolWorkerName(ctx context.Context, tc *actool.ToolContext) string {
	if tc != nil && tc.AgentID != "" {
		return tc.AgentID
	}
	return ""
}
