// Package auditctx carries the audit correlation id across layers.
//
// 放在 internal 而不是 agent 或 llmrec：agent 已依赖 llmrec，llmrec 不能反过来
// 依赖 agent 的 RunInfo；两边都需要的这个字符串只能放在中立层。
package auditctx

import (
	"context"
	"strconv"
	"strings"
)

type ctxKey struct{}

// WithCorrelation attaches one audit correlation id to ctx. An empty id is a
// no-op so callers can pass a derived value without nil checks.
func WithCorrelation(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, id)
}

// CorrelationFrom returns the attached id, or "" when the ctx carries none
// (background jobs, older call sites). Callers must treat "" as "not covered
// by the audit chain" rather than inventing an id.
func CorrelationFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// TaskIDFromCorrelation 从关联号反解出任务 ID（数字形态）。关联号格式由 ForIntent
// 定义：task:<id> 或 task:<id>/intent:<n>。反解失败返回 0。
//
// 用途：出口守卫（traffic/egress_guard.go）从请求头 X-Rapier-Correlation 拿到关联号，
// 据此查该任务授权的本地靶场，让任务级 allow 规则贯通到代理出口层——否则本地放行
// 在前两层生效、却在出口层被全局配置拒成 502。
func TaskIDFromCorrelation(corr string) int64 {
	const prefix = "task:"
	if !strings.HasPrefix(corr, prefix) {
		return 0
	}
	rest := strings.TrimPrefix(corr, prefix)
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i] // 去掉 /intent:<n>
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// ForIntent derives the stable id for one task intent. The same value is used
// by the engine, the LLM recorder and the HTTP tools, so a chain can be walked
// task → intent → model/tool call without a second lookup table.
func ForIntent(taskID string, intentID int64) string {
	if taskID == "" {
		return ""
	}
	if intentID <= 0 {
		return "task:" + taskID
	}
	return "task:" + taskID + "/intent:" + strconv.FormatInt(intentID, 10)
}

type intentKey struct{}

// WithIntent attaches the numeric intent id alongside the correlation string.
// 关联号本身已经含意图号，但解析字符串不可靠；需要落库 intent_id 的调用方
// （如模型调用记录）直接取这里的值。
func WithIntent(ctx context.Context, intentID int64) context.Context {
	if intentID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, intentKey{}, intentID)
}

// IntentFrom returns the attached intent id, or 0 when absent.
func IntentFrom(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	id, _ := ctx.Value(intentKey{}).(int64)
	return id
}
