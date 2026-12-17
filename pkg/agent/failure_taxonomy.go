package agent

import (
	"strings"

	"github.com/RainClv/rapier/internal/norma/harness"
)

// 失败分类账：把「这一轮为什么没跑成」从散落的终态字符串变成 5 个稳定类别。
//
// 数据来源刻意只用现成的账本，不新建表、不查库：
//   - 主信号：run_events 的 terminal_reason detail（<reason>:<state>，由 server 落库）
//   - 辅助信号：Guard 的 ok/blocked/error 归因计数——它已经在 planner 态势里单独
//     成块，故不折进失败分布（任务级计数按行套会重复放大，见 AggregateFailureBreakdown）
//
// 分类是确定性纯函数，不调 LLM、不引入概率分——与 computable.arithmetic 和
// 工件派生三态同一纪律：数字从代码算出来，不采信模型自述。
//
// 为什么需要它：AutoPenBench 后续分析发现约 40% 的「Agent 失败」其实是环境
// 超时，不是模型不会。不分类就会把环境问题当成推理问题去改提示词，优化错方向。

// FailureCategory 是失败归因的稳定类别。取值是契约（态势块按它分组），不要改名。
type FailureCategory string

const (
	FailureEnvTimeout    FailureCategory = "env_timeout"    // 墙钟预算 / 上下文取消
	FailureProtocolDrift FailureCategory = "protocol_drift" // 上下文与协议问题
	FailureToolError     FailureCategory = "tool_error"     // 工具 / 平台拦截
	FailureReasoning     FailureCategory = "reasoning"      // 策略 / 推理问题
	FailureEvidenceGap   FailureCategory = "evidence_gap"   // 找到但证明不了
)

// FailureSignals 是一次归类的全部输入。所有字段来自现成账本。
type FailureSignals struct {
	// TerminalDetail 是 run_events 里 kind=terminal_reason 的 detail，形如
	// "max_turns:exhausted" / "model_error:blocked"。空串表示模型正常结束无终态。
	TerminalDetail string
	// Attributions 是 Guard 的 ok/blocked/error 计数（Bash 工具）。
	Attributions map[string]int
	// EvidenceGap 表示本轮有 finding 停在 unverified / 复测 inconclusive。
	// 由调用方按现有 verification 状态判定，分类器本身不懂证据语义。
	EvidenceGap bool
}

// ClassifyFailure 把一次运行的信号归到单一主类别。
// 返回空串表示「这一轮不是失败」——不要把它当成一个类别去计数。
//
// 优先级（强信号在前，避免一个 timeout 被 guard 的偶发 error 淹没）：
//  0. state==done    —— 不是失败，返回空串（见下）
//  1. evidence_gap   —— 结果性问题，优先于过程信号
//  2. env_timeout    —— 墙钟 / 取消，环境而非模型
//  3. tool_error     —— guard error 占多数，工具/环境在坏
//  4. protocol_drift —— 上下文硬上限 / prompt 过长
//  5. reasoning      —— max_turns / 不正常结束
//
// 为什么 state==done 要短路：server/engine.go 对**每一轮** worker 运行都写一条
// terminal_reason 事件（detail = "<reason>:<state>"），成功收尾也写，形如
// "completed:done"。若不短路，每个成功轮次都会被归成 reasoning，让「失败分布」
// 被成功轮次淹没——planner 读到 reasoning 占多数就会去改提示词，而实际什么都没坏。
// 实测代价：任务 1 的 run_events 里 2 条终态中就有 1 条是 completed:done。
//
// 这里刻意按 state 而不是 reason 判「不是失败」：state 由 engine 的 terminal 分流
// 唯一决定（done/exhausted/blocked），是这一轮结果，比 reason 更接近「失败与否」。
// 未知终态或空 state 仍按失败计（保守：不把可能的故障当成功放过）。
func ClassifyFailure(s FailureSignals) FailureCategory {
	if s.EvidenceGap {
		return FailureEvidenceGap
	}
	reason, state := splitTerminalDetail(s.TerminalDetail)
	if state == "done" {
		return ""
	}
	switch reason {
	case string(harness.ReasonTimeout), string(harness.ReasonAbortedStreaming), string(harness.ReasonAbortedTools):
		return FailureEnvTimeout
	}
	blocked, errored, ok := s.Attributions["blocked"], s.Attributions["error"], s.Attributions["ok"]
	// guard 出错或被拦多于正常调用 → 工具/环境在坏、被 WAF/平台拦打回，
	// 两者都是「外部阻力」而非模型推理问题。用 (error+blocked) > ok 统一判定。
	if errored+blocked > ok && errored+blocked > 0 {
		return FailureToolError
	}
	switch reason {
	case string(harness.ReasonBlockingLimit), string(harness.ReasonPromptTooLong), string(harness.ReasonImageError):
		return FailureProtocolDrift
	case string(harness.ReasonModelError), string(harness.ReasonStopHookPrevented), string(harness.ReasonHookStopped):
		return FailureToolError
	}
	// 剩下的（含 max_turns、exhausted、未知终态、空 detail）归策略问题：
	// 步数用尽没做成、或终态不明，都需要换方向。
	return FailureReasoning
}

// FailureDetailCount 是聚合的输入：一个终态 detail + 它出现的次数。
// 用最小结构而不是直接依赖 db.RunEventCount，让 agent 包保持无 DB 依赖。
type FailureDetailCount struct {
	Detail string
	Count  int
}

// AggregateFailureBreakdown 把 run_events 的终态 detail 分布归一成 5 类计数。
// 这是 server 侧 resolver 的核心——把现成账本折成一张 planner 能直接读的表。
// evidenceGap 由调用方按现有 verification 状态决定。
//
// 刻意不接收 Guard 归因：归因是**任务级**计数（一份 ok/blocked/error），而这里逐行
// 分类的是**单轮**终态。把任务级数字套到每一行上，一任务 3 条 timeout 会被重算成
// 3 条 tool_error，等于把同一个信号按行数放大。guard_attributions 本身已经在
// graph_overview 里单独成块，planner 想看外部阻力不必再从失败分布里读第二遍。
// ClassifyFailure 仍保留 Attributions 入参，供将来拿到「单轮」归因时使用。
//
// 返回空 map 表示「这段时间没有任何失败轮次」——调用方据此不注入该块，而不是
// 注入一个全 0 的表让模型自己猜。
func AggregateFailureBreakdown(terminals []FailureDetailCount, evidenceGap bool) map[string]int {
	out := map[string]int{}
	for _, row := range terminals {
		if row.Count <= 0 {
			continue
		}
		// EvidenceGap 单独计，避免一条终态同时被算进结果类和过程类。
		cat := ClassifyFailure(FailureSignals{TerminalDetail: row.Detail})
		if cat == "" { // state==done：不是失败，跳过
			continue
		}
		out[string(cat)] += row.Count
	}
	if evidenceGap {
		out[string(FailureEvidenceGap)]++
	}
	return out
}

// splitTerminalDetail 拆 "<reason>:<state>"。state 只用于完整性，分类只用 reason。
func splitTerminalDetail(detail string) (reason, state string) {
	if detail == "" {
		return "", ""
	}
	before, after, found := strings.Cut(detail, ":")
	if !found {
		return detail, ""
	}
	return before, after
}
