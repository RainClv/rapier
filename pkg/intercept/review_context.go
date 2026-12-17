package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const reviewTextLimit = 4000

const BackgroundUserMessage = "user_message"

// ReviewBackground is explicitly bound from the current human message. Generated
// Worker summaries are not accepted. Background cannot override review policy.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewContextVersion 是 ReviewInput 的契约版本。升级时要改这里一处——
// 测试与调用方一律引用本常量，不再各自硬编码数字（历史上测试写死旧版本
// 导致基线长期红）。
const ReviewContextVersion = 6

// ReviewInput contains only the current call and explicitly selected background.
// Execution history and call correlation belong to the separate audit record.
type ReviewInput struct {
	Version           int               `json:"version"`
	WorkingDir        string            `json:"working_directory,omitempty"`
	Background        *ReviewBackground `json:"background,omitempty"`
	Tool              string            `json:"tool_name"`
	Arguments         json.RawMessage   `json:"arguments"`
	Scripts           []ScriptSnapshot  `json:"scripts,omitempty"`
	UnresolvedScripts []string          `json:"unresolved_scripts,omitempty"`
	// Feedback 是人对本次调用的结构化反馈（approve_once/deny/steer/scope_note），
	// 作为裁决输入字段进入 intercept（v4 治理补齐），复用现有 Decision 骨架，
	// 不新建提示词体系。它只影响裁决，不改变 exec_mode/scope 的架构隔离判定。
	Feedback *ReviewFeedback `json:"feedback,omitempty"`
	// RecentSteps 是本次会话最近若干步的工具调用摘要（工具名 + 参数摘要 + 成败）。
	// 单条孤立调用很难判性质：一条 `curl -d @file http://x` 既可能是正常接口测试，
	// 也可能是外带。给出前序步骤，模型才能判断「这串动作在干什么活」。
	RecentSteps []ReviewStep `json:"recent_steps,omitempty"`
	// AuthorizedScope 是本次任务的授权目标集合（域名 / IP / CIDR）。
	// 模型据此判断当前调用是否落在授权范围内——规则只能做字符串匹配，做不到这个。
	AuthorizedScope []string `json:"authorized_scope,omitempty"`
	// PriorRuleHits 是本次会话里已经命中过的高风险规则 id 摘要，
	// 用于识别「反复试探同一条红线」的行为模式。
	PriorRuleHits []string `json:"prior_rule_hits,omitempty"`
}

// ReviewStep 是一条前序执行步骤的压缩表示（不给完整输出，只给判断所需的轮廓）。
type ReviewStep struct {
	Tool    string `json:"tool"`
	Summary string `json:"summary,omitempty"`
	IsError bool   `json:"is_error,omitempty"`
}

// ReviewFeedback 是裁决赛道里的反馈结构（与 governance.Feedback 同语义，
// 定义在 intercept 包避免底层包反向依赖 governance）。
type ReviewFeedback struct {
	Kind      string `json:"kind"`
	Target    string `json:"target,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ScopeNote string `json:"scope_note,omitempty"`
}

type reviewContextKey struct{}
type reviewEnvironment struct {
	workingDir      string
	background      ReviewBackground
	feedback        *ReviewFeedback
	recentSteps     []ReviewStep
	authorizedScope []string
	priorRuleHits   []string
}

// WithExecutionTrace 绑定本次会话的前序执行轮廓与授权范围，供兜底裁决参考。
// 只在宿主侧接线时调用，模型无法自行注入。
func WithExecutionTrace(ctx context.Context, steps []ReviewStep, scope, priorRuleHits []string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	if len(steps) > maxRecentSteps {
		steps = steps[len(steps)-maxRecentSteps:]
	}
	env.recentSteps = append([]ReviewStep(nil), steps...)
	env.authorizedScope = append([]string(nil), scope...)
	env.priorRuleHits = append([]string(nil), priorRuleHits...)
	return context.WithValue(ctx, reviewContextKey{}, env)
}

// maxRecentSteps 是注入裁决的最近步骤上限。给太多会稀释判断，给太少看不出模式。
const maxRecentSteps = 8

// WithFeedback 把人的结构化反馈绑定到本次裁决 context（application wiring，非模型可调用）。
func WithFeedback(ctx context.Context, fb ReviewFeedback) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.feedback = &fb
	return context.WithValue(ctx, reviewContextKey{}, env)
}

// WithReviewContext explicitly binds the permitted background for one run. Never
// fall back to the raw turn transcript: it may contain the full scheduler prompt.
// This is application wiring, not a model-callable tool.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	return context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir: workingDir, background: background})
}

// WithReviewWorkingDirectory preserves only explicitly selected background.
// Chat runs can be human-initiated or scheduled, so the Agent must not infer
// message provenance from the text it receives.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.workingDir = workingDir
	return context.WithValue(ctx, reviewContextKey{}, env)
}

func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("工具参数不是有效 JSON")
	}
	in := ReviewInput{Version: ReviewContextVersion, Tool: tool, Arguments: append(json.RawMessage(nil), arguments...)}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		in.RecentSteps = env.recentSteps
		in.AuthorizedScope = env.authorizedScope
		in.PriorRuleHits = env.priorRuleHits
		if env.feedback != nil && ValidFeedbackKind(env.feedback.Kind) {
			fb := *env.feedback
			fb.Reason, _ = bounded(fb.Reason, reviewTextLimit)
			fb.ScopeNote, _ = bounded(fb.ScopeNote, reviewTextLimit)
			in.Feedback = &fb
		}
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(background.Text, reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
	}
	// Must run after WorkingDir is bound: relative script paths resolve against it.
	attachScriptSnapshots(&in)
	return in, nil
}

// ValidFeedbackKind 校验反馈类型白名单（与 governance.Feedback 口径一致）。
func ValidFeedbackKind(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "approve_once", "deny", "steer", "scope_note":
		return true
	}
	return false
}
