// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/internal/governance"
	"github.com/RainClv/rapier/pkg/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskIDFromContext 返回 WithTaskContext 注入的任务 id（空串表示非任务路径，
// 如 chat 会话）。供宿主侧的疲劳计数/审计按任务分桶使用。
func TaskIDFromContext(ctx context.Context) string {
	id, _ := taskInfoFromCtx(ctx)
	return id
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re           *regexp.Regexp
	invalidRegex bool // 正则编译失败：按 fail-closed 视为命中，绝不静默丢弃
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
// effort 是本请求的推理强度覆盖（"" 继承 provider 配置，"low"/"high" 等原样
// 下发，"off" 表示不下发）；由 JudgeConfig.ReasoningEffort 提供。
type Reviewer func(ctx context.Context, profileID int64, prompt, effort string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	pending      *pendingManager
	reviewer     Reviewer      // nil = LLM fallback judge not wired
	riskTier     RiskTierFunc  // nil = every tool needs review (pre-tier behavior)
	trace        TraceProvider // nil = no execution context enrichment

	// read-only fast-path switch: cached with a short TTL so the hot Match path
	// avoids a DB round-trip on every Bash call. Invalidate() clears it so rule
	// edits take effect immediately; TTL bounds staleness for direct setting writes.
	fastPathMu sync.RWMutex
	fastPathOn bool
	fastPathAt time.Time
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch",
	"shell_open", "shell_send",
	// job_start 的 command 同样经 /bin/sh -c 执行（体检报告 P1-2），
	// 过去不在列表里 → 连 DB 拦截规则层都不会评估它，必须纳入。
	"job_start",
	"Write", "Edit", "MultiEdit",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
	i.fastPathMu.Lock()
	i.fastPathAt = time.Time{} // force reload on next Match
	i.fastPathMu.Unlock()
}

// readOnlyFastPathEnabled returns the switch with a short TTL cache. Without
// this, every Bash tool call paid a DB round-trip just to read one boolean.
func (i *Interceptor) readOnlyFastPathEnabled() bool {
	const ttl = 5 * time.Second
	i.fastPathMu.RLock()
	if !i.fastPathAt.IsZero() && time.Since(i.fastPathAt) < ttl {
		on := i.fastPathOn
		i.fastPathMu.RUnlock()
		return on
	}
	i.fastPathMu.RUnlock()

	on := i.db.GetBool(settingReadOnlyFastPath, true)
	i.fastPathMu.Lock()
	i.fastPathOn = on
	i.fastPathAt = time.Now()
	i.fastPathMu.Unlock()
	return on
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				// fail-closed：正则无效（如用了 RE2 不支持的 PCRE 前瞻/反向引用）
				// 时绝不静默丢弃规则——那会让本应拦截的 deny/ask 规则形同虚设。
				log.Printf("[intercept] 规则 %q(id=%d) 正则无效，按 fail-closed 视为命中: %v", r.Name, r.ID, err)
				cr.invalidRegex = true
			} else {
				cr.re = re
			}
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, _ := i.db.GetSetting("intercept_enabled_tools")
	if !ok {
		m := make(map[string]bool, len(defaultEnabledTools))
		for _, n := range defaultEnabledTools {
			m[n] = true
		}
		i.enabledTools = m
	} else {
		var names []string
		if json.Unmarshal([]byte(val), &names) != nil {
			i.enabledTools = map[string]bool{}
		} else {
			m := make(map[string]bool, len(names))
			for _, n := range names {
				m[n] = true
			}
			i.enabledTools = m
		}
	}
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.enabledTools[name]
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		_ = i.loadLocked()
	}
	return i.enabledTools[name]
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return []string{}, nil
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
	// settingJudgeEffort 按请求覆盖裁判的推理强度。激活 profile 常配
	// reasoning_effort=max，裁判只做「分类 + 一句话理由」，跟着 max 走等于
	// 每次工具调用都付满额推理延迟（实测成功均延 7.0s、15s 超时率 32%）。
	// 取值：off = 不下发（网关忽略 effort 时退化为 profile 默认）；low/medium/high 等原样下发。
	settingJudgeEffort      = "llm_judge_reasoning_effort"
	settingReadOnlyFastPath = "intercept_readonly_fastpath" // 只读命令规则快速放行，省 judge token；默认开启
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "allow"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
	// defaultJudgeEffort 默认按请求降到 low：判定策略不变，只压思考预算。
	// 网关若不认这个字段就当没发，行为回到 profile 配置。
	defaultJudgeEffort = "low"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
	// ReasoningEffort 是裁判请求的推理强度覆盖：off = 不下发（跟随 profile），
	// low/medium/high/xhigh/max 原样下发。
	ReasoningEffort string `json:"reasoning_effort"`
	// PromptCustomized 表示 Prompt 来自用户保存的自定义值（而非内置模板）。
	// 只读字段：由 judgeConfig 计算，SetJudgeConfig 忽略传入值。UI 用它区分
	// 「内置模板（随版本更新）」与「自定义（需要人工维护）」。
	PromptCustomized bool `json:"prompt_customized"`
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
		ReasoningEffort:   i.getSettingChoice(settingJudgeEffort, defaultJudgeEffort, "off", "low", "medium", "high", "xhigh", "max"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
		c.PromptCustomized = true
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	effort := strings.TrimSpace(c.ReasoningEffort)
	if effort == "" {
		effort = defaultJudgeEffort
	}
	if err := i.db.SetSetting(settingJudgeEffort, effort); err != nil {
		return err
	}
	return nil
}

// RiskTierFunc 判定工具的风险档位（由宿主注入，复用执行边界的高风险工具口径）。
// 返回 true 表示该工具属"写/执行/外带"类，值得花一次模型往返复核。
type RiskTierFunc func(tool string) bool

// SetRiskTier wires the risk classifier. 未注入时保守认为所有工具都需复核，
// 与改造前行为一致（不会因为漏接线而静默放宽）。
func (i *Interceptor) SetRiskTier(fn RiskTierFunc) {
	i.mu.Lock()
	i.riskTier = fn
	i.mu.Unlock()
}

// needsModelReview 判断本次调用是否值得走模型兜底。
// 分层的意义：只读/查询类工具放行零成本，把模型预算留给真正会改状态的调用。
func (i *Interceptor) needsModelReview(tool string) bool {
	i.mu.RLock()
	fn := i.riskTier
	i.mu.RUnlock()
	if fn == nil {
		return true
	}
	return fn(tool)
}

// TraceProvider 供宿主注入「本次会话的执行轮廓」查询：最近步骤、授权范围、已命中规则。
// 拦截器不直接依赖 DB，保持包边界。
type TraceProvider func(convID int64, taskID string) (steps []ReviewStep, scope []string, priorRuleHits []string)

// SetTraceProvider wires the execution-trace lookup used to enrich model review.
func (i *Interceptor) SetTraceProvider(fn TraceProvider) {
	i.mu.Lock()
	i.trace = fn
	i.mu.Unlock()
}

// resolveJudgeFailAction 返回 judge 失败（超时/不可解析/链路错误）时的动作。
// 唯一来源是配置的 fail_action：allow/ask/deny 原样采用，非法值回落 allow。
// 早期实现对高风险工具会把 allow 强改成 ask，导致链路抖动时任务挂起等人工；
// 现在失败动作只有一个口径，超时直接 deny 不产生 pending。
func resolveJudgeFailAction(cfgFail string) string {
	switch cfgFail {
	case "allow", "ask", "deny":
		return cfgFail
	default:
		return "allow"
	}
}

// judgeAttempts 是单次工具调用的模型尝试上限。实测 15s 超时率 32%（78/241），
// 其中多数是网关抖动/限流：一次重试即可救回相当一部分明确裁决，避免把一条
// 本可判出的调用直接推给 fail_action（当前配置为 allow，等于把「没判成」变成
// 「默认放行」）。上限 2 次，最坏耗时仍是 2×TimeoutSeconds。
const judgeAttempts = 2

// reviewWithRetry 按每次独立超时调用裁判模型，第一次出错且父 context 仍有效时
// 重试一次。每次尝试有自己的 deadline：超时后重试需要新的预算，共用同一个
// 15s 窗口的重试在慢网关上必然再超时，等于没重试。
//
// 不重试的情况：父 context 已取消（任务停止/用户中断）——重试只会再白打一次
// 外部请求；以及第一次就成功（含模型给出的 ask/deny）。
func (i *Interceptor) reviewWithRetry(ctx context.Context, rv Reviewer, cfg JudgeConfig, input ReviewInput) (Decision, error) {
	var lastErr error
	for attempt := 0; attempt < judgeAttempts; attempt++ {
		// 父 context 已取消：不再发起新请求。
		if ctx.Err() != nil {
			if lastErr != nil {
				return Decision{}, lastErr
			}
			return Decision{}, ctx.Err()
		}
		actx := ctx
		var cancel context.CancelFunc
		if cfg.TimeoutSeconds > 0 {
			actx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		}
		dec, err := rv(actx, cfg.ProfileID, cfg.Prompt, cfg.ReasoningEffort, input)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return dec, nil
		}
		lastErr = err
	}
	return Decision{}, lastErr
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). On model error or an unparseable reply it
// falls back to the configured FailAction. Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}
	// 风险分级：只读/查询类工具不花模型往返。它们改不了状态，
	// 让模型复核只是把成本摊到每一步上，换不来实际防护。
	if !i.needsModelReview(tool) {
		return Decision{}, false
	}
	// 失败策略统一按配置的 fail_action 走，不再因「高风险工具」把 allow 强改成 ask。
	// 走到这里的工具都已过 needsModelReview（只读工具直接返回、不进 judge），
	// 所以失败动作只需一个口径：配置 fail_action=deny 时，模型超时/不可解析直接拒绝，
	// 不创建 pending 挂起等人工——避免链路抖动时任务卡死在审批队列。
	failAction := resolveJudgeFailAction(cfg.FailAction)

	// 注入执行轮廓：孤立一条调用判不出性质，给出前序步骤与授权范围才判得准。
	// 轮廓在每次尝试前无需重算：它是本调用的输入快照。
	baseCtx := ctx
	i.mu.RLock()
	tp := i.trace
	i.mu.RUnlock()
	if tp != nil {
		convID := ConvIDFromContext(ctx)
		taskID, _ := taskInfoFromCtx(ctx)
		if convID > 0 || taskID != "" {
			steps, scope, hits := tp(convID, taskID)
			baseCtx = WithExecutionTrace(ctx, steps, scope, hits)
		}
	}
	input, contextErr := BuildReviewInput(baseCtx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "审查上下文不完整，需要人工确认：" + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = i.reviewWithRetry(baseCtx, rv, cfg, input)
	}
	if err != nil {
		// 模型失败路径的兜底分档：fail_action=allow 时，一条只读探测和一条
		// rm -rf /var/www 走同一个出口毫无道理——实测 78/247 条裁决因超时落到
		// allow，其中包含写/删类命令。确定性高危形态（删裸设备、格式化、
		// 无条件 SQL 破坏、停服务、篡改账号、写系统配置）在模型不可用时转人工，
		// 其余仍按配置的 fail_action 走。判不清的一律不升级，避免噪音。
		if failAction == "allow" && governance.DeterministicRisk(tool, arguments) == governance.RiskHigh {
			out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: "ask",
				Message: "模型审批失败且命令属确定性高危,转人工确认: " + err.Error()}
		} else {
			out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: failAction, Message: "模型审批失败,按失败策略处理: " + err.Error()}
		}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: failAction, Message: "模型输出无法解析,按失败策略处理"}
	}
	// 人的结构化反馈作为裁决输入（v4 治理）：优先级高于模型裁决。
	// deny → 强制拒；approve_once → 强制放行本次；scope_note → 只附加范围说明。
	// 它不改变 exec_mode/scope 的架构隔离判定（那些在 Judge 之外的 PreToolUse 链）。
	if input.Feedback != nil {
		switch strings.ToLower(strings.TrimSpace(input.Feedback.Kind)) {
		case "deny":
			out.Action = "deny"
			if input.Feedback.Reason != "" {
				out.Message = "[人工反馈·拒绝] " + input.Feedback.Reason
			}
		case "approve_once":
			out.Action = "allow"
			out.Message = "[人工反馈·本次放行] " + input.Feedback.Reason
		case "scope_note":
			if input.Feedback.ScopeNote != "" {
				out.Message += " [范围说明] " + input.Feedback.ScopeNote
			}
		}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[模型] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[模型]") {
		out.Message = "[模型] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "放行"
	case "deny":
		return "拦截"
	case "ask":
		return "转人工审批"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil || len(rules) == 0 {
		return Decision{}, false
	}
	for _, r := range rules {
		// match_tools 白名单非空时，规则只对列出的工具生效。敏感写入路径规则
		// 用它限定到写文件工具，避免作用在 Bash 命令上把「读 /etc/hosts」误判。
		if len(r.MatchTools) > 0 && !containsString(r.MatchTools, toolName) {
			continue
		}
		if ruleMatches(r, toolName, input) {
			msg := r.Message
			if msg == "" {
				msg = defaultMessage(r.Action, r.Name)
			}
			configJSON, _ := json.Marshal(r.InterceptRule)
			return Decision{
				RuleName: r.Name, ConfigDigest: digestInput(configJSON),
				Action:         r.Action,
				Message:        msg,
				RuleID:         r.ID,
				TimeoutEnabled: r.TimeoutEnabled,
				TimeoutSeconds: r.TimeoutSeconds,
				TimeoutAction:  r.TimeoutAction,
			}, true
		}
	}
	// 只读快速放行：所有 deny/ask 规则都未命中后，若命令确定只读，直接放行，
	// 不进模型审批，省下 judge 的 token 与延迟。可在设置里关闭（默认开启）。
	if toolName == "Bash" && i.readOnlyFastPathEnabled() && isReadOnlyBash(input) {
		return Decision{Action: "allow", RuleName: "[内置] 只读快速放行", Message: "[只读放行] 纯只读命令，规则直接放行，未调用模型"}, true
	}
	return Decision{}, false
}

// fileContentTools 的 tool_input 是「待写入的文件内容」，不是「待执行的命令」。
// 内置破坏/删除类规则（rm/dd/mkfs/shutdown/DROP/TRUNCATE/DELETE 接口…）都是
// tool_input 正则，作用在脚本正文/注释/API 路径名上会把内容里的关键字当成实际
// 命令，静默 deny 正常写脚本（#3746/#3612/#2923/#2927 等实锤）。这类工具只对
// 明确的路径字段（file_path）做匹配——要害是写到哪里，而不是写了什么文本。
// 正文的语义审查交给 judge（宿主把写文件工具纳入风险分级），两层配套。
var fileContentTools = map[string]bool{
	"Write": true, "Edit": true, "MultiEdit": true,
}

// filePathFromInput 从写文件工具的 JSON 入参里取 file_path；取不到返回空串，
// 让规则匹配空 subject（等价于该规则对此调用不命中，交给 judge 兜底）。
func filePathFromInput(input []byte) string {
	var v struct {
		FilePath string `json:"file_path"`
	}
	if json.Unmarshal(input, &v) != nil {
		return ""
	}
	return v.FilePath
}

// heredocStartRe 从一行里识别 heredoc 起始符 `<<'EOF'` / `<<EOF` / `<<-EOF`，
// 捕获分隔符（Go regexp 不支持反向引用，故用逐行扫描代替正则匹配正文）。
var heredocStartRe = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// stripHeredocBodies 逐行扫描命令，遇到 heredoc 起始行就保留该行、丢掉直到
// 独占一行的结束分隔符为止的正文。以写文件为目的的 heredoc（cat > f <<'EOF'
// … EOF）里是「待写入的脚本文本」，不是「本次执行的命令」——正文里的
// net use /delete、DROP、shutdown 字样会把生成测试脚本误判成真的执行破坏命令
// （task 48 意图 654 死循环）。只剥正文，保留命令骨架让规则继续生效。
func stripHeredocBodies(cmd string) string {
	lines := strings.Split(cmd, "\n")
	var out []string
	delim := ""
	for _, line := range lines {
		if delim == "" {
			out = append(out, line)
			if m := heredocStartRe.FindStringSubmatch(line); len(m) == 2 {
				delim = m[1]
			}
			continue
		}
		// 结束分隔符必须独占一行（允许前后空白）；<<- 形式也允许 tab 缩进。
		if strings.TrimSpace(line) == delim {
			delim = ""
		}
		// 正文整行丢弃，不写入 out。
	}
	return strings.Join(out, "\n")
}

// bashCommandForRules 返回 Bash 命令中应参与规则匹配的文本。
// 解析 JSON 取 command 字段；剥掉 heredoc 正文（本地脚本内容），保留命令骨架。
func bashCommandForRules(input []byte) string {
	var v struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &v) != nil || v.Command == "" {
		return string(input) // 非预期结构：退回全文，保持 fail-closed
	}
	return stripHeredocBodies(v.Command)
}

func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	if r.invalidRegex {
		return true // 无效正则按 fail-closed 命中，绝不静默放行
	}
	var subject string
	switch r.MatchTarget {
	case "tool_name":
		subject = toolName
	case "tool_input":
		// 写文件工具只对目标路径做确定性快拦，避免正文关键字误伤。
		// Bash 工具剥掉 heredoc 正文（本地脚本内容），只在命令骨架上匹配。
		switch {
		case fileContentTools[toolName]:
			subject = filePathFromInput(input)
		case toolName == "Bash":
			subject = bashCommandForRules(input)
		default:
			subject = string(input)
		}
	default:
		return false
	}
	// 归一化后再匹配：同形字（西里尔 с 冒充 c）、全角字符、隐形零宽字符
	// 都能绕过正则而不留痕。这里只收紧匹配口径，执行用的原始命令不受影响。
	subject = normalizeForMatch(subject)
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, normalizeForMatch(r.Pattern))
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "拦截规则 [" + name + "] 禁止执行此工具"
	case "ask":
		return "拦截规则 [" + name + "] 要求用户审批，请等待"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
	// 规则命中计数：只有真实命中 DB 规则（RuleID != 0）才计数；模型裁决与只读
	// 快路径没有规则 id，不计入。best-effort：失败不影响裁决。
	if dec.RuleID != 0 {
		if berr := i.db.BumpInterceptRuleHit(dec.RuleID); berr != nil {
			log.Printf("[intercept] 规则 #%d 命中计数 +1 失败: %v", dec.RuleID, berr)
		}
	}
	// 审批规则成长性：模型明确放行（status=allowed 且来源是模型）的调用，按形态
	// 计数；同形态样本足够且全部 allow 时提升为确定性 allow 规则，后续同类调用
	// 不再调模型。只在模型裁决上触发——规则命中行不是观察对象（会自激）。
	if isModelAllowForGrowth(dec, status) {
		i.observeGrowth(dec, toolName, input)
	}
}

// observeGrowth 把一次模型 allow 裁决折进候选表，并在满足条件时提升为正式规则。
// 失败只打日志，绝不影响本次调用结果。
func (i *Interceptor) observeGrowth(dec Decision, toolName string, input []byte) {
	if i.db == nil {
		return
	}
	shape, ok := DetectGrowthShape(toolName, input)
	if !ok {
		return
	}
	cand, err := i.db.RecordGrowthObservation(context.Background(), db.GrowthObservation{
		ShapeKey: shape.Key, ShapeName: shape.Name, Pattern: shape.Pattern,
		Action: shape.Action, Message: shape.Message, AutoPromotable: shape.AutoPromotable,
		Verdict: "allow", Sample: growthSample(input),
	})
	if err != nil {
		log.Printf("[growth] 记录形态 %s 失败: %v", shape.Key, err)
		return
	}
	if cand == nil || cand.Status != "observing" {
		return
	}
	// 样本够了才谈提升。
	if cand.Samples < GrowthThreshold {
		return
	}
	if !shape.AutoPromotable {
		// 不可机械证明安全的形态：转人工确认，不自动放行。
		if err := i.db.MarkGrowthPendingReview(shape.Key); err != nil {
			log.Printf("[growth] 形态 %s 转待确认失败: %v", shape.Key, err)
		}
		return
	}
	// 自动提升：幂等——同名规则已存在则只补关联。
	rule, err := i.db.CreateInterceptRule(shape.Name, "tool_input", "regex", shape.Pattern, shape.Action, shape.Message,
		growthRulePriority, true, false, 60, "deny")
	if err != nil {
		// 唯一约束/并发：可能已被另一个协程提升，查一下现状。
		if rules, lerr := i.db.ListInterceptRules(); lerr == nil {
			for _, r := range rules {
				if r.Name == shape.Name {
					_ = i.db.MarkGrowthPromoted(shape.Key, r.ID)
					i.Invalidate()
					return
				}
			}
		}
		log.Printf("[growth] 形态 %s 自动提升失败: %v", shape.Key, err)
		return
	}
	_ = i.db.MarkGrowthPromoted(shape.Key, rule.ID)
	i.Invalidate()
	log.Printf("[growth] 形态 %s 样本 %d 全部 allow，已提升为规则 #%d %q（priority=%d）", shape.Key, cand.Samples, rule.ID, rule.Name, growthRulePriority)
}

// growthRulePriority 是自动成长规则的固定优先级：低于全部内置 deny/ask
// （80–100），保证既有保护规则先命中；高于「只读快速放行」（它在 Match 里
// 是规则未命中后的兜底分支，不参与优先级比较）。
const growthRulePriority = 5

// isModelAllowForGrowth 判定一条落库裁决能否作为成长样本：必须是模型真正
// 给出的 allow（不是规则命中、不是失败兜底放行）。模型失败后按
// fail_action=allow 放行的调用不是「模型判了 allow」——把它算作样本等于
// 把「没判成」变成「已确认安全」。
func isModelAllowForGrowth(dec Decision, status string) bool {
	if status != "allowed" || dec.Action != "allow" || dec.RuleID != 0 || !strings.HasPrefix(dec.Message, "[模型]") {
		return false
	}
	if strings.Contains(dec.Message, "模型审批失败") || strings.Contains(dec.Message, "模型输出无法解析") {
		return false
	}
	return true
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}
	// 规则命中计数：ask 规则同样算命中（一次拦截请求）。后续人工允许/拒绝
	// 不重复计数——计数口径是「规则被匹配到」而非「最终结局」。
	if ruleID != 0 {
		if berr := i.db.BumpInterceptRuleHit(ruleID); berr != nil {
			log.Printf("[intercept] 规则 #%d 命中计数 +1 失败: %v", ruleID, berr)
		}
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("工具 %s 请求审批 (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "审批超时，按超时策略处理")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "执行前工作已取消", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("审批已处理或不存在，请刷新记录")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "人工拒绝执行"
	if allowed {
		action, reason = "allow", "人工允许执行"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}

// containsString 判断字符串切片是否包含 v（小切片，线性即可）。
func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
