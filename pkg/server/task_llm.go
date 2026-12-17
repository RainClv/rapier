package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/transcript"
	"github.com/RainClv/rapier/pkg/llmrec"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

// isChainFailoverError 决定这个错误是否该把当前 profile 从任务链里摘掉、切到下一条。
//
// 除了额度耗尽，空响应（HTTP 200 但零内容块）也算：这条链路此刻产不出任何可用
// 结果，而同 provider 的重试已经在 streamTaskLLM 里用完了，再留着它只会让任务
// 每轮都失败。它不进 isQuotaExhaustedError，是因为空响应不能证明账户欠费——
// 那会把任务链的整体判定（含熔断）误导向计费问题；但"这条链路当下不可用"这个
// 结论是成立的，摘掉它、换下一条继续跑是唯一能自愈的动作。
//
// 摘除只写 task_llm_profiles 的 status/last_error，不动全局 profile 的启用状态，
// 所以其他任务仍可继续用同一配置；真实原因由 last_error 的文案承载。
func isChainFailoverError(err error) bool {
	if isQuotaExhaustedError(err) {
		return true
	}
	return errors.Is(err, llm.ErrEmptyCompletion)
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry 是这次选中的配置解析出来的重试参数(profile 覆盖 → 全局策略 → 内置默认)。
	// 同 provider 安全窗口重试按它走,所以换了 profile 就换一套重试节奏。
	retry agent.RetryConfig
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
}

// current resolves the provider this role runs on, by precedence:
// Agent 绑定 → 任务 LLM 配置链 → 全局/环境配置。
// 绑定优先于任务链：某个角色被显式指定了模型，就一直跑在那个模型上；绑定不存在或
// 构建失败时才降级到任务链，任务链为空时再降级到全局配置。
//
// 配置始终是软偏好、不是硬边界：链虽非空但已全耗尽（ActiveID==nil），或激活配置
// 构建失败时，都降级到全局池继续跑业务，而不是抛 chainExhausted 中断任务。全局
// provider 是 poolForActive 包过的池，自带轮换+熔断，能接着找可用配置。降级后
// profileID 保持 0 —— 全局侧错误沿用既有"不改任务链状态、直接透传"语义，不会
// 弹回任务链形成循环。
// 返回的 profile id 只有走任务链且构建成功时才非零 —— streamTaskLLM 以此判断
// 额度错误是否应该推进任务的故障转移状态。
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		sel.profileID = *pt.ActiveLLMProfileID
		prov, cfg, ok := r.s.providerForProfile(sel.profileID)
		if ok {
			sel.provider, sel.retry = prov, cfg.Retry
			return sel, nil
		}
		// 链上的激活配置失效（被删/损坏）→ 清掉 profileID，落到全局池。
		// 保持 profileID=0 让后续错误不改任务链状态、不弹回链。
		sel.profileID = 0
	}
	// 链为空、链全耗尽（ActiveID==nil）、或激活配置构建失败都会走到这里，
	// 统一降级到全局池 —— 配置是软偏好，不能成为业务中断源。
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForProfile(*pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // 未解析出配置时是零值 0
	return cfg.MaxTokens
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: r.current,
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, transition, cause)
		},
	}
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	for {
		selection, err := hooks.current()
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// 同 provider 安全窗口重试:非流式调用要么整体成功、要么整体失败,没有
		// 中途已交付输出的问题,所以任何瞬时失败都可原样重试。
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			msg, sr, usage, callErr = selection.provider.Complete(ctx, req)
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := backoffOf(attempt)
				log.Printf("[task-llm] task %s 非流式调用失败,%v 后同 provider 重试 (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					break // 退避期间 ctx 取消 → 停止重试
				}
				continue
			}
			break
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: 显式链已被清空;非额度错误:透传。二者都不改任务 failover 状态。
		if selection.profileID == 0 || !isChainFailoverError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			// 链已耗尽（exhaust 把 active 置 NULL），但配置是软偏好：不中断业务，
			// 回到循环顶部让 current() 降级到全局池。下一轮 selection.profileID==0，
			// 全局侧失败走上面的透传分支直接返回，不会弹回链形成循环。
			log.Printf("[task-llm] task %s 任务链已耗尽，降级到全局池继续: %v", taskID, callErr)
			continue
		}
		// 没有任何输出交付给调用方,换下一个 profile 重放同一逻辑请求是安全的。
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			selection, err := hooks.current()
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// 同 provider 安全窗口重试:committed 之前(还没向调用方交付任何输出)
			// 的瞬时失败可以原样重放,不会重复模型输出或工具执行。committed 之后、
			// ctx 取消、或确定性/额度错误则跳出,交给下方原有的透传/故障转移逻辑。
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				for event, err := range selection.provider.Stream(ctx, req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !yield(buffered, nil) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !yield(event, nil) {
						return
					}
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := backoffOf(attempt)
					log.Printf("[task-llm] task %s 提交前流失败,%v 后同 provider 重试 (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						break // 退避期间 ctx 取消 → 停止重试
					}
					continue
				}
				break
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isChainFailoverError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed {
				// 已向调用方交付输出，重放会重复模型输出/工具副作用，只能报错收尾。
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			if !transition.Stale && transition.NextProfileID == nil {
				// 链尾耗尽且零输出交付：安全降级到全局池重放。下一轮 profileID==0，
				// 全局失败透传返回，不会弹回链。配置是软偏好，不成为中断源。
				log.Printf("[task-llm] task %s 任务链已耗尽（流未提交），降级到全局池继续: %v", taskID, streamErr)
				continue
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// 提交前安全窗口内、对同一 provider 的【默认】重试次数。SDK 的 doStream 只重试建连
// 阶段(拿到 200 之前);流一旦开始,中途断流 / overloaded / 流内 429 等瞬时故障会直接
// 冒泡成 model_error,零重试。只要一个 token 都还没交给调用方(!committed),重放
// 完全相同的请求就不会重复模型输出或工具副作用,因此这里补一层同 provider 退避重试,
// 把这类抖动挡在意图整体重跑之前。可被 LLM 配置的重试覆盖/全局重试策略改写。
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff 是第 attempt 次重试前的【默认】退避(0.5s、1s…,上限 4s),
// 与 SDK 的指数梯度同风格但封顶更小,避免拖住 worker 的收尾/取消响应。
// 以变量形式暴露,便于测试将退避置零。
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy 解析这次调用用哪套同 provider 重试参数:配置里设了次数就
// 用配置的(负数 = 关掉这层重试),设了间隔就把指数退避换成固定间隔,两者都没设时
// 与改可配之前逐字节一致。
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError 判断「提交前的流失败」是否值得在同一 provider 上重放。
// 瞬时的传输中断 / 供应商过载 / 限流会自行恢复,可安全重试;而以下三类不重试:
//   - 额度耗尽:交给 profile 故障转移处理,别在这里白烧重试
//   - 上下文过长:相同请求重放也没用,交给 harness 的 reactive 压缩兜底
//   - 4xx 确定性拒绝(400/401/403/404/422):到哪个 provider 都一样会失败
//
// 例外：部分网关（DevEco/CodeBuddy）把 session 限流包成 HTTP 403 +
// permission_error，正文写着 "rate exceeded ... retry later"。这类 403 是
// 瞬时故障，必须与确定性 403 分开；否则提交前的同 provider 安全重试会被
// 整段跳过，只剩外层意图重跑，撞同一限流窗口的概率极高。
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	// 空闲超时是 SSE 半开挂死：同一个 provider 上再等一轮只会重复烧时间，
	// 交给 llmpool 的 profile 故障转移处理。
	var idleErr *agent.LLMIdleTimeoutError
	if errors.As(err, &idleErr) {
		return false
	}
	if isQuotaExhaustedError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	// 瞬时限流词表与 llmbreaker / provider 分类同源：同一个 403 不会在
	// "是否重试" 和 "是否熔断" 两处得出相反结论。必须先于确定性 403 判断。
	if agent.IsRateLimitedMessage(err.Error()) {
		return true
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 其余(传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如 anthropic
	// overloaded_error 等)一律视为瞬时,允许重试。
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. A chain that is empty OR exhausted (ActiveID==nil)
// both fall through to global — same soft-preference semantics as current(): a
// configured model is never a hard stop for the business.
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 && state.ActiveID != nil {
		_, _, unboundReady = s.providerForProfile(*state.ActiveID)
	}
	if !unboundReady {
		// 链为空、链已耗尽（ActiveID==nil）、或激活配置构建失败 → 全局兜底。
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetFindingRecorder(s.evidenceStore())
	// 控制平面（coverage 模式）：fact/finding 写回时同步上报认知更新，
	// 供 Belief/Frontier 使用。reach 模式不注入，agent 侧零开销。
	if t.ObjectiveMode == "coverage" {
		wk.SetBeliefRecorder(newBeliefRecorder(s.m.pg))
	}
	// P7-2：机械证据重放的数据源——按 finding 读回绑定的原始请求，交给 worker
	// 原样重发比对（不花 LLM，判定不随模型漂移）。
	wk.SetEvidenceReplay(newFindingReplaySource(s.m.pg, s.evidenceStore(), s.m.traffic))
	wk.SetPatchStore(s.m.pg)      // P1-M3：补丁草案读写与验证结论写回
	wk.SetCheckpointStore(s.m.pg) // v4 P1：串行链 checkpoint 续跑
	// 后渗透：默认关闭（postex_enabled=false 时只注入 nil，工具返回「未启用」，
	// 存量任务零变化）。开启时注入 db 账本与 G3 授权窗口结束时间。
	// 这里给登记/收证能力：命令回显由 worker 收证，或经 C2 操作台下发后自动收证。
	if s.m.pg.GetBool(settingPostexEnabled, false) {
		wk.SetPostexStore(s.m.pg)
		wk.SetPostexWindowEnd(func() int64 { return t.AuthzWindowEnd })
	}
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming) // 按任务当前激活 profile 的流式开关(每轮读)
	wk.SetMaxTokens(workerRuntime.maxTokens)       // 同上,输出上限也跟随当前激活 profile
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)     // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	// 客户端 UA 池：按任务稳定分配，替代写死的工具指纹（settings web_ua_pool 可配）。
	wk.SetUAPool(agent.LoadUAPool(s.m.pg))
	// 任务级 allow 规则授权的本地靶场目标：注入领域 HTTP 工具的自保护判定。
	// 用 resolver 每次 run 现读 DB——用户在 UI 里增删 allow 规则后下一次意图就生效，
	// 不必等 taskAgent bundle 重建（bundle 缓存了 Worker 实例）。
	if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
		wk.SetAllowedLocalTargets(func() map[string]bool {
			as := s.m.Assets()
			if as == nil {
				return nil
			}
			_, allow, aErr := as.TaskInterceptRulesSplit(taskID)
			if aErr != nil {
				return nil
			}
			return taskAllowedLocalTargets(allow)
		})
	}
	wk.SetWebSearch(s.webSearchFor("worker"))
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetFindingRecorder(s.evidenceStore())
	// 阶段自动推进：planner 派出高阶手法意图时把任务 workflow_phase 推进到对应阶段，
	// 让阶段标签追上实际行为（此前阶段与意图手法脱节：scan 阶段却在派 sqli 意图）。
	// 只前进不回退；阶段为空（未启用门控）的任务不做任何事。
	pl.SetAutoAdvancePhase(func(phase string) (bool, db.WorkflowPhase) {
		return s.autoAdvanceTaskPhase(t, phase)
	})
	if t.ObjectiveMode == "coverage" {
		br := newBeliefRecorder(s.m.pg)
		pl.SetBeliefRecorder(br)
		pl.SetBeliefReader(br) // coverage 模式 planner 只读 frontier 最小投影
		// 停机判据闸门：coverage 模式收敛由探索前沿派生，不采信 planner 主观 goal_met。
		// 闭包每轮实时查 DB（frontier 是工作集，会随 worker 写回变化）。
		expID := t.ExpID
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		pg := s.m.pg
		expStore := t.Store
		pl.SetConvergenceGate(func() (bool, string) {
			f, err := pg.QueryFrontier(expID, 0)
			if err != nil {
				return false, "frontier 查询失败，保守不收敛：" + err.Error()
			}
			// 阈值化收敛：未决 cell 容差来自全局 setting（默认 0=严格全收敛，存量行为不变）。
			// 只用共用纯判据——engine 与前端投影同源，negated_no_proof 是信任层硬防线不受容差豁免。
			tolerance := pg.CoverageUnknownTolerance()
			converged, why := db.ConvergenceDecision(f.UnknownCount, f.NegatedNoProof, tolerance)
			// 方法学覆盖是 frontier 的正交维度：cell 收敛（含容差）但高价值手法一次没派过时，
			// 不算真收敛（见 convergence_methodology.go 的判据与豁免）。查询失败时
			// convergenceMethodologyBlock 返回空串，不影响 frontier 判据。
			methodologyGap := ""
			if converged {
				if gapReason := s.convergenceMethodologyBlock(expStore); gapReason != "" {
					converged = false
					methodologyGap = gapReason
					agent.ReportRunEvent(context.Background(), t.ID, "planner",
						db.RunEventConvergenceDivergence, "methodology_hard_gap:"+gapReason)
				}
			}
			if converged {
				// 收敛留痕：写入 frontier_converged_at（幂等，只在首次收敛时盖时间戳）
				// + run_event。与证据门控/审计链同一纪律——收敛是重大状态转换，不能只是瞬时计算。
				if err := pg.MarkFrontierConverged(taskID); err != nil {
					log.Printf("[frontier] task %s 收敛留痕失败: %v", t.ID, err)
				}
				agent.ReportRunEvent(context.Background(), t.ID, "planner",
					db.RunEventFrontierConverged, fmt.Sprintf("unknown=%d negated_no_proof=%d tolerance=%d", f.UnknownCount, f.NegatedNoProof, tolerance))
				// 收敛第三条件（抽查）：引擎不自动重放目标（成本/权限决策），
				// 但若仍有带工件的 negated（曾被判"此路不通"），留痕提醒人工用 verify_cell 复核。
				if sample, sErr := pg.SampleNegatedForReview(expID, 3); sErr == nil && len(sample) > 0 {
					ids := make([]string, 0, len(sample))
					for _, c := range sample {
						ids = append(ids, fmt.Sprint(c.ID))
					}
					agent.ReportRunEvent(context.Background(), t.ID, "planner",
						db.RunEventFrontierReviewDue, fmt.Sprintf("negated_with_proof=%d sample_cells=%s", len(sample), strings.Join(ids, ",")))
				}
			}
			// 补偿机制退役前的对照诊断：同时算旧判据（coverageGap/续杯），
			// 两者结论分歧就记 run_event，不改变行为。数据攒够后才决定能否删旧机制。
			_, oldGap := s.taskCoverageGap(taskID)
			if convergenceDiverged(oldGap, converged) {
				agent.ReportRunEvent(context.Background(), t.ID, "planner",
					db.RunEventConvergenceDivergence,
					fmt.Sprintf("old_has_gap=%t new_converged=%t unknown=%d no_proof=%d tolerance=%d",
						oldGap, converged, f.UnknownCount, f.NegatedNoProof, tolerance))
			}
			if converged {
				return true, ""
			}
			// 修复原口径 bug：方法学硬缺口被打回后，此前末尾只看原始计数会误返回 true。
			// 现在未收敛一律走这里，方法学缺口优先作为理由返回。
			if methodologyGap != "" {
				return false, methodologyGap
			}
			return false, why
		})
	}
	pl.SetCodeAuditConfig(s.m)
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled)                                  // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	pl.SetRunTimeout(time.Duration(s.agentRunSeconds("planner")) * time.Second) // 规划轮墙钟预算(对称 worker),防无 timeout 任务 planner 无墙钟
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	pl.SetWebSearch(s.webSearchFor("planner"))
	// cold-digest §7: 冷节点后台压缩。引擎经权威解析器实际驱动的就是这套 per-task planner
	// (agentsForTask),Compactor 必须接在这里。走任务路由的 planner provider(§4:与 agent
	// 同模型,随任务 LLM 链解析),压缩用 Complete 一次性生成 body。
	pl.SetCompactor(agent.NewCompactor(plannerRuntime, "task-router"))
	// P6-2: Guard 归因回流 planner——把 per-task Guard 的 ok/blocked/error 计数接进
	// graph_overview，planner 看到「被 WAF 打回 N 次」就换向量而非反复撞墙。
	pl.SetAttributions(func() map[string]int { return t.Guard.Attributions() })
	// W1: 5 类失败分布——从 run_events 终态账本 + Guard 归因派生，不新建表。
	// planner 看到 env_timeout 占多数就调预算/换工具，reasoning 占多数才改规划策略。
	pl.SetFailureBreakdown(s.failureBreakdownForTask(t))
	// 端点面：把「记录代理实际抓到过的请求」汇总给 planner，让它判断某个方向在本任务
	// 上有没有测点时有实测依据（multipart → 上传面、请求体能是 xml → XXE 面、有查询
	// 参数 → 注入面），而不是靠猜。
	pl.SetObservedEndpoints(func() []agent.ObservedEndpoint { return s.observedEndpointsForTask(t) })
	// 资产树分枝 diff 注入 planner：树杈没变就继承/跳过，变了才从入口深测。
	pl.SetBranchDiff(func() map[string]any { return s.branchDiffForTask(t) })
	// 同一份端点面也给 worker：按本方向的 phase 筛出具体测点直接写进它的系统提示
	// （见 agent/probe.go），省掉整轮「自己枚举端点找入口」。
	wk.SetObservedEndpoints(func() []agent.ObservedEndpoint { return s.observedEndpointsForTask(t) })
	// P5-2: 覆盖缺口续杯——目标达成但任务范围内仍有未测资产/未闭环高危时，goal_met 被
	// 打回，planner 自己追加下一层意图补齐。缺口由 scope 覆盖度与 findings 未闭环数合成。
	pl.SetCoverageGap(func(taskID int64) (string, bool) { return s.taskCoverageGap(taskID) }, 0)
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCodeAuditConfig(s.m)
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // 实验功能:noa 上下文压缩(平台级开关,每 run 读)
	main.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work：人对运行中 work 实时纠偏
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

// observedEndpointsForTask 汇总「记录代理在本任务资产上实测到的端点面」。
//
// 数据源是流量库 exchanges 表，与 PG 资产库无关：资产表里的 endpoint 记录只有模型
// 主动调 insert_assets 才有（实测为 0），而代理早就把每个请求的 method/路径模板/
// 请求 CT 记下来了——这条链一直在记录，缺的只是汇总。
//
// 按任务资产的主机过滤，避免并行任务互相污染（同一主机属于多任务时，各方看到它
// 都是合理的：traffic 本身按 host 全局留存）。取数失败一律降级为 nil：一块锦上
// 添花的提示不该让整轮规划失败，更不该让 worker 的 run 起不来。
//
// planner 与 worker 共用同一份取数逻辑（agent/probe.go 的测点签名表两个角色通用），
// 区别只在怎么用：planner 看全量端点表判断该往哪派，worker 只拿按本方向筛过的
// 少数几条。
func (s *Server) observedEndpointsForTask(t *Task) []agent.ObservedEndpoint {
	tr := s.m.Traffic()
	if tr == nil || t == nil {
		return nil
	}
	// Task.ID 是字符串形式的 PG 数值 id（同 server.go 里其它按任务取数的位置）。
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return nil
	}
	hosts, err := s.m.pg.Assets().HostsByTask(taskID)
	if err != nil || len(hosts) == 0 {
		return nil
	}
	rows, err := tr.EndpointSurface(hosts, agent.ObservedEndpointFetchLimit)
	if err != nil {
		return nil
	}
	out := make([]agent.ObservedEndpoint, 0, len(rows))
	for _, r := range rows {
		out = append(out, agent.ObservedEndpoint{
			Method:   r.Method,
			Template: r.Template,
			ReqCT:    r.ReqCT,
			RespCT:   r.RespCT,
			Params:   r.Params,
			Hits:     r.Hits,
		})
	}
	return out
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfile(transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfile(*transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s 额度不足", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf("，后续调用切换到 %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += "，配置链已耗尽"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("配置 #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "默认配置"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("配置 #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s（%s）", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("用户手动将任务 LLM 从 %s 切换到 %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "用户手动切换任务 LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}

// taskCoverageGap 计算本任务的「覆盖缺口」（P5-2 续杯研判依据）。返回人类可读的缺口
// 描述与是否存在缺口。两类缺口：
//  1. 任务范围内仍有从未被任何 fact 覆盖的资产（覆盖度分母 > 已测）；
//  2. 仍有未闭环的高危/严重漏洞（status 未 resolved/ignored/false_positive）。
//
// 刻意排除两种情况：范围未锚定（ScopeRows==0，无分母就无「未覆盖」概念）、覆盖功能
// 关闭（CoverageEnabled=false）——否则无 scope 的任务会被无限续杯。查询失败一律视作
// 无缺口（fail-open）：续杯是优化项，不能因一次查询失败卡住任务收尾。
// convergenceDiverged 判断新旧收敛判据是否分歧（纯函数，供对照诊断与测试）。
// oldGap=true 表示旧判据认为有缺口、不该停；converged=true 表示新判据认为该停。
// 两者同值时结论相反 → 分歧。
func convergenceDiverged(oldGap, converged bool) bool {
	return oldGap == converged
}

func (s *Server) taskCoverageGap(taskID int64) (string, bool) {
	if taskID <= 0 || s.m == nil || s.m.assets == nil {
		return "", false
	}
	var parts []string
	if cov, err := s.m.assets.TaskCoverageWithSources(taskID); err == nil && cov != nil && cov.Enabled && cov.ScopeRows > 0 {
		if cov.Denominator > 0 && cov.Tested < cov.Denominator {
			untested := cov.Denominator - cov.Tested
			pct := 0.0
			if cov.Pct != nil {
				pct = *cov.Pct * 100
			}
			parts = append(parts, fmt.Sprintf("任务范围内还有 %d/%d 个资产从未被任何意图覆盖（当前覆盖度 %.0f%%）",
				untested, cov.Denominator, pct))
		}
	}
	if s.m.pg != nil {
		if n, err := s.m.pg.CountUnresolvedFindings(taskID, []string{db.SeverityCritical, db.SeverityHigh}); err == nil && n > 0 {
			parts = append(parts, fmt.Sprintf("还有 %d 个高危/严重漏洞未闭环", n))
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "；"), true
}
