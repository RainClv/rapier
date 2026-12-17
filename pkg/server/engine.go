package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/intercept"
	"github.com/RainClv/rapier/internal/auditctx"
	"github.com/RainClv/rapier/internal/norma/harness"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/pkg/llmrec"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// llmBroken 记录因永久性 LLM 故障（凭据无效/额度耗尽等）被熔断的任务：
	// taskID -> *llmBreak。熔断期间不再发起新的 LLM 调用，配置修复或 TTL 到期后恢复。
	llmBroken sync.Map
	// onLLMBreak 是熔断后的落库钩子：引擎本身不碰任务生命周期，由 Server 注入，
	// 把「再调也是白调」的任务真正置为暂停（paused + pause_reason），
	// 让 UI 显示已暂停、并释放它占用的并发槽。见 server/llm_pause.go。
	onLLMBreak func(*Task, string)
	// onTaskStalled 是停滞检测的落库/通知钩子：引擎判定任务停滞时调用，由 Server
	// 注入。引擎本身不碰任务生命周期、不发通知——它只提供"停不停滞"这个事实。
	// idleSeconds 是距最后实质活动的秒数。
	onTaskStalled func(*Task, int)

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// P17-2：每任务 worker 池。缩容只标记退休，正在执行的意图照常跑完。
	workerPools sync.Map // taskID -> *workerPool

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 任务级超时:
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool

	// prices 是模型定价快照（按金额早停用，见 budget.go）。带 TTL 缓存：
	// 每次模型调用都要查价，不能每次都读库。
	prices *priceCache
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// workerSlot 是一个可优雅退休的 worker 单元。retire 只阻止领取新意图，
// 已经 claim 的意图会跑完——缩容绝不丢工作。
type workerSlot struct {
	id     int
	retire atomic.Bool
}

type workerPool struct {
	mu     sync.Mutex
	nextID int
	slots  []*workerSlot
}

// resize 把活跃 slot 数调整到 want，返回还需要新起多少个循环。
// 多出来的 slot 从切片移除并标记退休；退出由 workerLoop 自己在循环边界完成。
func (p *workerPool) resize(want int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	cur := len(p.slots)
	if cur > want {
		for _, s := range p.slots[want:] {
			s.retire.Store(true)
		}
		p.slots = p.slots[:want]
		return 0
	}
	return want - cur
}

func (p *workerPool) add() *workerSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nextID++
	s := &workerSlot{id: p.nextID}
	p.slots = append(p.slots, s)
	return s
}

func (p *workerPool) remove(s *workerSlot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, cur := range p.slots {
		if cur == s {
			p.slots = append(p.slots[:i], p.slots[i+1:]...)
			return
		}
	}
}

func (p *workerPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.slots)
}

func (e *Engine) poolFor(taskID string) *workerPool {
	v, _ := e.workerPools.LoadOrStore(taskID, &workerPool{})
	return v.(*workerPool)
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()
	e.workerPools.Delete(taskID)

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	e := &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{},
		prices:   &priceCache{ttl: 30 * time.Second}}
	initGlobalGuard(m, e)
	return e
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	// 幂等(重试安全)：同一 work 的队列里已有同文指令时不再入队。否则重放同一次
	// steer_work（崩溃重跑/同 provider 重试）会让 worker 在后续每步重复收到同一条
	// 指导，上下文被污染，还可能诱导它把同一个动作再做一遍。
	for _, queued := range e.steerBox[intentID] {
		if queued == msg {
			e.steerMu.Unlock()
			return nil
		}
	}
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
// shellCommandTools 是所有「command 参数会经 shell 执行」的工具名集合。
// 自保护的 PreToolUse 闸门按这张表触发，而不是写死 name=="Bash"——
// job_start / shell_open / shell_send 等同样是 shell 出口（体检报告 P1-2）。
// 新增 shell 类工具时须同步这里；agent 侧 startJob 内部另有唯一收口兜底。
var shellCommandTools = map[string]bool{
	"Bash":       true,
	"job_start":  true,
	"shell_open": true,
	"shell_send": true,
}

type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
	// execMode 是任务级执行权限档位。零值（旧调用点/测试）归一为 full，与
	// 改造前行为一致。它排在预算之前判：档位不允许的工具，不必再看花了多少钱。
	execMode db.ExecMode
	// workflowPhase 是任务级工作流阶段（V2.3.0）。空 = 未启用门控，行为与之前
	// 完全一致。它排在 exec_mode 之后、自保护之前，两者取交集。
	workflowPhase db.WorkflowPhase
	// authzWindowStart / authzWindowEnd 是任务级授权时间窗（G3），unix 秒，0=不限。
	// 排在全局熔断之后、执行档位之前判：授权失效属于边界问题，优先级与熔断同级。
	authzWindowStart int64
	authzWindowEnd   int64
	// budget 是金额预算守门（见 budget.go）。nil = 未配置金额预算，行为与之前
	// 完全一致。它排在空转续跑之前判：钱花完了，再让它"接着想"没有意义。
	budget *budgetGuard
	// idle 是「有工具调用但零写回」的产出率检测(P6-4 idlestop)。与空转续跑互补：
	// 空转=没动手、idlestop=动手了但从不落库(可能陷入反复探测同一目标的兔子洞)。
	// 连续 idleLimit 个有工具回合无任何写回 → 注入「先把已探到的写回」软收尾。
	idleWrites *atomic.Int64
	idleLimit  int
	// P17-1：与 idlestop 正交——idlestop 看「有没有写回」，这里看「写回质量」。
	// 连续 weakLimit 轮有写回但只有 inferred 事实（无 observed/asset/finding）→
	// 注入「补证据升格」软提醒。不硬停、不 kill、不派单，触发者仍是 planner。
	weakWrites *atomic.Int64
	weakLimit  int
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(norma/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」:harness 自身的 stopHookActive
// 已经限死了连续空转只推一次——推完那一轮若还是空转，Stop 钩子不会再被调到，run 直接
// 收场;只有真正发生过一次工具回合，配额才刷新(norma/harness/query.go:555-556)。所以这个
// 闸挡的是「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// defaultIdleStopThreshold 是 P6-4 idlestop 的「连续零写回有工具回合」阈值，对齐
// Pojun 0.3.57「连续 3 轮没有任何写回就主动收场」。判据是产出率不是时长：持续写回
// 的 worker 不会被它打断，只有反复探测却不落库的才会被软收尾提醒。
const defaultIdleStopThreshold = 3

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(norma/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

// workerWritebackTools 是 worker 的「写回类」工具：调一次就把探索结果落库一次。
// P6-4 idlestop 用它判产出率——只认这三类真正的写回（fact/asset/finding），不含
// planner 的 add_intent/goal_met、也不含复核的 record_review_verdict（那些是别的
// run 语义）。与 budget.go 的 budgetWritebackTools 不同域：那个是「预算到点仍放行」，
// 这个是「产出率判据」。
var workerWritebackTools = map[string]bool{
	"record_fact":    true,
	"insert_assets":  true,
	"report_finding": true,
}

// latestTurnWriteback reports whether the latest assistant turn called at least one
// write-back tool (record_fact/insert_assets/report_finding). Used by idlestop to
// distinguish "探测但从不落库" from "有产出"。
func latestTurnWriteback(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		for _, b := range m.ToolUses() {
			if workerWritebackTools[b.Name] {
				return true
			}
		}
		return false
	}
	return false
}

// idleStopPrompt 是 idlestop 的软收尾指令：模型动手探测了但连续几轮都没写回任何
// 结果，先提示它把已探到的落库，而不是直接掐断（直接掐断会丢掉手里还没写回的东西）。
const idleStopPrompt = "【产出率提醒】你连续好几轮都在执行工具，但没有用 record_fact / insert_assets / report_finding 把任何结果写回图里——不写回的结果不会进入知识图谱，等于白做。请立刻把已探到、已确认的结论逐条写回（正向结论和「端口关闭/不可注入」这类否定结论都要写），然后继续；如果当前方向确实探不出新东西，写回已知结论后收束本意图，不要反复探测同一目标。"

// defaultWeakWriteStopThreshold 是 P17-1 的「连续只写 inferred 事实时轮」阈值。
// 与 idlestop 同为 3，但语义不同（质量而非数量），故用独立常量，不复用旋钮。
const defaultWeakWriteStopThreshold = 3

// weakWriteStopPrompt 是质量止损的软提醒：只提示补证据升格或改派，不硬停。
// 不写"停止/放弃"——那等于替 planner 决策；是否 kill_work 由规划者综合作出。
const weakWriteStopPrompt = "【成果质量提醒】你连续好几轮都写回了事实，但每一条 confidence 都是 inferred（待验证），没有一条 observed（直接看到）、也没有落库资产或可复现漏洞。待验证结论堆积不会推进目标判定。请选一条：用工具把其中一条补到直接证据（observed 级），或明确写出为什么只能停在推断级再收束本意图；不要只换措辞反复写同样的 inferred 事实。"

// latestTurnWeakWriteback reports whether the latest assistant turn wrote back
// ONLY low-confidence facts — i.e. at least one record_fact whose confidence is
// inferred/empty, and no observed fact, no insert_assets and no report_finding.
// Returns (hasWriteback, isWeak). "hasWriteback=false" means the turn had no
// write-back at all, which belongs to idlestop instead (the two are orthogonal).
func latestTurnWeakWriteback(messages []llm.Message) (bool, bool) {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		weak := false
		for _, b := range m.ToolUses() {
			switch b.Name {
			case "insert_assets", "report_finding":
				return true, false // 客观资产 / 有证据门槛的漏洞 = 强写回
			case "record_fact":
				if recordFactObserved(b.Input) {
					return true, false
				}
				weak = true // inferred / 空 / 解析失败：缺字段不算升格捷径
			}
		}
		return weak, weak
	}
	return false, false
}

// recordFactObserved reads the confidence field verbatim from a record_fact
// tool_use input. Both single ({confidence:...}) and batch ({facts:[...]})
// shapes are handled; any "observed" makes the turn strong. No inference,
// no probability — a missing/unknown field is deliberately treated as weak.
func recordFactObserved(input []byte) bool {
	if len(input) == 0 {
		return false
	}
	var single struct {
		Confidence string `json:"confidence"`
	}
	if json.Unmarshal(input, &single) == nil && strings.EqualFold(strings.TrimSpace(single.Confidence), "observed") {
		return true
	}
	var batch struct {
		Facts []struct {
			Confidence string `json:"confidence"`
		} `json:"facts"`
	}
	if json.Unmarshal(input, &batch) != nil {
		return false
	}
	for _, f := range batch.Facts {
		if strings.EqualFold(strings.TrimSpace(f.Confidence), "observed") {
			return true
		}
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// P0-2 全局 Kill Switch：排在所有判定之前，fail-closed。守卫未初始化或
	// 开关关闭时直接透传，存量调用点（含测试里的零值 steerHooks）行为不变。
	if msg, blocked := globalGuardBeforeTool(name); blocked {
		log.Printf("[%s] 全局熔断拦下工具 %s", h.label, name)
		return true, msg, nil
	}
	// G3 授权时间窗：授权失效（未生效/已过期）时拦执行类工具、放行写回类工具。
	// 0=不限；零值 steerHooks（旧调用点/测试）天然放行，行为不变。
	if ok, reason := authzWindowAllows(h.authzWindowStart, h.authzWindowEnd, name, time.Now().Unix()); !ok {
		log.Printf("[%s] 授权时间窗拦下工具 %s", h.label, name)
		return true, authzWindowBlockPrompt(reason), nil
	}
	// 任务级执行档位：在逐条 intercept 规则之上先砍一刀。档位不允许的工具
	// 连参数都不解析，直接回给模型可执行的替代建议（换只读路径或切档位）。
	if ok, reason := execModeAllowsInput(h.execMode, name, input); !ok {
		log.Printf("[%s] 执行档位(%s)拦下工具 %s", h.label, h.execMode, name)
		return true, reason, nil
	}
	// 工作流阶段门控：档位管权限、阶段管流程。阶段为空时零开销直接放行。
	if ok, reason := phaseToolAllows(h.workflowPhase, name); !ok {
		log.Printf("[%s] 工作流阶段(%s)拦下工具 %s", h.label, h.workflowPhase, name)
		return true, reason, nil
	}
	// 自保护的 shell 侧闸门：http_request 等执行器在传输层挡住了"打自己"，
	// Bash 绕得过去（实测 curl 拿过 8091 的 200）。这里是同一口径的补口，
	// 排在所有其它判定之前——任何情况下都不允许通过 shell 触碰平台自身服务。
	// 按「携带 shell 命令的能力表」判定而非只认 Bash（体检报告 P1-2）：job_start /
	// scan_with_nuclei 的 command 同样经 /bin/sh -c 执行，过去因工具名不同而漏判。
	// 注：agent 侧 startJob 内部还有一道收口（db.CheckShellSelfTarget），这里是对
	// 所有 shell 类工具的兜底，两层口径同源、互为纵深。
	if shellCommandTools[name] {
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil && in.Command != "" {
			if v := shellSelfTargetVerdict(in.Command); v.Blocked {
				log.Printf("[%s] 自保护拦下 %s: %s", h.label, name, v.Reason)
				return true, "【自保护】" + v.Reason +
					"\n（本次命令未执行。平台自身的管理 API 与流量代理永远不是测试目标；" +
					"如需测试本地服务，请换一个与被测系统无关的本地靶场端口。）", nil
			}
			// 行为纪律：后台进程逃逸与跳过 TLS 校验。语义上不是"永不允许"，而是
			// "换了正确通道就能做"——所以理由里必须给出替代（job_start / http_request）。
			// 实测依据见 db/shell_hygiene.go 头部：nohup 起的爆破在停机后仍存活，
			// curl -k 让流量绕开记录代理。
			if v := shellHygieneVerdict(in.Command); v.Blocked {
				log.Printf("[%s] 纪律拦下 %s: %s", h.label, name, v.Reason)
				return true, "【工具纪律】" + v.Reason +
					"\n（本次命令未执行。换上述通道重做即可，不需要绕过。）", nil
			}
		}
	}
	if msg, ok := h.drain(); ok {
		return true, "【规划者实时纠偏】" + msg +
			"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
	}
	// 预算到点：只放行写回类工具。挡在这里而不是只挡在 Stop 里，是因为 agent
	// 只要一直有 tool_use，Stop 根本不会被调到——那正是最费资源的形状。
	if h.budget.active() && h.budget.spend.OverAny() && !budgetWritebackTools[name] {
		log.Printf("[%s] %s已到点(%s)，拦下工具 %s，要求收尾",
			h.label, h.budget.reached(), h.budget.usageText(), name)
		return true, h.budget.blockPrompt(name), nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// 金额预算优先于空转续跑：空转续跑的目的是"让它继续干活"，而钱花完时正相反。
	// 第一次到点只做软收尾（注入收尾指令），收尾之后仍超才硬停——直接 terminate
	// 会让这一轮已经跑出来的结论烂在上下文里，比多花几分钱更糟。
	if !prevent && h.budget.active() && h.budget.spend.OverAny() {
		n := h.budget.warns.Add(1)
		if n == 1 {
			log.Printf("[%s] %s已到点(%s)，注入收尾指令",
				h.label, h.budget.reached(), h.budget.usageText())
			return false, []string{h.budget.wrapUpPrompt()}, ""
		}
		log.Printf("[%s] %s已到点且已收尾一轮(%s)，硬停",
			h.label, h.budget.reached(), h.budget.usageText())
		return true, nil, h.budget.hardStopMessage()
	}
	// P6-4 idlestop：动手了但连续 N 轮零写回 → 注入产出率提醒（软收尾）。排在空转
	// 续跑之前判——空转是「没动手」、idlestop 是「动手了但不落库」，两者互斥但都
	// 需要先于「放行收场」。有更高优先级的硬停/续跑时让位。
	if !prevent && len(blocking) == 0 {
		if ip, ib, im := h.idleStop(messages); ip || len(ib) > 0 {
			return ip, ib, im
		}
		// P17-1：与 idlestop 互斥——这里只看「有写回但质量弱」。idlestop 已注入时
		// 不再叠加，避免一个回合收到两条互相干扰的提醒。
		if ip, ib, im := h.weakWriteStop(messages); ip || len(ib) > 0 {
			return ip, ib, im
		}
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// idleStop 是 P6-4 的产出率软收尾，落在 steerHooks.Stop 里、排在空转续跑之后。
// 与空转(没动手)正交：这里检测「动手了但连续 N 轮零写回」——反复探测同一目标、从不
// 落库的兔子洞。达阈值时只注入软收尾(提示写回)，不硬停；harness 的 stopHookActive
// 会保证连续注入只推一次，下一次有工具回合才刷新。idleLimit<=0 = 关闭(未配置)。
func (h steerHooks) idleStop(messages []llm.Message) (bool, []string, string) {
	if h.idleWrites == nil || h.idleLimit <= 0 {
		return false, nil, ""
	}
	// 无工具回合(空转/纯文字)不计入 idlestop：那已由空转续跑兜底，别重复介入。
	if isThinkingOnlyTurn(messages) {
		h.idleWrites.Store(0)
		return false, nil, ""
	}
	if latestTurnWriteback(messages) {
		h.idleWrites.Store(0) // 有写回 → 产出率刷新
		return false, nil, ""
	}
	n := h.idleWrites.Add(1)
	if n < int64(h.idleLimit) {
		return false, nil, ""
	}
	log.Printf("[work %s] 连续 %d 个有工具回合零写回，注入产出率提醒（软收尾）", h.label, n)
	return false, []string{idleStopPrompt}, ""
}

// weakWriteStop 是 P17-1 的成果质量软收尾（与 idlestop 正交）：
// idlestop 看「有没有写回」，这里看「写回的东西够不够好」。只认逐字可读的
// confidence 判据——连续 weakLimit 轮只有 inferred 事实、没有 observed 事实、
// 资产或漏洞写回，注入「补证据升格」提醒。不硬停、不 kill、不派单；
// 是否止损改派仍由 planner 决定。weakLimit<=0 = 关闭。
func (h steerHooks) weakWriteStop(messages []llm.Message) (bool, []string, string) {
	if h.weakWrites == nil || h.weakLimit <= 0 {
		return false, nil, ""
	}
	// 纯思考回合不计数（那是空转续跑的域）；清空计数避免和真实写回串台。
	if isThinkingOnlyTurn(messages) {
		h.weakWrites.Store(0)
		return false, nil, ""
	}
	hasWriteback, weak := latestTurnWeakWriteback(messages)
	if !hasWriteback {
		return false, nil, "" // 零写回交给 idlestop，两者互斥
	}
	if !weak {
		h.weakWrites.Store(0) // 强写回（observed/资产/漏洞）刷新质量账
		return false, nil, ""
	}
	n := h.weakWrites.Add(1)
	if n < int64(h.weakLimit) {
		return false, nil, ""
	}
	log.Printf("[work %s] 连续 %d 轮只写回 inferred 事实，注入成果质量提醒（软收尾）", h.label, n)
	return false, []string{weakWriteStopPrompt}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	e.recordAuditActivity(t, r)
	return r
}

// recordAuditRunStart 给每次 run 写一条链根（task 级关联号），用于把「这一轮
// 什么时候、开了几个 worker」固定下来，断点续跑/重启后也有新的根可查。
// 审计开关关闭时直接返回；失败只打日志。
func (e *Engine) recordAuditRunStart(t *Task, workers int) {
	if t == nil || e.m == nil || e.m.pg == nil {
		return
	}
	detail, _ := json.Marshal(map[string]int{"workers": workers})
	if err := e.m.pg.AppendAuditEvent(context.Background(), &db.AuditEvent{
		TaskID:        t.ID,
		CorrelationID: auditctx.ForIntent(t.ID, 0),
		Kind:          db.AuditRunStart,
		Detail:        string(detail),
	}); err != nil {
		log.Printf("[audit] task %s run_start 入链失败: %v", t.ID, err)
	}
}

// recordAuditActivity 把一次工具调用/结果追加到审计链。只在 activity 落库成功后
// 调用，避免出现「审计有记录、活动日志没有」的伪孤儿。审计失败只打日志，绝不
// 影响 agent 运行（与 run_events 同为 best-effort）。
func (e *Engine) recordAuditActivity(t *Task, r db.Activity) {
	if t == nil || e.m == nil || e.m.pg == nil {
		return
	}
	var intentID int64
	if r.NodeID != nil {
		intentID = *r.NodeID
	}
	ev := &db.AuditEvent{
		TaskID:        t.ID,
		IntentID:      intentID,
		CorrelationID: auditctx.ForIntent(t.ID, intentID),
		ToolCallID:    r.ToolUseID,
	}
	switch r.Kind {
	case "tool_use":
		ev.Kind = db.AuditToolCall
	case "tool_result":
		ev.Kind = db.AuditToolResult
		ev.ResultHash = db.ResultHashFor([]byte(r.Detail))
	default:
		return
	}
	if detail, err := json.Marshal(map[string]string{
		"tool": r.Tool, "worker": r.Worker, "summary": r.Summary,
	}); err == nil {
		ev.Detail = string(detail)
	}
	if err := e.m.pg.AppendAuditEvent(context.Background(), ev); err != nil {
		log.Printf("[audit] task %s %s 入链失败: %v", t.ID, r.Kind, err)
	}
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/3 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	workers := e.m.TaskWorkers(t.ID)
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	// 只给 planner 预注册计数；worker 由 spawnWorker 自己 Add，这样运行期
	// ResizeWorkers 扩容走同一条路径，不会出现双重计数导致 wg.Wait 卡死。
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	// 生命周期状态：把 'created' 推进为 'running'。
	// 此前 status 只在终态写一次，中间态永远停在创建时的 'created'——一个正在
	// 派 worker 的任务在 UI 上仍显示 'created'，看不出它在跑还是没起来。
	// 放在这里（Run 是每个任务首次真正开跑的入口）而不是 plannerLoop 里：Run 对
	// 每个任务只执行一次，且发生在 worker/planner 起来之前，语义最准。
	if _, err := e.m.MarkTaskRunning(t.ID); err != nil {
		log.Printf("[task] task %s 运行态标记失败: %v", t.ID, err)
	}
	e.recordAuditRunStart(t, workers)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	pool := e.poolFor(t.ID)
	for i := 0; i < workers; i++ {
		e.spawnWorker(rt, pool, t)
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// spawnWorker 起一个受池管理的工作循环。调用方必须先注册 rt.wg 计数。
func (e *Engine) spawnWorker(rt *taskRuntime, pool *workerPool, t *Task) {
	slot := pool.add()
	name := fmt.Sprintf("work#%d", slot.id)
	rt.wg.Add(1)
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer pool.remove(slot)
		e.workerLoop(loopCtx, t, name, slot)
	})
}

// ResizeWorkers 把运行中任务的 worker 数调整到 want。缩容只让多余单元停止
// 领取新意图，正在执行的意图跑完再退出；扩容立即补新循环。未启动的任务不改
// 池（Run 会读 DB 里的新值），终态任务由调用方过滤。
func (e *Engine) ResizeWorkers(taskID string, want int) (int, error) {
	if want < 1 || want > 32 {
		return 0, fmt.Errorf("worker_count 必须在 1..32，得到 %d", want)
	}
	if _, started := e.started.Load(taskID); !started {
		return 0, nil
	}
	t, ok := e.m.Task(taskID)
	if !ok || t == nil {
		return 0, nil
	}
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	e.runtimeMu.Unlock()
	if rt == nil {
		return 0, nil
	}
	pool := e.poolFor(taskID)
	need := pool.resize(want)
	for i := 0; i < need; i++ {
		e.spawnWorker(rt, pool, t)
	}
	return pool.size(), nil
}

// WorkerPoolSize 返回任务当前实际的工作单元数（已退休但未退出的不计）。
func (e *Engine) WorkerPoolSize(taskID string) int {
	v, ok := e.workerPools.Load(taskID)
	if !ok {
		return 0
	}
	return v.(*workerPool).size()
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// taskStalled 判定「有在跑意图却长时间没有实质活动」。判据与前端 engine_mode=stalled
// 对齐（server.go:1142）：任务在跑 + 无任何 LLM 调用在飞行 + 有 running 意图 + 最近
// 活动超过 120s。只用于 watchdog 触发监督轮，不改变任务状态、不派单、不 kill。
func (e *Engine) taskStalled(t *Task) bool {
	if !e.ReadyFor(t) || !e.Started(t.ID) || e.IsPaused(t.ID) || e.IsDeleting(t.ID) {
		return false
	}
	if e.ActiveLLMCalls(t.ID) > 0 {
		return false
	}
	last := e.LastActivity(t.ID)
	if last <= 0 || time.Now().Unix()-last <= 120 {
		return false
	}
	if t.Store == nil {
		return false
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 100000)
	if err != nil {
		return false
	}
	for _, in := range intents {
		if in.State == "running" {
			return true
		}
	}
	return false
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if _, broken := e.llmBreakFor(t.ID); broken {
			return // 永久性 LLM 故障熔断中：不发起新的规划调用（配置修复或 TTL 到期后恢复）
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// 空图恢复优先于收尾：见 recoverBareGraph。
				if e.recoverBareGraph(t) {
					return // 兜底 goal 已落，下一轮唤醒 HasOpenGoal=true，正常进规划
				}
				// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
				// pause/delete/超时收尾的状态转换。
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
				} else if won {
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "目标已全部达成，直投意图已执行完毕，任务结束"})
				}
			}
			return // goalless 分支永不进入 planner.Plan
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		// 任务预算：planner 的每轮消耗也计入任务账（同一份 Spend 挂在 ctx 上），
		// 所以在跑规划前先判一次。金额或 token 任一到点就冻结规划——不再派新方向，
		// 让在跑的 worker 自然收尾，然后按"预算类终止"落 timeout（与任务级超时同一
		// 语义：不是失败，是被预算掐断）。
		if spend := e.newTaskSpend(t.ID); spend != nil {
			ectx = llmrec.WithSpend(ectx, spend)
			if spend.OverAny() {
				guard := &budgetGuard{spend: spend}
				msg := fmt.Sprintf("%s已用尽：本任务 %s，停止派发新的规划轮",
					guard.reached(), guard.usageText())
				log.Printf("[planner] task %s %s", t.ID, msg)
				e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
				// 预算到点落结构化事件：供 on_budget_exhausted 触发器投递与 health 聚合。
				if e.m != nil && e.m.pg != nil {
					if err := e.m.pg.InsertRunEvent(&db.RunEvent{
						TaskID: t.ID, Worker: "system", Kind: db.RunEventBudgetExhausted,
						Detail: guard.reached() + "；" + guard.usageText(),
					}); err != nil {
						log.Printf("[planner] task %s 预算事件落库失败: %v", t.ID, err)
					}
				}
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "timeout"); err != nil {
					log.Printf("[planner] task %s 预算收尾落 timeout 失败: %v", t.ID, err)
				} else if won {
					e.cancelExec(t.ID, agent.AbortBudgetExhausted)
				}
				return
			}
		}
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		e.EndLLMCall(t.ID)
		// 瞬时 LLM 故障（如网关 200 流内 upstream_error、断流）→ 与 worker model_error
		// 同口径退避重试。此前 planner 出错只打一行日志就返回，没有图变更就不会再触发，
		// 任务卡在 created 直到 deadline（1h）才收尾——真实靶场测试里已观察到。
		// 永久故障（认证/额度）不重试，走下方 breakLLM 熔断。
		maxRetries, retryBackoff := e.modelErrorRetryPolicy()
		for attempt := 1; attempt <= maxRetries && err != nil && !isPermanentLLMError(err) &&
			ectx.Err() == nil && !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) && !e.isSettling(t.ID); attempt++ {
			// 任务可能在本轮规划期间被删除/归档（如 bench 清理），此时 Plan 返回
			// "task not found"——那不是瞬时 LLM 故障，重试没有意义，直接放弃。
			if _, ok := e.m.Task(t.ID); !ok {
				return
			}
			log.Printf("[planner] task %s 规划遇瞬时 LLM 错误，%v 后重试 (%d/%d): %v",
				t.ID, retryBackoff, attempt, maxRetries, err)
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
				Summary: fmt.Sprintf("规划遇瞬时模型故障，%v 后重试 (%d/%d)", retryBackoff, attempt, maxRetries)})
			if sleepCtx(ectx, retryBackoff) {
				break // 退避期间被暂停/终止 → 交给下方分支处理
			}
			e.BeginLLMCall(t.ID)
			met, reason, err = planner.Plan(ectx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
			e.EndLLMCall(t.ID)
		}
		switch {
		case err != nil && ectx.Err() == nil:
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
			if isPermanentLLMError(err) {
				// 认证/额度类永久故障：重试和换 provider 都无解，继续被图变更反复触发
				// 只会白打外部请求。熔断该任务，失败现场写进活动流。
				e.breakLLM(t, err)
			}
		case met:
			log.Printf("[planner] task %s 判定目标达成: %s", t.ID, reason)
			// 所有目标达成 → 持久化任务状态为 done（前端 DTO 会优先展示该终态）。
			if err := e.m.SetTaskStatus(t.ID, "done"); err != nil {
				log.Printf("[planner] task %s 标记完成落库失败: %v", t.ID, err)
			}
			// 任务已判完成 → 立刻取消在跑的 worker：它们手头的意图跑出来也没意义了。
			// 下一轮 worker 循环撞终态门就不再领新意图;被取消的这批走下方"任务已完成"分支
			// 归为 stopped(而非 blocked)。
			e.cancelExec(t.ID, agent.AbortGoalMet)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
		case <-heartbeat.C:
			// P5-2 watchdog:先判 stall（有在跑意图 + 无 LLM 调用 + 长时间无活动）。
			// 命中后不直接派单，只发一个 watchdog trigger 唤醒 planner 的监督轮
			// （该轮工具层已剔除 add_intent）。连续两次命中才发，避免偶发抖动误报。
			if e.taskStalled(t) {
				t.stallHits++
				// 停滞事实上报（落 run_events + 通知 + 超阈值转状态），由 Server 注入。
				// 每次判定命中都上报一次 idle 时长，供 health 端点与运维告警聚合。
				if e.onTaskStalled != nil {
					e.onTaskStalled(t, int(time.Now().Unix()-e.LastActivity(t.ID)))
				}
				if t.stallHits >= 2 {
					t.stallHits = 0
					t.NotifyWatchdog("有在跑意图但长时间无新活动，planner 本轮只做监督（steer/kill），不派新方向")
					runRound("watchdog")
					resetPlannerTimer(heartbeat, interval)
					continue
				}
			} else {
				t.stallHits = 0
			}
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			runRound("heartbeat")
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:任意规划触发都重算这段静置计时。
		resetPlannerTimer(heartbeat, interval)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string, slot *workerSlot) {
	for {
		// P17-2：缩容时只标记退休。正在执行的意图不受影响，跑完这一轮才退出。
		if slot != nil && slot.retire.Load() {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if _, broken := e.llmBreakFor(t.ID); broken {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 永久性 LLM 故障熔断中:不再领新意图(在跑的自行收尾)
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStateOpen); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	// P1-1：一次意图一个关联 ID，贯通模型调用、工具调用、审批与出站请求。
	// 审计开关关闭时下游写入直接返回，这里只多一个 ctx 值。
	auditCorr := auditctx.ForIntent(t.ID, iid)
	workCtx = auditctx.WithCorrelation(workCtx, auditCorr)
	workCtx = auditctx.WithIntent(workCtx, iid)
	// 金额预算：预算关闭时 spend 为 nil，ctx 与 hooks 的装配都退化成原样。
	spend := e.newTaskSpend(t.ID)
	if spend != nil {
		workCtx = llmrec.WithSpend(workCtx, spend)
	}
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		inner:    t.Guard.Hooks(),
		drain:    func() (string, bool) { return e.drainSteer(iid) },
		nudges:   &atomic.Int64{},
		limit:    e.emptyTurnNudgeLimit(),
		label:    label,
		execMode: t.ExecMode,
		// V2.3.0：阶段随任务走，工具显式切换时同步更新内存态，worker 下一轮即生效。
		workflowPhase: t.WorkflowPhase,
		// G3：授权时间窗随任务走，unix 秒（0=不限），worker 每轮工具调用前判定。
		authzWindowStart: t.AuthzWindowStart,
		authzWindowEnd:   t.AuthzWindowEnd,
		// P6-4 idlestop：产出率检测，独立于空转续跑。阈值用常量(默认 3 轮零写回)，
		// 与 Pojun 0.3.57 对齐；不复用空转续跑的「空响应重试次数」旋钮——那是「没动手」
		// 的语义，这是「动手了但不落库」，两种病态不该共用一个开关。
		idleWrites: &atomic.Int64{},
		idleLimit:  defaultIdleStopThreshold,
		// P17-1：成果质量止损，与 idlestop 正交（质量 vs 数量），独立计数与阈值。
		weakWrites: &atomic.Int64{},
		weakLimit:  defaultWeakWriteStopThreshold,
	}
	if spend != nil {
		hooks.budget = &budgetGuard{spend: spend, warns: &atomic.Int64{}, label: label}
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	e.EndLLMCall(t.ID)
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) && !isPermanentLLMError(err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		e.BeginLLMCall(t.ID)
		if hasChatMessage {
			reason, wrote, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, wrote, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		e.EndLLMCall(t.ID)
	}
	// 永久性 LLM 故障（凭据无效/额度耗尽等）：worker 的重试与 provider 轮换都
	// 无解，熔断整个任务，别让后续意图继续白打外部请求。
	if err != nil && isPermanentLLMError(err) {
		e.breakLLM(t, err)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStatePaused)
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStatePaused)
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStateOpen); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStateExhausted); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStateStopped); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, db.IntentStateStopped); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// 运行时被取消但无具体归因（进程停机、运行时被回收等）：本 run 没有失败，只是没跑完。
	// 保留 running 交给启动恢复 ResetRunningIntents 重开——绝不能落成 blocked：blocked 会让
	// 启动恢复跳过它（只认 running），意图从此永久卡死，而且原因字段是空的，没人能判断
	// 该不该重试。这类「无原因 blocked」正是 2026-11-28 任务 1557 丢 6 条真实攻击面的原因。
	if ectx.Err() != nil {
		log.Printf("[worker %s] task %s 意图 #%d 运行被中断(%v)，保留 running 由启动恢复重开",
			name, t.ID, intent.ID, context.Cause(ectx))
		e.touch(t.ID)
		return true
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := db.IntentStateDone
	switch {
	case err != nil:
		state = db.IntentStateBlocked
	case reason == harness.ReasonMaxTurns:
		state = db.IntentStateExhausted
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = db.IntentStateExhausted
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
	}
	// 结构化计数：这一轮为什么以什么状态收场。reason 为空 = 模型正常结束但没留
	// 文字总结（不是故障），detail 写成 "<reason>:<state>" 以便按 reason 与 state
	// 两个维度聚合。best-effort：计数失败不影响本轮收场。
	e.recordRunEvent(t.ID, name, db.RunEventTerminalReason, string(reason)+":"+state)
	if state == db.IntentStateBlocked && isTaskLLMChainExhausted(err) {
		// 配额耗尽的阻断原因丢失且无日志（体检报告第四节 P2-3）；同函数内相邻的
		// transitionIntentState 失败已有 log.Printf，这里漏了，补齐。
		if reasonErr := t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota); reasonErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 写入 llm_quota 阻断原因失败: %v", name, t.ID, intent.ID, reasonErr)
		}
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, db.IntentStateRunning, state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
		} else if state == db.IntentStateBlocked {
			// 失败必须留下原因：blocked_reason 为空会让这条意图既不可诊断，也无法与「中断残留」
			// 区分（启动恢复据此判断要不要收回），等于一个静默的黑洞。
			if reasonErr := t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedWorkerError); reasonErr != nil {
				log.Printf("[worker %s] task %s 意图 #%d 写入 worker_error 阻断原因失败: %v", name, t.ID, intent.ID, reasonErr)
			}
		}
	}
	// R25/P19-1 终态经验：只从 done/exhausted 写，lesson 由代码拼装、不调 LLM。
	// blocked 绝大多数是 LLM 配额/传输故障（A0 实测 59/60），写"积分不足"没有复用价值。
	if state == db.IntentStateDone || state == db.IntentStateExhausted {
		lesson := db.ReflectionText(intent.Payload, state, t.Store.LastResultDetail(intent.ID))
		// V2.3.8：写时确定性判定方向并落库，读侧优先用结构化 outcome，
		// 避免 "未通过" 含 "通过" 这类关键词漂移在每次读取时重复发生。
		outcome := db.ReflectOutcome(lesson)
		if reflectErr := t.Store.RecordIntentReflection(intent.ID, db.ReflectionPhase(intent.Payload), state, lesson, outcome); reflectErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态经验落库失败: %v", name, t.ID, intent.ID, reflectErr)
		}
	}
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker 尚未就绪")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, db.IntentStatePaused, db.IntentStateRunning)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = db.IntentStateRunning, "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "paused_by_llm_exhausted", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// SetLLMBreakHandler installs the post-breaker persisted-pause hook. Called once
// at startup; nil keeps the legacy behavior (breaker only, no lifecycle change).
func (e *Engine) SetLLMBreakHandler(fn func(*Task, string)) {
	if e == nil {
		return
	}
	e.onLLMBreak = fn
}

// SetTaskStalledHandler installs the stall observation hook. Called once at
// startup; nil keeps the legacy behavior (watchdog round only, no event/alert).
func (e *Engine) SetTaskStalledHandler(fn func(*Task, int)) {
	if e == nil {
		return
	}
	e.onTaskStalled = fn
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.Frontier(20)
	for _, in := range fr {
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

// recoverBareGraph 是 goalless 收尾前的空图保护：图里只有 origin fact、连一个
// goal/intent 都没有，说明 bootstrap 的目标拆解从未落盘——典型场景是拆解的
// LLM 调用进行中进程被重启杀掉，新实例 reload 时 status 还是 running，run loop
// 首醒就进了 goalless 分支。此时落 done 会把从未开始的任务判成"目标已全部达成"，
// 且终态挡住 resume（终态任务拒绝继续），任务就此死透。
//
// 兜底与 createGoals 的 LLM 失败兜底同构：原始 goal 原文落成单个 open goal，
// 返回 true 让调用方跳过收尾（下一轮唤醒 HasOpenGoal=true，正常进 planner）。
// 正常跑干的任务图里至少有已完成的 intent（节点数>=2），不会误入这条兜底；
// 没有可落的目标文本（goal 为空）同样交给收尾路径。
func (e *Engine) recoverBareGraph(t *Task) bool {
	cnt, err := t.Store.NodeCount()
	if err != nil || cnt > 1 {
		return false
	}
	g := strings.TrimSpace(t.Goal)
	if g == "" {
		return false
	}
	origin, oerr := t.Store.OriginFactID()
	id, aerr := t.Store.AddGoal(map[string]any{"text": g}, "system")
	if aerr == nil && oerr == nil && origin > 0 && id > 0 {
		_ = t.Store.Link(origin, db.RelSpawns, id)
	}
	log.Printf("[goalless] task %s: 图为空（目标拆解未落盘，多半是拆解中重启），兜底落原始 goal 恢复", t.ID)
	e.touch(t.ID)
	return true
}
