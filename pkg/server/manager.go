package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/config"
	pgdb "github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/enrich"
	"github.com/RainClv/rapier/pkg/evidence"
	"github.com/RainClv/rapier/pkg/guard"
	"github.com/RainClv/rapier/pkg/intercept"
	"github.com/RainClv/rapier/pkg/traffic"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // 可选任务名称;空=未命名
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // 进入终态的 unix 秒;0=未完成
	Paused       bool   `json:"paused"`
	PauseReason  string `json:"pause_reason,omitempty"` // paused_by_user | paused_by_llm_exhausted
	TerminationReason string `json:"termination_reason,omitempty"`
	Queued       bool   `json:"queued"`                 // 因并发上限被挂起、等待空位自动启动;true=尚未开跑
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // 父任务 id(编排 spawn 记录)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // 指定运行本任务 planner/worker 的 LLM 配置;nil=用全局激活配置
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout 为终态；空/其它则由运行态推导)
	// 任务级超时。DeadlineAt/FirstRunAt 为 unix 秒,0=未设/未运行。
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"`          // planner 心跳触发间隔(秒)
	CoverageEnabled      bool                   `json:"coverage_enabled"`                // 资产覆盖度功能开关(创建时定,默认开)
	WorkerCount          int                    `json:"worker_count"`                    // 任务级 worker 覆盖;0=跟随全局(可运行中热改)
	ExecMode             pgdb.ExecMode          `json:"exec_mode"`                       // 任务级执行权限档位(safe/scan/active/full)
	WorkflowPhase        pgdb.WorkflowPhase     `json:"workflow_phase,omitempty"`        // 任务级工作流阶段(空=未启用门控)
	ObjectiveMode        string                 `json:"objective_mode,omitempty"`        // 目标类型：reach(默认)/coverage(启用控制平面)
	FrontierConvergedAt  int64                  `json:"frontier_converged_at,omitempty"` // coverage 首次收敛 unix 秒；0=未收敛
	AuthzWindowStart     int64                  `json:"authz_window_start,omitempty"`    // 授权有效期起（G3），unix 秒，0=不限
	AuthzWindowEnd       int64                  `json:"authz_window_end,omitempty"`      // 授权有效期止（G3），unix 秒，0=不限
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	notify               chan struct{}
	stallHits            int // P5-2: 连续 stall 心跳计数，仅由 plannerLoop goroutine 读写
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name             string
	PinnedAt         int64
	Status           string
	Paused           bool
	PauseReason      string
	TerminationReason string
	Queued           bool
	QueuedAt         int64
	QueueMode        string
	CompletedAt      int64
	FirstRunAt       int64
	DeadlineAt       int64
	AuthzWindowStart int64
	AuthzWindowEnd   int64
	SourceTaskIDs    []int64
	CompanyIDs       []int64
	CategoryID       *int64
	CategoryName     string
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:             t.Name,
		PinnedAt:         t.PinnedAt,
		Status:           t.Status,
		Paused:           t.Paused,
		PauseReason:      t.PauseReason,
		TerminationReason: t.TerminationReason,
		Queued:           t.Queued,
		QueuedAt:         t.QueuedAt,
		QueueMode:        t.QueueMode,
		CompletedAt:      t.CompletedAt,
		FirstRunAt:       t.FirstRunAt,
		DeadlineAt:       t.DeadlineAt,
		AuthzWindowStart: t.AuthzWindowStart,
		AuthzWindowEnd:   t.AuthzWindowEnd,
		SourceTaskIDs:    append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:       append([]int64(nil), t.CompanyIDs...),
		CategoryID:       cloneInt64Ptr(t.CategoryID),
		CategoryName:     t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.PauseReason = state.PauseReason
	t.TerminationReason = state.TerminationReason
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.AuthzWindowStart = state.AuthzWindowStart
	t.AuthzWindowEnd = state.AuthzWindowEnd
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu sync.Mutex
	mu          sync.RWMutex
	tasks       map[string]*Task
	active      string
	trafficOn   bool // 流量捕获开关（默认关；settings.traffic_capture）
	llmRecOn    bool // LLM 录制开关（默认关；settings.llm_record）

	// globalProxy is the configured egress proxy URL (http/https/socks5,
	// optional user:pass). Empty = no proxy configured. Stored regardless of the
	// on/off switch so toggling never loses the address. When traffic capture is
	// on it becomes the MITM's upstream; when capture is off it is injected into
	// agent bash env / WebFetch directly. See ProxyAddr / GlobalProxy.
	globalProxy string
	// globalProxyOn is the enable switch. false = direct even when globalProxy is
	// non-empty (address preserved for a later re-enable). Default true.
	globalProxyOn bool
	// yakFwd 把捕获流量额外转发一份给 yak 的 MITM（链式代理，RAPIER 自己照常
	// 捕获落库）。nil = 未开启。开启时它占用 traffic 的上游，global_proxy 则
	// 下沉为 yak MITM 的 downstreamProxy。
	yakFwd *yakForwarder

	// 目标基线终态钩子：任务进入终态时采集观测并回写基线（v4 P1 增量闭环）。
	// baselineCommitted 保证一轮任务只提交一次；任务复活（MarkTaskRunning）时清零。
	terminalBaselineMu   sync.Mutex
	terminalBaselineHook func(taskID string)
	baselineCommitted    map[string]bool
}

// SetTerminalBaselineHook 注入终态回写钩子（由 Server.New 调用）。nil = 关闭。
func (m *Manager) SetTerminalBaselineHook(fn func(taskID string)) {
	m.terminalBaselineMu.Lock()
	m.terminalBaselineHook = fn
	m.terminalBaselineMu.Unlock()
}

// maybeCommitBaseline 在确认终态后异步触发一次基线回写。幂等：同一轮只触发一次。
func (m *Manager) maybeCommitBaseline(id, status string) {
	if !pgdb.IsTerminal(status) {
		return
	}
	m.terminalBaselineMu.Lock()
	fn := m.terminalBaselineHook
	if fn == nil {
		m.terminalBaselineMu.Unlock()
		return
	}
	if m.baselineCommitted == nil {
		m.baselineCommitted = map[string]bool{}
	}
	if m.baselineCommitted[id] {
		m.terminalBaselineMu.Unlock()
		return
	}
	m.baselineCommitted[id] = true
	m.terminalBaselineMu.Unlock()
	go fn(id)
}

// resetBaselineCommitted 允许复活后的任务在下一轮终态再提交一次。
func (m *Manager) resetBaselineCommitted(id string) {
	m.terminalBaselineMu.Lock()
	if m.baselineCommitted != nil {
		delete(m.baselineCommitted, id)
	}
	m.terminalBaselineMu.Unlock()
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture = "traffic_capture"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	// settingGlobalProxyEnabled 是全局代理的启用开关。关时地址仍保留在
	// settingGlobalProxy 里，但所有出口（agent env / MITM 上游 / yak 下游 /
	// browser MCP / 更新 / 情报）都按直连处理。缺省 true 保持老配置行为。
	settingGlobalProxyEnabled = "global_proxy_enabled"
	// settingYakForward 把捕获流量额外转发一份给 yak 的 MITM（链式代理）。
	// RAPIER 自己的捕获与落库不受影响。转发复用 MCP 页里登记的 yakit 条目
	// （stdio），不另设 yak 路径，避免两处配置漂移。
	settingYakForward = "traffic_yak_forward"
	// settingYakMitmPort 是 yak MITM 的监听端口（默认 8089）。
	settingYakMitmPort = "traffic_yak_mitm_port"
	// settingYakForwardTargets 是转发到 yak 的目标过滤清单（逗号/空格分隔）。
	// 空 = 全部目标都转发；非空时只有清单内的目标走 yak。
	settingYakForwardTargets = "traffic_yak_forward_targets"
	settingWorkers           = "workers"
	settingLLMRecord         = "llm_record"
	// LLM 轮询(故障转移)。默认关闭——开启后走「全局激活配置」的 agent 在当前配置
	// 不可用(余额不足/key 失效/限流/服务异常)时自动切到下一个配置。
	// settingLLMPoolBindFallback 仅在轮询开启时有意义:默认关闭,即 agent/任务显式
	// 绑定了某个配置就只用它、失败即失败;开启后绑定的配置失败也会回落到轮询链。
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// 任务并发上限:开关 + 上限数。默认关闭;开启后默认上限 5(见 defaultConcurrencyLimit)。
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// 实验功能:noa 模型驱动上下文压缩(norma v0.4.0)。默认关闭——开启后平台接入的四类
	// agent(planner/worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction。
	// 每 run 读一次,切换只影响之后启动的 run。
	settingNoaCompaction = "noa_compaction"
	// 实验功能:noa 归档的 TTL 清理(天,0=关闭,默认关)。语义只清「孤儿」——
	// 宿主探索/会话已不存在、且空闲超过 N 天才删;活着的会话无论多久都不动。
	// 见 server/noa_gc.go。
	settingNoaArchiveTTL = "noa_archive_ttl_days"
	// 实验功能:noa 已压缩原文的保留窗口(天,0=永久保留,默认 14)。与上面的 TTL
	// 分工不同——TTL 只清孤儿,管不到活着的任务;这一项才让活任务的归档也有上界:
	// 超过窗口的「非活跃块」只留摘要,原文回收并在摘要里标 pruned。
	// 见 internal/norma/noaadapter/prune_archives.go 与 server/noa_gc.go。
	settingNoaArchiveKeep = "noa_archive_keep_days"
	// 存储保留窗口(天,0=永久保留)。三处「无限增长」的收口,见 server/storage_gc.go。
	// 与上面的 noa TTL 不同,这里收的是可再生的调试数据:LLM 记录正文、流量全文
	// 索引、活动事件流。它们都能从运行中重新产生,而删错了找不回来,所以三者的
	// 坏值一律读成 0(跳过),绝不读成「立刻删」。
	settingLLMRecordRetention    = "llm_record_retention_days"
	settingTrafficIndexRetention = "traffic_index_retention_days"
	settingActivityRetention     = "activity_retention_days"
	// P1-M2 白盒源码审计。默认关闭：没显式启用、没登记白名单目录时两个审计工具
	// 都直接报"能力未启用"，不改变存量任务行为。backend=builtin 走内置确定性规则，
	// backend=semgrep 走容器化 Semgrep（只解析其 JSON 输出，原文不进模型判定）。
	settingCodeAuditOn      = "codeaudit_enabled"
	settingCodeAuditBackend = "codeaudit_backend"
	settingCodeAuditRoots   = "codeaudit_roots"
	settingCodeAuditTimeout = "codeaudit_timeout_sec"
	settingCodeAuditImage   = "codeaudit_image"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers 必须 >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// TaskWorkers 返回任务的有效 worker 数：显式任务级覆盖优先，否则跟随全局。
// 与 Workers() 一样每次读当前值，因此全局改动也能被 reconcile 看到。
func (m *Manager) TaskWorkers(id string) int {
	if task, ok := m.Task(id); ok && task.WorkerCount > 0 {
		return task.WorkerCount
	}
	return m.Workers()
}

// SetTaskWorkers 持久化任务级覆盖并同步内存态。运行中池的扩缩由调用方
// （Server handler / scheduler reconcile）负责——Manager 不持有 Engine。
func (m *Manager) SetTaskWorkers(id string, n int) error {
	if n < 0 || n > 32 {
		return fmt.Errorf("worker_count 必须在 0..32，得到 %d", n)
	}
	numericID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetTaskWorkerCount(numericID, n); err != nil {
		return err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.WorkerCount = n
	}
	m.mu.Unlock()
	return nil
}

// SetTaskAuthzWindow 持久化任务授权时间窗（G3）并同步内存态，worker 下一轮
// 工具调用立即按新边界判定。start/end 为 nil 清除该侧（不限）。
func (m *Manager) SetTaskAuthzWindow(id string, start, end *time.Time) error {
	numericID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || numericID <= 0 {
		return fmt.Errorf("无效任务 id：%s", id)
	}
	if err := m.pg.SetTaskAuthzWindow(numericID, start, end); err != nil {
		return err
	}
	// Write through lifecycleMu so safety-checking readers (which take a
	// lifecycleSnapshot) can never observe a half-updated start/end pair.
	startSec, endSec := unixOrZero(start), unixOrZero(end)
	if task := m.tasks[id]; task != nil {
		task.updateLifecycle(func(s *taskLifecycleState) {
			s.AuthzWindowStart = startSec
			s.AuthzWindowEnd = endSec
		})
	}
	return nil
}

// AuthzWindow returns a consistent (start, end) snapshot under lifecycleMu.
// Concurrency-safe for the guard/postex hot paths that read it every turn.
func (t *Task) AuthzWindow() (start, end int64) {
	s := t.lifecycleSnapshot()
	return s.AuthzWindowStart, s.AuthzWindowEnd
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] 数据库配置来源: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	// 运行期结构性事件账本（撞步数/超时/模型错误/panic 恢复的分布）。
	if err := pg.EnsureRunEventsTable(); err != nil {
		log.Printf("[runevents] create table: %v", err)
	}
	// C2 命令执行链（append-only + 哈希链）。记录谁给哪个 beacon 下发了什么命令、
	// 命令执行结果与结果哈希，与模型审计链分开，按 beacon 组织。
	if err := pg.EnsureC2CommandLogTable(); err != nil {
		log.Printf("[c2cmdlog] create table: %v", err)
	}
	// 模型定价表（按金额早停用）。刻意留空不预置单价：价格随供应商与折扣变动，
	// 写死的默认值半年后就会静默失真，而"错的预算"比"没有预算"更坏。
	if err := pg.EnsureModelPriceTable(); err != nil {
		log.Printf("[budget] create model_prices: %v", err)
	}
	// 审批规则成长性候选表（模型裁决→形态聚类→提升为确定性 allow 规则）。
	if err := pg.EnsureGrowthCandidateTable(); err != nil {
		log.Printf("[growth] create intercept_growth_candidates: %v", err)
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	// 重启后回收超时 pending：进程内等待 channel 随旧 worker 消失，不回收会永久僵尸。
	// 只结算超过 ask_timeout 的记录，未超时的在途审批保留。
	recoverOrphanIntercepts(pg,
		settingOrInt(pg, "llm_judge_ask_timeout_seconds", 300),
		settingOr(pg, "llm_judge_ask_timeout_action", "deny"))
	// 代码审计：注入进度写库器（节流落 audit_scans），并回收重启时遗留的 running 扫描。
	// 后台 goroutine 随旧进程消失，不回收会让任务永远卡在"扫描中"。
	globalAuditProgress.SetProgressWriter(pg)
	if n, err := pg.RecoverOrphanScans(); err != nil {
		log.Printf("[audit-scan] 回收孤儿扫描失败: %v", err)
	} else if n > 0 {
		log.Printf("[audit-scan] 已回收 %d 条中断的扫描", n)
	}
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("归档流量暂存日志缺少任务 ID")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			// 出口守卫与静态/拨号判定共用同一份任务级 allow 规则：server 持有
			// AssetStore，按关联头解出的 task ID 现读规则，让本地靶场授权全链路生效，
			// 不再依赖 RAPIER_EGRESS_ALLOW_LOCAL 全局开关（见 traffic/egress_guard.go）。
			tr.SetTaskAllowedTargets(func(taskID int64) map[string]bool {
				_, allow, err := m.assets.TaskInterceptRulesSplit(taskID)
				if err != nil {
					return nil
				}
				return taskAllowedLocalTargets(allow)
			})
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	// LLM 录制开关（默认关）。录制器每次调用时读取此标志。
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch).
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	// 开关缺省 true：老配置没有这个 key 时保持原行为（配了代理就走代理）。
	m.globalProxyOn = pg.GetBool(settingGlobalProxyEnabled, true)
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.effectiveGlobalProxy()); err != nil {
			log.Printf("[proxy] 全局代理 %q 无效，已忽略: %v", m.effectiveGlobalProxy(), err)
		}
	}
	// yak 流量转发（可选，默认关）：RAPIER 照常捕获落库，额外复制一份给 yak
	// 的 MITM。全局代理不丢——它下沉成 yak MITM 的 downstreamProxy，链路变成
	// RAPIER MITM → yak MITM → 全局代理 → 目标。转发走 traffic 的**条件上游**
	// 槽，全局代理槽独立——两者共用一个槽时，改全局代理会顺手把 yak 的上游
	// 顶掉，链式代理当场断掉。
	m.yakFwd = &yakForwarder{}
	if pg.GetBool(settingYakForward, false) && m.traffic != nil {
		ctx, cancel := context.WithTimeout(context.Background(), yakForwardTimeout)
		match, _, mErr := yakTargetsFromSettings(pg)
		if mErr != nil {
			log.Printf("[yak] 目标过滤配置无效，转发未启动: %v", mErr)
		} else if err := m.yakFwd.start(ctx, pg, m.traffic, yakMitmPortFromSettings(pg), m.effectiveGlobalProxy(), match); err != nil {
			log.Printf("[yak] 流量转发启动失败（不影响 RAPIER 自身捕获）: %v", err)
		}
		cancel()
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (默认关；settings.llm_record). The recorder consults this per call, so the
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (默认关；settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// NoaArchiveTTLDays returns the noa archive retention in days (0 = disabled,
// the default). Anything unparsable reads as 0: an archive is the only route
// back to compressed originals, so a broken setting must fail towards keeping
// data, not towards deleting it.
func (m *Manager) NoaArchiveTTLDays() int {
	if m.pg == nil {
		return 0
	}
	raw, ok, err := m.pg.GetSetting(settingNoaArchiveTTL)
	if err != nil || !ok {
		return 0
	}
	days, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil || days < 0 {
		return 0
	}
	return days
}

// SetNoaArchiveTTLDays persists the archive TTL (0 = disabled). The sweeper
// reads it every tick, so no restart is needed.
func (m *Manager) SetNoaArchiveTTLDays(days int) error {
	if days < 0 {
		days = 0
	}
	return m.pg.SetSetting(settingNoaArchiveTTL, strconv.Itoa(days))
}

// noaDefaultArchiveKeepDays is the original-text retention window used when the
// setting has never been written.
//
// 0 is a valid choice here (keep originals forever), so "unreadable" must not
// collapse into 0 the way the TTL getter does: that would turn a corrupted
// setting into "never prune", and the whole point of this knob is that archives
// do not grow without bound. Missing and malformed both fall back to the
// default; 0 only ever means the user chose it.
const noaDefaultArchiveKeepDays = 14

// NoaArchiveKeepDays returns how many days of original text to keep per block
// (0 = keep forever). Read every sweep, so a change applies on the next tick.
func (m *Manager) NoaArchiveKeepDays() int {
	if m.pg == nil {
		return noaDefaultArchiveKeepDays
	}
	raw, ok, err := m.pg.GetSetting(settingNoaArchiveKeep)
	if err != nil || !ok {
		return noaDefaultArchiveKeepDays
	}
	days, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil || days < 0 {
		return noaDefaultArchiveKeepDays
	}
	return days
}

// SetNoaArchiveKeepDays persists the retention window (0 = keep forever).
func (m *Manager) SetNoaArchiveKeepDays(days int) error {
	if days < 0 {
		days = 0
	}
	return m.pg.SetSetting(settingNoaArchiveKeep, strconv.Itoa(days))
}

// 存储保留窗口的默认值。三项都能从运行中重新产生，所以给了「会清理」的默认，
// 而不是永远靠用户手动开——一个只增不减的默认值等于没有保留策略。
const (
	llmRecordRetentionDefault    = 14 // 正文：要能回看两周前的请求原文，故留两周
	trafficIndexRetentionDefault = 30 // 全文索引：跨任务的相似流量比对通常只看近一个月
	activityRetentionDefault     = 30 // 事件流：活动流面板的时间跨度
)

// retentionDays 读一个保留窗口设置，三个 getter 共用。
//
// 三个分支刻意分开，「坏值怎么办」只有一套答案：
//   - 没设过（!ok）→ 默认值，否则新装环境永远不清理；
//   - 查库失败（err）→ 0，这一轮整项跳过，不能把一次连接抖动当成「配置成 0 天」；
//   - 解析失败或负数 → 0，让一个损坏的设置变成「立刻删」是最坏的方向。
func (m *Manager) retentionDays(key string, def int) int {
	if m.pg == nil {
		return 0
	}
	raw, ok, err := m.pg.GetSetting(key)
	if err != nil {
		return 0
	}
	if !ok {
		return def
	}
	days, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil || days < 0 {
		return 0
	}
	return days
}

func (m *Manager) setRetentionDays(key string, days int) error {
	if days < 0 {
		days = 0
	}
	return m.pg.SetSetting(key, strconv.Itoa(days))
}

// LLMRecordRetentionDays 是 LLM 记录正文的保留天数（0 = 永久保留）。
// 只清 request_body/response_body/raw_* 四列，行与元数据保留。
func (m *Manager) LLMRecordRetentionDays() int {
	return m.retentionDays(settingLLMRecordRetention, llmRecordRetentionDefault)
}

func (m *Manager) SetLLMRecordRetentionDays(days int) error {
	return m.setRetentionDays(settingLLMRecordRetention, days)
}

// TrafficIndexRetentionDays 是流量全文索引的保留天数（0 = 永久保留）。
// 只把老流量移出 FTS，exchanges 与 exchange_bodies 全留。
func (m *Manager) TrafficIndexRetentionDays() int {
	return m.retentionDays(settingTrafficIndexRetention, trafficIndexRetentionDefault)
}

func (m *Manager) SetTrafficIndexRetentionDays(days int) error {
	return m.setRetentionDays(settingTrafficIndexRetention, days)
}

// ActivityRetentionDays 是活动事件流的保留天数（0 = 永久保留）。
func (m *Manager) ActivityRetentionDays() int {
	return m.retentionDays(settingActivityRetention, activityRetentionDefault)
}

func (m *Manager) SetActivityRetentionDays(days int) error {
	return m.setRetentionDays(settingActivityRetention, days)
}

// LLMPoolEnabled reports whether LLM failover ("轮询") is on (默认关；
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile still falls back to the chain when that profile fails (默认关：绑定即
// 独占，失败即失败). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// browserNPMCacheDir keeps `npx @playwright/mcp` away from ~/.npm, whose cache can
// become root-owned on macOS. The project-local cache is writable for the whole
// process and never depends on which shell launched the daemon.
func browserNPMCacheDir() string {
	dir := filepath.Join(config.BaseDir(), ".npm-cache")
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}

// browserMCPTarget computes the managed proxy args and environment for the
// seeded browser MCP. Keeping this pure makes the reconciliation testable
// without a database, and the semantic comparison avoids rewriting JSONB rows
// whose text formatting differs from json.Marshal.
func browserMCPTarget(srv *pgdb.MCPServer, proxy, cert, cacheDir string) (json.RawMessage, json.RawMessage, bool) {
	baseArgs := stripManagedFlags(decodeStrSlice(srv.Args), browserMCPManagedArgs)
	args := append([]string(nil), baseArgs...)
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
	}

	env := decodeStrMap(srv.Env)
	for _, key := range browserMCPManagedEnv {
		delete(env, key)
	}
	env["npm_config_cache"] = cacheDir
	if proxy != "" && cert != "" {
		env["NODE_EXTRA_CA_CERTS"] = cert
	}

	wantArgs, wantEnv := encodeJSON(args), encodeJSON(env)
	changed := !equalRawJSON(srv.Args, wantArgs) || !equalRawJSON(srv.Env, wantEnv)
	return wantArgs, wantEnv, changed
}

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. It also pins npm_config_cache for `npx`. Writes are
// idempotent: repeated calls with the same state do not touch the row. No-op if
// the user deleted/renamed the MCP. Must be called WITHOUT m.mu held
// (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	srv, err := m.pg.GetMCPByName(browserMCPName)
	if err != nil {
		log.Printf("[mcp] browser 代理同步: 读取 MCP 列表失败: %v", err)
		return
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	wantArgs, wantEnv, changed := browserMCPTarget(srv, proxy, cert, browserNPMCacheDir())
	if !changed {
		return
	}
	srv.Args, srv.Env = wantArgs, wantEnv
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser 代理同步失败: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP 已挂代理 %s (CA %s, npm cache %s)", proxy, cert, browserNPMCacheDir())
	} else {
		log.Printf("[mcp] browser MCP 已移除代理配置 (npm cache %s)", browserNPMCacheDir())
	}
}

var (
	browserMCPManagedArgs = map[string]bool{
		"--proxy-server":  true,
		"--proxy-bypass":  true,
		"--proxy-server=": true,
		"--proxy-bypass=": true,
	}
	browserMCPManagedEnv = []string{"NODE_EXTRA_CA_CERTS", "npm_config_cache"}
)

// stripManagedFlags removes managed flags (both "--flag value" and "--flag=value"
// forms) so they can be re-added cleanly from current state, without mutating the
// input slice. It accepts a matcher instead of hardcoding one flag set.
func stripManagedFlags(args []string, managed map[string]bool) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if managed[a] {
			if !strings.Contains(a, "=") {
				i++ // skip the following value too
			}
			continue
		}
		prefix := a
		if idx := strings.IndexByte(a, '='); idx >= 0 {
			prefix = a[:idx+1]
		}
		if managed[prefix] {
			continue
		}
		out = append(out, a)
	}
	return out
}

func equalRawJSON(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// EvidenceStore 返回证据快照库：finding 绑定的报文副本，按内容寻址且独立于
// 可回收的流量库（流量会按容量淘汰，证据不会）。重建成本只是一个结构体，
// 因此每次调用新建而不缓存——省掉一份需要失效管理的句柄。
func (m *Manager) EvidenceStore() *evidence.Store {
	return evidence.New(m.pg, m.traffic, filepath.Join(m.dir, "evidence"))
}

// effectiveGlobalProxy returns the configured proxy URL only when the enable
// switch is on (and an address is configured); otherwise "" = direct. The stored
// address is untouched by the switch, so re-enabling never needs re-entry.
// Every consumer that actually routes traffic must use this, not raw globalProxy.
func (m *Manager) effectiveGlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.globalProxyOn {
		return ""
	}
	return m.globalProxy
}

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (whose upstream is the effective
//     global proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the effective global egress proxy directly (empty CA — real
//     target certs), or "" when it's unset/disabled (direct, no recording).
//
// The global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not. The on/off switch
// is honored in both.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	return m.effectiveGlobalProxy()
}

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// GlobalProxy returns the effective global egress proxy URL (empty = direct),
// honoring the enable switch. Used by update / intel-fetch egress clients.
func (m *Manager) GlobalProxy() string {
	return m.effectiveGlobalProxy()
}

// GlobalProxyEnabled reports whether the global proxy switch is on.
func (m *Manager) GlobalProxyEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxyOn
}

// ConfiguredGlobalProxy returns the stored proxy address regardless of the
// enable switch — used by the UI to keep the address visible/editable while
// the proxy is toggled off. Never use it to route traffic.
func (m *Manager) ConfiguredGlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
//
// The yak forwarder is deliberately untouched: it owns the *conditional* upstream
// slot, while this owns the global one. Changing the global proxy must not sever
// the yak link — the two are independent egress decisions.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.effectiveGlobalProxy()); err != nil {
			return err
		}
	}
	// Keep the browser MCP's egress in sync with the new global proxy too.
	m.syncBrowserMCPProxy()
	return nil
}

// SetGlobalProxyEnabled flips the global proxy switch without touching the
// stored address. Persists, applies to the MITM upstream immediately and syncs
// the browser MCP. Callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxyEnabled(on bool) error {
	if err := m.pg.SetBool(settingGlobalProxyEnabled, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxyOn = on
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.effectiveGlobalProxy()); err != nil {
			return err
		}
	}
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.yakFwd != nil && m.traffic != nil {
		m.yakFwd.stop(m.traffic)
	}
	if m.traffic != nil {
		m.traffic.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	return &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, PauseReason: pt.PauseReason, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
	CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		TerminationReason: pt.TerminationReason,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled:     pt.CoverageEnabled,
		WorkerCount:         pt.WorkerCount,
		ExecMode:            pgdb.NormalizeExecMode(string(pt.ExecMode)),
		WorkflowPhase:       pgdb.NormalizeWorkflowPhase(string(pt.WorkflowPhase)),
		ObjectiveMode:       pt.ObjectiveMode,
		FrontierConvergedAt: unixOrZero(pt.FrontierConvergedAt),
		AuthzWindowStart:    unixOrZero(pt.AuthzWindowStart), AuthzWindowEnd: unixOrZero(pt.AuthzWindowEnd),
		FirstRunAt: unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), notify: make(chan struct{}, 1),
	}
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = 不限时).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	_, assetsDeleted, err := m.DeleteCompaniesWithAssets([]int64{id}, deleteAssets)
	return assetsDeleted, err
}

// DeleteCompaniesWithAssets 批量删除企业:与单条删除共用同一把 companyMu 与同一套
// 内存清扫逻辑(把被删企业从每个任务的可见 company 列表里摘掉)。
func (m *Manager) DeleteCompaniesWithAssets(ids []int64, deleteAssets bool) (companiesDeleted, assetsDeleted int64, err error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	companiesDeleted, assetsDeleted, err = m.pg.Companies().DeleteCompaniesWithAssets(ids, deleteAssets)
	if err != nil {
		return 0, 0, err
	}
	gone := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		gone[id] = struct{}{}
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if _, drop := gone[companyID]; !drop {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return companiesDeleted, assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// their 主 Agent 对话 keeps running on the chain after the task finishes.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// 终态任务不重开额度阻塞意图:任务已经没有 worker 在跑,重开只会把它们从
	// blocked 挪到 open——那里既没人执行,也不再满足「重跑意图」的可重跑条件,
	// 反而变成死状态。终态任务想接着跑,走重跑意图/新增目标,那条路会把任务重新
	// admit 回运行态。
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state. A pause recorded here is a user
// pause; automatic pauses (LLM exhaustion) must go through ApplyTaskPause with
// their own reason so recovery can tell them apart.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	reason := ""
	if paused {
		reason = pgdb.PauseReasonUser
	}
	if err := m.pg.SetPause(n, paused, reason); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
			state.PauseReason = reason
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
//
// expectPaused is a CAS guard on the persisted paused flag: the UPDATE only
// applies when the row's paused value still matches the snapshot the caller
// decided on. Callers pass the paused value they read before doing admission
// work (探活/配置变更/FIFO 排序都可能耗时). Without this guard, a manual pause
// that lands after the snapshot but before the UPDATE is silently cleared by
// the unconditional `paused=false`, and the task is revived against the user's
// will — a TOCTOU race behind the "手动暂停的任务被拉起" report. Only the
// explicit task-control resume path passes expectPaused matching a truly
// paused row; every internal wake-up passes false and is therefore rejected if
// the user paused in the meantime.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool, expectPaused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    pause_reason='',
	    paused_at=NULL,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        WHEN paused AND $7 AND deadline_at IS NOT NULL AND paused_at IS NOT NULL
	             THEN deadline_at + (now() - paused_at)
	        ELSE deadline_at
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6 AND paused=$7
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`, n, status, queued, mode, preservePosition, expectedStatus, expectPaused).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.PauseReason = ""
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the pause with the reason that caused it. queue_mode is intentionally retained
// so resuming a never-run bootstrap task still performs goal decomposition, but
// the next enqueue receives a new queued_at timestamp and therefore moves to the
// FIFO tail.
func (m *Manager) ApplyTaskPause(id, reason string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if reason == "" {
		reason = pgdb.PauseReasonUser
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, pause_reason=$2, paused_at=now(), queued=false, queued_at=NULL
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n, reason).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.PauseReason = reason
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
		})
	}
	m.mu.Unlock()
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = 不限).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string, reason ...string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	tr := ""
	if len(reason) > 0 {
		tr = reason[0]
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status, tr)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.TerminationReason = tr
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	m.maybeCommitBaseline(id, status)
	return true, nil
}

// MarkTaskRunning 把任务置为运行中（DB + 内存态），并同步清掉 completed_at。
//
// 为什么需要它：引擎只在终态写一次 status，中间态永远停在创建时的 'created'——
// 一个正在派 worker 的任务在 UI 上仍显示 'created'，看不出它在跑还是没起来。
//
// 终态任务被复活时同样置 running：终态表示「这一轮跑完了」，复活表示「重跑」，
// 此时 completed_at 必须清掉，否则 UI 会同时显示 running 与一个旧的完成时间。
func (m *Manager) MarkTaskRunning(id string) (bool, error) {
	n, err := parseTaskID(id)
	if err != nil {
		return false, err
	}
	changed, err := m.pg.SetStatusToRunning(n)
	if err != nil || !changed {
		return changed, err
	}
	m.mu.RLock()
	task := m.tasks[id]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = "running"
			state.TerminationReason = ""
			state.CompletedAt = 0
		})
	}
	m.resetBaselineCommitted(id)
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	return m.SetTaskStatusWithReason(id, status, "")
}

// SetTaskStatusWithReason 写状态并在终态时记录结构化终止原因。
func (m *Manager) SetTaskStatusWithReason(id, status, reason string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if !pgdb.IsTerminal(status) {
		reason = ""
	}
	if err := m.pg.SetStatusWithReason(n, status, reason); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.TerminationReason = reason
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	m.maybeCommitBaseline(id, status)
	return nil
}

// DeleteTask removes a task and optionally its related global data. Traffic has
// no task-id column, so related exchanges are resolved by exact hosts from the
// task's asset rows. Files are staged before the database operation; traffic is
// staged while PostgreSQL excludes asset/anchor writers. Both are restored on a
// database failure and purged only after its commit.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts)
			if err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare,
	)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.LLMRecordsDeleted = dbResult.LLMRecordsDeleted

	// PostgreSQL is now authoritative: finalize the staged external deletion and
	// forget the live task even if a final purge reports an error. Such errors are
	// typed so the HTTP layer can still tear down the task runtime instead of
	// incorrectly reviving a task whose database row is already gone.
	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
//
// The task's noa archives go in the same batch. They are keyed by worker intent
// (exp<id>-worker-i<N>) rather than by task id, so nothing else in the system
// would ever link them back to the task once it is gone — they would sit under
// data/noa forever, invisible to every listing but the settings panel.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	targets = append(targets, noaArchiveDirs(dataDir, prefix)...)
	return stageFileTargets(dataDir, "task-"+taskID+"-", targets)
}

// stageConversationFiles stages a chat session's noa archive (noa/chat-conv-<id>)
// so a failed database delete can put it back. Only archives are staged: the
// per-conversation working directory (sessions/conv-<id>) is not noa's to own.
func stageConversationFiles(dataDir string, convID int64) (*taskFileDeleteStage, error) {
	session := fmt.Sprintf("chat-%s", conversationSessionKey(convID))
	dir, ok := noaArchiveDir(dataDir, session)
	if !ok {
		return &taskFileDeleteStage{done: true}, nil
	}
	return stageFileTargets(dataDir, fmt.Sprintf("conv-%d-", convID), []string{dir})
}

// conversationSessionKey is the transcript/agent session key for a conversation.
// Chat and noa both derive their directory name from it, so it stays in one
// place: a rename here must move the archive with it, not orphan it.
func conversationSessionKey(id int64) string { return "conv-" + strconv.FormatInt(id, 10) }

// stageFileTargets moves targets into one staging directory under
// <dataDir>/.delete-staging. Same filesystem, so every move is a rename; a
// partial failure rolls back what already moved.
func stageFileTargets(dataDir, tempPrefix string, targets []string) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stageDir, err := os.MkdirTemp(parent, tempPrefix)
	if err != nil {
		return nil, err
	}
	stage.stageDir = stageDir
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := os.RemoveAll(s.stageDir)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTaskIDs returns a snapshot of all in-memory task ids. The global Kill
// Switch uses it to cancel in-flight work without holding the manager lock while
// calling into the engine (P0-2).
func (m *Manager) ActiveTaskIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.tasks))
	for id := range m.tasks {
		ids = append(ids, id)
	}
	return ids
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// 置顶任务优先，组内按置顶时间倒序；普通任务按 id 倒序。m.tasks 是 map，
	// 每次轮询都必须重排，id 则为同刻创建任务提供稳定且唯一的兜底顺序。
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyWatchdog records a stall-supervision trigger and wakes the planner. The
// watchdog (server engine) only reports "work is running but no progress for N
// seconds" — it never writes intents. The planner decides the response in a
// supervision-only round (steer/kill, no new intents). Events pile up like other
// triggers until the next round drains them.
func (t *Task) NotifyWatchdog(detail string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "watchdog", Detail: detail})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "人新增了 N 个目标：…" instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (set_goals 的一次批量算一条，不逐条刷屏).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "人新增了 N 条战略提示：…" and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted records that the human deleted a goal (via 总览的目标管理), then
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited records that the human edited a goal (via 总览的目标管理), then wakes
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = 删除原因), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}
