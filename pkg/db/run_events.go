package db

import (
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// run_events 是「运行期结构性事件」的账本：把撞步数上限、墙钟超时、模型错误、
// panic 恢复这类【结构性浪费/故障】从日志里捞出来变成可聚合的数字。
//
// 与 llm_usage 的分工：llm_usage 记「花了多少 token、多少钱」，本表记「这一轮
// 为什么没跑成」。后者决定了下一步该优化提示词、加预算，还是修工具——只有
// 数字能回答，翻日志不能。
//
// 刻意不设外键：任务/会话删除后统计仍要保留（与 llm_usage 同理）。

// RunEvent kinds —— 事件种类。取值是稳定契约（探针按它分组），不要随意改名。
const (
	// RunEventTerminalReason:一轮以某终止原因收场。detail 存 reason 字符串。
	RunEventTerminalReason = "terminal_reason"
	// RunEventPanicRecovered:panic 被恢复（工具层或服务端层）。
	RunEventPanicRecovered = "panic_recovered"
	// RunEventCompression:上下文压缩被触发。detail 存压缩级别（micro/auto）或
	// noa 的 blocks/tokens 计数（noa:blocks=N,tokens_reclaimed=M）。
	RunEventCompression = "compression"
	// RunEventLLMBreak:LLM 永久故障熔断。detail 存原因摘要。
	RunEventLLMBreak = "llm_break"
	// RunEventLLMIdleTimeout:流式调用长时间无帧，被空闲护栏掐断并交给故障转移。
	// detail 存 provider=...,model=...,idle=...,elapsed=...（稳定可解析）。
	RunEventLLMIdleTimeout = "llm_idle_timeout"
	// RunEventKillSwitch:全局熔断触发。detail 存具体触发原因；按任务暂停时
	// 额外写一条 scope=task 的事件，便于区分全局事件与受影响任务。
	RunEventKillSwitch = "kill_switch"
	// RunEventKillSwitchReset:管理员解除全局熔断并清零爆炸半径计数。
	RunEventKillSwitchReset = "kill_switch_reset"
	// RunEventOrphanRequest:孤儿请求对账发现「流量里有、工具日志里没有」的请求。
	// detail 存 count 与样本 correlation。
	RunEventOrphanRequest = "orphan_request"
	// RunEventUntrustedInjection:外部/派生工具输出里出现高置信"伪装成系统指令"的
	// 信号（伪造角色标签、忽略之前指令、闭合边界等）。只标记可发现，不阻断、
	// 不丢内容、不升级 verification；启发式可绕过，不宣称防注入。detail=工具名。
	RunEventUntrustedInjection = "untrusted_injection_signal"
	// RunEventConvergenceDivergence:coverage 模式下「新判据(frontier 收敛)」与
	// 「旧判据(coverageGap/续杯)」的结论分歧。用于补偿机制退役前的对照评估：
	// 记录两者是否一致，不改变行为。detail 存旧判据 has_gap 与新判据 converged。
	RunEventConvergenceDivergence = "convergence_divergence"
	// RunEventFrontierConverged:coverage 模式的探索前沿首次收敛（重大状态转换留痕）。
	// detail 存收敛时的 unknown / negated_no_proof 计数。
	RunEventFrontierConverged = "frontier_converged"
	// RunEventFrontierReviewDue:收敛时仍有带工件的 negated cell 未抽查。
	// 引擎不自动重放目标（成本/权限），只留痕提醒人工或后续流程用 verify_cell 复核。
	RunEventFrontierReviewDue = "frontier_review_due"
	// RunEventTaskStalled:任务被判定停滞（有 running 意图但长时间无实质活动）。
	// detail 存 idle_seconds 与命中次数。用于僵尸任务的运维可见性——此前 stall
	// 只触发 planner 监督轮，不改状态、不落事件、不告警，任务能僵数小时无人知。
	RunEventTaskStalled = "task_stalled"
	// RunEventBudgetExhausted:任务预算（金额或 token）到点被硬停。
	// detail 存 reached（金额/token/两者）+ 用量与上限摘要。
	RunEventBudgetExhausted = "budget_exhausted"
	// RunEventInstrumentationSelfCheck:埋点自检——对账"应当出现的事件种类"在窗口内
	// 的计数，用于区分"系统健康所以 0 事件"与"埋点坏了所以 0 事件"。
	// detail 存缺失/异常的 kind 列表。
	RunEventInstrumentationSelfCheck = "instrumentation_selfcheck"
)

// RunEvent is one structural event of a run.
type RunEvent struct {
	TaskID string `json:"task_id"`
	Worker string `json:"worker"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// RunEventCount is the aggregated count of one event kind.
type RunEventCount struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

const runEventsSchema = `
CREATE TABLE IF NOT EXISTS run_events (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    worker         TEXT,
    kind           TEXT NOT NULL,
    detail         TEXT
);
CREATE INDEX IF NOT EXISTS idx_run_events_ts   ON run_events(ts);
CREATE INDEX IF NOT EXISTS idx_run_events_kind ON run_events(kind, ts);
CREATE INDEX IF NOT EXISTS idx_run_events_task ON run_events(task_id);
`

// EnsureRunEventsTable creates the run_events table if it does not exist.
func (d *DB) EnsureRunEventsTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(runEventsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertRunEvent appends one structural-event row. Best-effort by contract:
// callers log and continue on error — a lost counter row must never break a run.
func (d *DB) InsertRunEvent(e *RunEvent) error {
	if e == nil || e.Kind == "" {
		return nil
	}
	_, err := d.Exec(`
INSERT INTO run_events(task_id, worker, kind, detail)
VALUES (NULLIF($1,''),NULLIF($2,''),$3,$4)`,
		e.TaskID, e.Worker, e.Kind, e.Detail)
	return err
}

// RunEventCountsByKind aggregates structural events by kind over a time window,
// most frequent first. days <= 0 means "all time".
func (d *DB) RunEventCountsByKind(days int) ([]RunEventCount, error) {
	q := `SELECT kind, COUNT(*) FROM run_events`
	args := []any{}
	if days > 0 {
		q += ` WHERE ts >= now() - ($1 * interval '1 day')`
		args = append(args, days)
	}
	q += ` GROUP BY kind ORDER BY COUNT(*) DESC, kind`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunEventCount{}
	for rows.Next() {
		var c RunEventCount
		if err := rows.Scan(&c.Kind, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RunEventCountsByKindForTask aggregates structural events of ONE task by kind.
func (d *DB) RunEventCountsByKindForTask(taskID string) ([]RunEventCount, error) {
	rows, err := d.Query(`
SELECT kind, COUNT(*) FROM run_events
WHERE task_id = $1
GROUP BY kind ORDER BY COUNT(*) DESC, kind`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunEventCount{}
	for rows.Next() {
		var c RunEventCount
		if err := rows.Scan(&c.Kind, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RunEventCount returns how many events of one kind happened within the recent
// day window (days <= 0 = all time). Used by the settings page to show whether
// a guard is actually firing in production.
func (d *DB) RunEventCount(kind string, days int) (int, error) {
	q := `SELECT COUNT(*) FROM run_events WHERE kind = $1`
	args := []any{kind}
	if days > 0 {
		q += ` AND ts >= now() - ($2 * interval '1 day')`
		args = append(args, days)
	}
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// LatestRunEventDetail returns the newest detail + timestamp for one event kind.
// No rows is ("", zero, nil): "never happened" is a normal state, not an error.
func (d *DB) LatestRunEventDetail(kind string) (string, time.Time, error) {
	var detail string
	var at time.Time
	err := d.QueryRow(`
SELECT COALESCE(detail,''), ts FROM run_events
WHERE kind = $1 ORDER BY ts DESC, id DESC LIMIT 1`, kind).Scan(&detail, &at)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", time.Time{}, nil
		}
		return "", time.Time{}, err
	}
	return detail, at, nil
}

// RunEventDetailCountsForTask aggregates one event kind's detail values for a
// single task — e.g. the terminal-reason distribution (max_turns:exhausted vs
// timeout:exhausted) that feeds the planner's failure taxonomy. Read-only view
// over run_events; no new table, no schema change.
func (d *DB) RunEventDetailCountsForTask(taskID, kind string) ([]RunEventCount, error) {
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(detail,''),'(none)') AS d, COUNT(*)
FROM run_events
WHERE task_id = $1 AND kind = $2
GROUP BY d ORDER BY COUNT(*) DESC, d`, taskID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunEventCount{}
	for rows.Next() {
		var c RunEventCount
		if err := rows.Scan(&c.Kind, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NoaCompressionSession is the per-session aggregate of noa's model-driven
// compression events. Only rows carrying the `noa:blocks=` detail prefix count:
// built-in compaction records a level (micro/auto) with an empty worker, so it
// cannot be mistaken for a noa session here.
//
// Limit is the model window noa resolved for the session, read from the event
// detail's `limit=` field. 0 means the events were written before that field
// existed (or without a resolvable window) — not that the window was zero.
type NoaCompressionSession struct {
	Session         string    `json:"session"`
	Compressions    int       `json:"compressions"`
	Blocks          int64     `json:"blocks"`
	TokensReclaimed int64     `json:"tokens_reclaimed"`
	Limit           int64     `json:"limit"`
	FirstAt         time.Time `json:"first_at"`
	LastAt          time.Time `json:"last_at"`
}

// NoaCompressionSessions aggregates noa compression events by session. The
// session lives in the worker column (see agent/noa.go OnCompress); blocks and
// tokens are parsed out of the detail string by the database so the sum is
// mechanical — no model judgement involved. days <= 0 means all time.
func (d *DB) NoaCompressionSessions(days int) ([]NoaCompressionSession, error) {
	// Match the exact detail shape the OnCompress callback writes, not just the
	// "noa:" namespace: any future noa diagnostic logged under the same kind
	// would otherwise be counted as a compression with zero blocks.
	q := `
SELECT worker, COUNT(*)::bigint,
       COALESCE(SUM(substring(detail FROM 'blocks=([0-9]+)')::bigint), 0),
       COALESCE(SUM(substring(detail FROM 'tokens_reclaimed=([0-9]+)')::bigint), 0),
       COALESCE(MAX(substring(detail FROM 'limit=([0-9]+)')::bigint), 0),
       MIN(ts), MAX(ts)
FROM run_events
WHERE kind = $1 AND worker IS NOT NULL AND worker <> '' AND detail LIKE 'noa:blocks=%'`
	args := []any{RunEventCompression}
	if days > 0 {
		q += ` AND ts >= now() - ($2 * interval '1 day')`
		args = append(args, days)
	}
	q += ` GROUP BY worker ORDER BY COUNT(*) DESC, MAX(ts) DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NoaCompressionSession{}
	for rows.Next() {
		var s NoaCompressionSession
		var n int64
		if err := rows.Scan(&s.Session, &n, &s.Blocks, &s.TokensReclaimed, &s.Limit, &s.FirstAt, &s.LastAt); err != nil {
			return nil, err
		}
		s.Compressions = int(n)
		out = append(out, s)
	}
	return out, rows.Err()
}

// RunEventDetailCounts breaks one event kind down by its detail value — e.g. the
// distribution of terminal reasons (max_turns vs timeout vs model_error). The
// detail is the reason string for terminal_reason and the panic message for
// panic_recovered.
func (d *DB) RunEventDetailCounts(kind string, days int) ([]RunEventCount, error) {
	q := `SELECT COALESCE(NULLIF(detail,''),'(none)') AS d, COUNT(*) FROM run_events WHERE kind = $1`
	args := []any{kind}
	if days > 0 {
		q += ` AND ts >= now() - ($2 * interval '1 day')`
		args = append(args, days)
	}
	q += ` GROUP BY d ORDER BY COUNT(*) DESC, d LIMIT 50`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunEventCount{}
	for rows.Next() {
		var c RunEventCount
		if err := rows.Scan(&c.Kind, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// StalledEvent is one task_stalled run event, resolved for trigger firing.
type StalledEvent struct {
	ID        int64  `json:"id"`
	TaskID    string `json:"task_id"`
	TaskIDNum int64  `json:"task_id_num"`
	Detail    string `json:"detail"`
}

// StalledTaskEventsSince returns task_stalled events with id > since, oldest first.
// Used by the scheduler to fire on_task_stall triggers exactly once per event.
func (d *DB) StalledTaskEventsSince(since int64) ([]StalledEvent, error) {
	rows, err := d.Query(`
SELECT id, COALESCE(task_id,''), COALESCE(detail,'')
FROM run_events WHERE kind=$1 AND id>$2 ORDER BY id`, RunEventTaskStalled, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StalledEvent
	for rows.Next() {
		var e StalledEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Detail); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseInt(e.TaskID, 10, 64); err == nil {
			e.TaskIDNum = n
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RunEventsSince returns events of one kind with id > since, oldest first.
// Generic form used by the scheduler's watermark-driven trigger firing.
func (d *DB) RunEventsSince(since int64, kind string) ([]StalledEvent, error) {
	rows, err := d.Query(`
SELECT id, COALESCE(task_id,''), COALESCE(detail,'')
FROM run_events WHERE kind=$1 AND id>$2 ORDER BY id`, kind, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StalledEvent
	for rows.Next() {
		var e StalledEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Detail); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseInt(e.TaskID, 10, 64); err == nil {
			e.TaskIDNum = n
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
