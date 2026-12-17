package db

import (
	"sort"
	"strconv"
	"time"
)

// LLMUsage is one lightweight LLM-call metering row — the always-on usage ledger,
// distinct from llm_records (which stores full request/response bodies and is a
// gated debug feature). One row per completion call, written on both success and
// error, so token accounting is complete even for interrupted/failed runs. Carries
// only the dimensions needed to slice token spend (model / profile / task / agent),
// never any prompt or response content.
type LLMUsage struct {
	TaskID        string `json:"task_id"`        // task registry id (matches llm_records.task_id)
	ExplorationID int64  `json:"exploration_id"` // exploration id parsed from the session (0 = unknown/non-task)
	Worker        string `json:"worker"`         // agent lane: worker / planner / mainagent / goals
	Model         string `json:"model"`
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Reasoning     int    `json:"reasoning"` // subset of output tokens; informational only
	Status        string `json:"status"`    // ok | error
}

const llmUsageSchema = `
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    reasoning      INTEGER NOT NULL DEFAULT 0,
    status         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task  ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp   ON llm_usage(exploration_id);
`

// EnsureLLMUsageTable creates the llm_usage metering table if it does not exist.
func (d *DB) EnsureLLMUsageTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(llmUsageSchema); err != nil {
		return err
	}
	// CREATE TABLE IF NOT EXISTS 不给存量库加列；recordUsage 失败只打日志，
	// 漏掉这步会静默丢掉推理 token 计量。
	if _, err := tx.Exec(`ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS reasoning INTEGER NOT NULL DEFAULT 0`); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertLLMUsage appends one metering row. Best-effort: callers log and continue on
// error (a lost metering row must never break the LLM call).
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	_, err := d.InsertLLMUsageReturningID(u)
	return err
}

// InsertLLMUsageReturningID 与 InsertLLMUsage 同语义，额外返回行 id。审计链
// （P1-1）要把 model_call_id 与 llm_usage 精确对应，不能让两边各生成一个号。
func (d *DB) InsertLLMUsageReturningID(u *LLMUsage) (int64, error) {
	var expID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, reasoning, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12)
RETURNING id`,
		u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Reasoning, u.Status).Scan(&id)
	return id, err
}

// TokenByModel aggregates a task's LLM token usage grouped by model, most-used
// first, from the always-on llm_usage ledger. taskID is the task registry id.
// Accurate even with per-agent model bindings, pool rotation/failover, and
// interrupted runs, since every call (success or error) is metered.
func (d *DB) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE COALESCE(task_id,'') = $1
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelTokenStat{}
	for rows.Next() {
		var m ModelTokenStat
		if err := rows.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens,
			&m.CacheReadTokens, &m.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ProfileUsage aggregates the whole ledger's token spend for one LLM profile
// (global, all tasks). Powers the dashboard's per-profile token card (new source).
type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// UsageByProfile returns global token spend grouped by profile name, most-used
// first. profile_name may be empty for calls made on env/non-persisted configs.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	rows, err := d.Query(`
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileUsage{}
	for rows.Next() {
		var p ProfileUsage
		if err := rows.Scan(&p.ProfileName, &p.Calls, &p.Tasks,
			&p.InputTokens, &p.OutputTokens, &p.CacheReadTokens, &p.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]ProfileUsage, len(out))
	for _, current := range out {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	out = out[:0]
	for _, current := range byName {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// usageDayTZ is the calendar-day timezone shared by the dashboard's daily
// token chart and the archived aggregates it merges. UTC buckets shifted
// late-evening local calls into the previous day, which made the X axis
// disagree with the operator's actual calendar day.
const usageDayTZ = "Asia/Shanghai"

var usageDayLocation = func() *time.Location {
	loc, err := time.LoadLocation(usageDayTZ)
	if err != nil {
		return time.UTC
	}
	return loc
}()

// ProfileDayUsage is one (profile, local calendar day) token bucket for the
// daily chart. Unlike the activity-based chart, ts is the real call time, so
// this is actual per-day consumption rather than tokens bucketed by task
// creation date.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"` // YYYY-MM-DD (Asia/Shanghai)
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
	Tasks           int    `json:"tasks"` // distinct task_ids in this (profile, day) bucket
}

// UsageDaily returns per-(profile, day) token buckets for the past `days` days
// (default 365 when days<=0), so the dashboard can slice by profile + range.
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	rows, err := d.Query(`
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE $2, 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0),
       COUNT(DISTINCT task_id) AS tasks
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
GROUP BY profile_name, day
ORDER BY day`, days, usageDayTZ)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProfileDayUsage{}
	for rows.Next() {
		var p ProfileDayUsage
		if err := rows.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens, &p.Tasks); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().In(usageDayLocation).AddDate(0, 0, -days).Format("2006-01-02")
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, current := range out {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.Tasks += cold.Tasks
			byKey[key] = current
		}
	}
	out = out[:0]
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// JudgeDayUsage is one UTC-day token bucket for the intercept fallback judge,
// for the config page's recent-spend sparkline.
type JudgeDayUsage struct {
	Date         string `json:"date"` // YYYY-MM-DD (UTC)
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage is the cumulative token spend of the intercept fallback judge
// (worker='judge' rows in the always-on ledger), plus a recent daily series.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns the fallback judge's all-time token totals and a
// per-day series over the past `days` days (default 30). Sourced from the
// always-on llm_usage ledger, so it is accurate across pool rotation and
// interrupted/failed judge calls. days only bounds the daily series; totals are
// all-time.
// ResetJudgeUsage 清空兜底审批的累计消耗记录（worker='judge' 的 llm_usage 行）。
// 只删 judge 通道，不碰 worker/planner 等其他通道的计量；返回删除行数供 API 回报。
func (d *DB) ResetJudgeUsage() (int64, error) {
	res, err := d.Exec(`DELETE FROM llm_usage WHERE worker = 'judge'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *DB) JudgeUsageStats(days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	var u JudgeUsage
	err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'`).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens,
		&u.CacheReadTokens, &u.CacheWriteTokens)
	if err != nil {
		return JudgeUsage{}, err
	}
	rows, err := d.Query(`
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
GROUP BY day
ORDER BY day`, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	defer rows.Close()
	u.Daily = []JudgeDayUsage{}
	for rows.Next() {
		var day JudgeDayUsage
		if err := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens); err != nil {
			return JudgeUsage{}, err
		}
		u.Daily = append(u.Daily, day)
	}
	if err := rows.Err(); err != nil {
		return JudgeUsage{}, err
	}
	return u, nil
}

// CacheEfficiency is the cache-side view of one agent role's token spend,
// derived entirely from the always-on llm_usage ledger — no new instrumentation
// is needed. Anthropic already reports input / cache_read / cache_write per call,
// so for any window:
//
//	context volume (input tokens delivered to the model) = input_tokens
//	cache hit rate (share of that volume served from cache) = cache_read / input_tokens
//
// **口径陷阱（2026-11-23 修）**：input_tokens 是**总输入**，缓存命中部分已经
// 包含在里面——这是 norma SDK 归一化的结果（Anthropic 侧把 input+cache_read+
// cache_creation 相加，OpenAI 侧直接用 prompt_tokens，其 cached_tokens 是子集）。
// 早先版本把分母写成 input+read+write，等于把命中部分算了两遍，报出的命中率
// 系统性偏低约一半（实测 46% vs 真实 91%）。任何"缓存命中很低"的结论都要先
// 确认分母是 input 而不是 input+read。
//
// 两个比率并存，因为「整体命中率」会被每个任务的首轮冷启动稀释：
//   - HitRate      含冷启动（真实账单口径，回答"这钱花得值不值"）
//   - WarmHitRate  只算 cache_read>0 的调用（稳态口径，回答"结构还有没有救"）
//
// 拿 HitRate 判断"要不要重构 prompt"会误判——planner 首轮 16k token 必然全 miss，
// 20 轮任务里它就占掉 5% 的命中率。
type CacheEfficiency struct {
	Worker           string  `json:"worker"`             // planner / worker / mainagent / goals / (unknown)
	Calls            int     `json:"calls"`              // 有计费的调用（input_tokens>0）
	FailedCalls      int     `json:"failed_calls"`       // 失败/零输入调用（未计入 Calls，也不进任何分母）
	InputTokens      int     `json:"input_tokens"`       // 总输入，**已含** cache_read（SDK 归一化）
	CacheReadTokens  int     `json:"cache_read_tokens"`  // cache hits (cheap)
	CacheWriteTokens int     `json:"cache_write_tokens"` // cache writes (first turn / misses)
	ContextTokens    int     `json:"context_tokens"`     // = InputTokens（字段名保留给老消费方）
	HitRate          float64 `json:"hit_rate"`           // cache_read / input_tokens, 0..1，含冷启动
	WarmHitRate      float64 `json:"warm_hit_rate"`      // 同上，但只算 cache_read>0 的调用（稳态）
	ColdCalls        int     `json:"cold_calls"`         // cache_read=0 的调用：每任务首轮 / 强制重建
	AvgContext       float64 `json:"avg_context"`        // input_tokens / calls
	Basis            string  `json:"basis"`              // 口径自述，避免消费方再怀疑分母
}

// cacheHitRate returns the fraction of input tokens served from cache.
// input_tokens is the FULL prompt size (cached + uncached) — see the struct doc;
// adding read/write again double-counts and halves the metric. A 0 denominator
// yields 0. Pure function so it stays testable without a database.
func cacheHitRate(input, read int) float64 {
	if input <= 0 {
		return 0
	}
	if read > input { // 防御：某些中转会把 cached 报成额外增量
		read = input
	}
	return float64(read) / float64(input)
}

// CacheEfficiencyByRole aggregates cache efficiency over the last `days` days,
// grouped by agent role. This is the acceptance probe for the cache-boundary
// fix: compare planner/worker HitRate before and after a reseed. Only current
// (non-archived) ledger rows are included — archived cold data has no worker
// dimension and predates the fix anyway. days<=0 means 365.
func (d *DB) CacheEfficiencyByRole(days int) ([]CacheEfficiency, error) {
	return d.cacheEfficiency(days, "")
}

// cacheEfficiency is the shared implementation. taskID != "" narrows the roll-up
// to one task — used by tests so they stay correct on a live database where a
// running task keeps appending rows (a plain aggregate would be polluted by it).
func (d *DB) cacheEfficiency(days int, taskID string) ([]CacheEfficiency, error) {
	if days <= 0 {
		days = 365
	}
	// 冷/暖分开算，而不是只给一个总数：见 CacheEfficiency 的文档注释。
	// input_tokens=0 的行是 LLM 调用失败（DNS/超时/鉴权），它们不产生任何 token
	// 账单，混进 Calls 和 AvgContext 只会让"平均每轮上下文"看起来莫名其妙地小
	// （实测历史库里 83% 的行是 error，全是零输入）。
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(worker,''),'(unknown)') AS worker,
       COUNT(*) FILTER (WHERE input_tokens > 0),
       COUNT(*) FILTER (WHERE input_tokens = 0),
       COALESCE(SUM(input_tokens) FILTER (WHERE input_tokens > 0),0),
       COALESCE(SUM(cache_read) FILTER (WHERE input_tokens > 0),0),
       COALESCE(SUM(cache_write) FILTER (WHERE input_tokens > 0),0),
       COUNT(*) FILTER (WHERE input_tokens > 0 AND cache_read = 0),
       COALESCE(SUM(input_tokens) FILTER (WHERE input_tokens > 0 AND cache_read > 0),0),
       COALESCE(SUM(cache_read) FILTER (WHERE input_tokens > 0 AND cache_read > 0),0)
FROM llm_usage
WHERE ts >= now() - ($1 * interval '1 day')
  AND ($2 = '' OR task_id = $2)
GROUP BY worker
ORDER BY 4 DESC`, days, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CacheEfficiency{}
	for rows.Next() {
		var c CacheEfficiency
		var warmInput, warmRead int
		if err := rows.Scan(&c.Worker, &c.Calls, &c.FailedCalls, &c.InputTokens,
			&c.CacheReadTokens, &c.CacheWriteTokens,
			&c.ColdCalls, &warmInput, &warmRead); err != nil {
			return nil, err
		}
		c.ContextTokens = c.InputTokens // 总输入即输入侧体积（不再叠加 read/write）
		c.HitRate = cacheHitRate(c.InputTokens, c.CacheReadTokens)
		c.WarmHitRate = cacheHitRate(warmInput, warmRead)
		c.Basis = "cache_read / input_tokens（input_tokens 为总输入，已含命中部分）"
		if c.Calls > 0 {
			c.AvgContext = float64(c.InputTokens) / float64(c.Calls)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ParseExpID turns the exploration-id segment parsed from a session string into an
// int64 (0 when empty/non-numeric, e.g. chat sessions keyed by conversation id).
func ParseExpID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}
