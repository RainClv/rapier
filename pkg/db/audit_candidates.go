package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// 审计扫描账本与候选清单。
//
// 为什么不是 findings 表：findings 挂在渗透任务的探索图上（task_id → tasks，
// node_id → exploration_nodes），审计任务没有探索图。硬把审计命中塞进 findings
// 要么违反外键、要么挂空 task_id 污染全局漏洞页，还会让 dedupe_key/verification
// 那套语义跟着失真。审计候选是另一类对象：位置 + 规则 + 处置状态，不需要
// 意图、资产、流量证据。

// AuditScan 是一次确定性扫描的结果摘要。
type AuditScan struct {
	ID            int64          `json:"id"`
	AuditTaskID   int64          `json:"audit_task_id"`
	Backend       string         `json:"backend"`
	Status        string         `json:"status"`
	Total         int            `json:"total"`
	UniqueCount   int            `json:"unique_count"`
	NewCount      int            `json:"new_count"`
	ResolvedCount int            `json:"resolved_count"`
	Skipped       int            `json:"skipped"`
	Truncated     bool           `json:"truncated"`
	BySeverity    map[string]int `json:"by_severity"`
	Note          string         `json:"note"`
	Error         string         `json:"error"`
	StartedAt     time.Time      `json:"started_at"`
	FinishedAt    *time.Time     `json:"finished_at,omitempty"`
	// 持久化的进度快照（重启后恢复用）。
	ProgressPhase     string     `json:"progress_phase"`
	ProgressProcessed int        `json:"progress_processed"`
	ProgressTotal     int        `json:"progress_total"`
	ProgressFile      string     `json:"progress_file"`
	ProgressFindings  int        `json:"progress_findings"`
	ProgressAt        *time.Time `json:"progress_at,omitempty"`
}

const auditScanCols = `id, audit_task_id, backend, status, total, unique_count, new_count,
       resolved_count, skipped, truncated, by_severity, note, error, started_at, finished_at,
       progress_phase, progress_processed, progress_total, progress_file, progress_findings, progress_at`

func scanAuditScan(row interface{ Scan(...any) error }) (AuditScan, error) {
	var s AuditScan
	var sevJSON string
	err := row.Scan(&s.ID, &s.AuditTaskID, &s.Backend, &s.Status, &s.Total, &s.UniqueCount,
		&s.NewCount, &s.ResolvedCount, &s.Skipped, &s.Truncated, &sevJSON, &s.Note, &s.Error,
		&s.StartedAt, &s.FinishedAt, &s.ProgressPhase, &s.ProgressProcessed, &s.ProgressTotal,
		&s.ProgressFile, &s.ProgressFindings, &s.ProgressAt)
	if err != nil {
		return s, err
	}
	s.BySeverity = map[string]int{}
	_ = json.Unmarshal([]byte(sevJSON), &s.BySeverity)
	return s, nil
}

// AuditCandidate 是一条静态命中的一等对象。
type AuditCandidate struct {
	ID          int64     `json:"id"`
	AuditTaskID int64     `json:"audit_task_id"`
	LastScanID  *int64    `json:"last_scan_id,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	Backend     string    `json:"backend"`
	RuleID      string    `json:"rule_id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	File        string    `json:"file"`
	Line        int       `json:"line"`
	Symbol      string    `json:"symbol,omitempty"`
	Snippet     string    `json:"snippet,omitempty"`
	CWE         string    `json:"cwe,omitempty"`
	Status      string    `json:"status"`
	Note        string    `json:"note,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	// Stale 由查询派生：本轮扫描没有再次命中它。不落库，避免每轮都要写全表。
	Stale bool `json:"stale"`
}

const auditCandidateCols = `id, audit_task_id, last_scan_id, fingerprint, backend, rule_id, title,
       severity, file, line, symbol, snippet, cwe, status, note, first_seen_at, last_seen_at`

func scanAuditCandidate(row interface{ Scan(...any) error }, currentScanID int64) (AuditCandidate, error) {
	var c AuditCandidate
	var lastScan sql.NullInt64
	err := row.Scan(&c.ID, &c.AuditTaskID, &lastScan, &c.Fingerprint, &c.Backend, &c.RuleID,
		&c.Title, &c.Severity, &c.File, &c.Line, &c.Symbol, &c.Snippet, &c.CWE, &c.Status,
		&c.Note, &c.FirstSeenAt, &c.LastSeenAt)
	if err != nil {
		return c, err
	}
	if lastScan.Valid {
		id := lastScan.Int64
		c.LastScanID = &id
		// 本轮已有更新的扫描 → 这一条在本轮没被复现。
		c.Stale = currentScanID > 0 && (!lastScan.Valid || lastScan.Int64 < currentScanID)
	}
	return c, nil
}

// AuditCandidateInput 是写入一条候选所需的字段（来自 codeaudit.Finding）。
type AuditCandidateInput struct {
	Fingerprint string
	Backend     string
	RuleID      string
	Title       string
	Severity    string
	File        string
	Line        int
	Symbol      string
	Snippet     string
	CWE         string
}

// StartAuditScan 开一条扫描记录，状态 running。
func (d *DB) StartAuditScan(taskID int64, backend string) (*AuditScan, error) {
	s, err := scanAuditScan(d.QueryRow(`
INSERT INTO audit_scans(audit_task_id, backend, status) VALUES ($1,$2,'running')
RETURNING `+auditScanCols, taskID, backend))
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// FinishAuditScan 落扫描终态，并把本轮候选 upsert 进 audit_candidates。
//
// 一个事务里做三件事：
//  1. 逐条 upsert 候选（同 task+fingerprint 只更新 last_seen/last_scan_id）；
//  2. 统计 new（首次出现）与 resolved（上轮有、本轮没命中）条数；
//  3. 回写 scan 终态与 audit_tasks 的 finding_count / status。
//
// 之所以必须在一个事务里：扫描中途失败时不能留下"半轮"的候选状态——那会让
// stale 判定错乱（有些行标成本轮命中、有些没标，看起来像一半消失）。
func (d *DB) FinishAuditScan(scanID int64, res AuditScanResult) (*AuditScan, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var taskID int64
	if err := tx.QueryRow(`SELECT audit_task_id FROM audit_scans WHERE id=$1 FOR UPDATE`, scanID).Scan(&taskID); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("扫描记录不存在: %d", scanID)
		}
		return nil, err
	}

	newCount := 0
	for _, c := range res.Candidates {
		var isNew bool
		// ON CONFLICT 里区分"新插入"和"已存在"：xmax=0 表示这一行是本次刚插入的
		// （xmax 非 0 说明它命中了冲突、走的是 DO UPDATE 分支）。这样 new 计数
		// 不需要再查一次表，也不会把并发 upsert 算错。
		// 源码里可能含非法 UTF-8（GBK 注释、二进制残留、被截断的多字节字符）。
		// 不过这一道就会让整轮扫描以 "invalid byte sequence" 失败——一条脏注释
		// 不该毁掉整份报告。utf8Clean 把非法序列替换成 U+FFFD，位置信息不受影响。
		err := tx.QueryRow(`
INSERT INTO audit_candidates
    (audit_task_id, last_scan_id, fingerprint, backend, rule_id, title, severity,
     file, line, symbol, snippet, cwe, last_seen_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12, now())
ON CONFLICT (audit_task_id, fingerprint) DO UPDATE SET
    last_scan_id = EXCLUDED.last_scan_id,
    backend      = EXCLUDED.backend,
    rule_id      = EXCLUDED.rule_id,
    title        = EXCLUDED.title,
    severity     = EXCLUDED.severity,
    file         = EXCLUDED.file,
    line         = EXCLUDED.line,
    symbol       = EXCLUDED.symbol,
    snippet      = EXCLUDED.snippet,
    cwe          = EXCLUDED.cwe,
    last_seen_at = now()
RETURNING (xmax = 0)`, taskID, scanID,
			utf8Clean(c.Fingerprint), utf8Clean(c.Backend), utf8Clean(c.RuleID), utf8Clean(c.Title),
			utf8Clean(c.Severity), utf8Clean(c.File), c.Line, utf8Clean(c.Symbol),
			utf8Clean(c.Snippet), utf8Clean(c.CWE)).Scan(&isNew)
		if err != nil {
			return nil, err
		}
		if isNew {
			newCount++
		}
	}

	// resolved = 本轮之前存在、但本轮没被再次命中的候选（last_scan_id 落后）。
	// 只统计 open 状态的：已判定误报/已修复的不算"消失"，那是人工结论。
	var resolved int
	if err := tx.QueryRow(`
SELECT COUNT(*) FROM audit_candidates
WHERE audit_task_id=$1 AND status='open'
  AND (last_scan_id IS NULL OR last_scan_id < $2)`, taskID, scanID).Scan(&resolved); err != nil {
		return nil, err
	}

	sevJSON, _ := json.Marshal(res.BySeverity)
	if sevJSON == nil {
		sevJSON = []byte("{}")
	}
	status := "done"
	if strings.TrimSpace(res.Error) != "" {
		status = "failed"
	}
	scan, err := scanAuditScan(tx.QueryRow(`
UPDATE audit_scans SET status=$2, total=$3, unique_count=$4, new_count=$5, resolved_count=$6,
       skipped=$7, truncated=$8, by_severity=$9::jsonb, note=$10, error=$11, finished_at=now()
WHERE id=$1
RETURNING `+auditScanCols, scanID, status, res.Total, res.Unique, newCount, resolved,
		res.Skipped, res.Truncated, string(sevJSON), res.Note, res.Error))
	if err != nil {
		return nil, err
	}

	// 任务的 finding_count 用 open 候选数，而不是累计命中数——累计数只增不减，
	// 会让"这条任务还有多少待复核"永远失真。
	var openCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM audit_candidates WHERE audit_task_id=$1 AND status='open'`, taskID).Scan(&openCount); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`
UPDATE audit_tasks SET finding_count=$2,
       status=CASE WHEN $3='failed' THEN 'failed' ELSE 'done' END,
       last_run_at=now()
WHERE id=$1`, taskID, openCount, status); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &scan, nil
}

// ScanProgressInput 是扫描进行中节流写库的进度快照。
type ScanProgressInput struct {
	Phase     string
	Processed int
	Total     int
	File      string
	Findings  int
}

// UpsertScanProgress 把一个进度快照写回 audit_scans。扫描每处理若干个文件调一次，
// 由调用方节流（高频写库没有意义）。只在 scan 仍处于 running 时更新，避免覆盖终态。
func (d *DB) UpsertScanProgress(scanID int64, p ScanProgressInput) error {
	_, err := d.Exec(`
UPDATE audit_scans SET
    progress_phase=$2, progress_processed=$3, progress_total=$4,
    progress_file=$5, progress_findings=$6, progress_at=now()
WHERE id=$1 AND status='running'`, scanID, p.Phase, p.Processed, p.Total, p.File, p.Findings)
	return err
}

// RecoverOrphanScans 把服务重启时遗留的 running 扫描标记为 failed。
// 进程被杀时后台 goroutine 随之消失，库里会留下永不终结的 running 行——
// 前端再怎么轮询也等不到终态。启动时回收它们，并同步把任务状态从 running 纠正回来。
// 返回被回收的扫描数。
func (d *DB) RecoverOrphanScans() (int, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`
SELECT id, audit_task_id FROM audit_scans WHERE status='running'`)
	if err != nil {
		return 0, err
	}
	type orphan struct{ scanID, taskID int64 }
	var orphans []orphan
	for rows.Next() {
		var o orphan
		if err := rows.Scan(&o.scanID, &o.taskID); err != nil {
			_ = rows.Close()
			return 0, err
		}
		orphans = append(orphans, o)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, o := range orphans {
		if _, err := tx.Exec(`
UPDATE audit_scans SET status='failed',
    error='服务重启中断了本次扫描', progress_phase='failed', finished_at=now()
WHERE id=$1`, o.scanID); err != nil {
			return 0, err
		}
		// 任务状态回退到 done（若还有扫描记录）或 draft，避免永远卡在"扫描中"。
		if _, err := tx.Exec(`
UPDATE audit_tasks SET status=CASE
    WHEN finding_count > 0 THEN 'done' ELSE 'draft' END
WHERE id=$1 AND status='running'`, o.taskID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(orphans), nil
}

// AuditScanResult 是 FinishAuditScan 的入参：来自 codeaudit.Result 的归一形态。
type AuditScanResult struct {
	Total      int
	Unique     int
	Skipped    int
	Truncated  bool
	BySeverity map[string]int
	Note       string
	Error      string
	Candidates []AuditCandidateInput
}

// ListAuditCandidates 列某任务的候选。currentScanID > 0 时派生 stale 标记。
// severity 为空表示不筛；只接受已知严重度，其余值被忽略。
func (d *DB) ListAuditCandidates(taskID int64, severity, status, query string, limit int) ([]AuditCandidate, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	var conds []string
	args := []any{taskID}
	conds = append(conds, "audit_task_id=$1")
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("%s=$%d", col, len(args)))
	}
	switch strings.TrimSpace(severity) {
	case "critical", "high", "medium", "low", "info":
		add("severity", strings.TrimSpace(severity))
	}
	switch strings.TrimSpace(status) {
	case "open", "confirmed", "false_positive", "ignored", "fixed":
		add("status", strings.TrimSpace(status))
	}
	if q := strings.TrimSpace(query); q != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		args = append(args, "%"+escaped+"%")
		n := len(args)
		conds = append(conds, fmt.Sprintf(
			`(file ILIKE $%d ESCAPE '\' OR rule_id ILIKE $%d ESCAPE '\' OR title ILIKE $%d ESCAPE '\' OR cwe ILIKE $%d ESCAPE '\' OR snippet ILIKE $%d ESCAPE '\')`,
			n, n, n, n, n))
	}

	var currentScan int64
	_ = d.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit_scans WHERE audit_task_id=$1`, taskID).Scan(&currentScan)

	args = append(args, limit)
	q := fmt.Sprintf(`SELECT %s FROM audit_candidates WHERE %s
ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
         WHEN 'low' THEN 3 ELSE 4 END, file, line, id
LIMIT $%d`, auditCandidateCols, strings.Join(conds, " AND "), len(args))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditCandidate{}
	for rows.Next() {
		c, err := scanAuditCandidate(rows, currentScan)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AuditCandidateSummary 是任务详情页头部要的计数。
type AuditCandidateSummary struct {
	Total         int            `json:"total"`
	Open          int            `json:"open"`
	BySeverity    map[string]int `json:"by_severity"`
	ByStatus      map[string]int `json:"by_status"`
	NewThisScan   int            `json:"new_this_scan"`
	StaleThisScan int            `json:"stale_this_scan"`
}

// AuditCandidateStats 聚合某任务的候选分布。
//
// newThisScan / staleThisScan 用最新一轮扫描的 id 判定，没有扫描记录时两者都是 0。
// stale 只统计仍处于 open 的候选：已判误报/已修复的本来就该"不再出现"，把它们
// 算进"本轮未复现"会让这个数字失去意义——它要回答的是"有多少待办可能已经不用做了"。
func (d *DB) AuditCandidateStats(taskID int64) (AuditCandidateSummary, error) {
	out := AuditCandidateSummary{BySeverity: map[string]int{}, ByStatus: map[string]int{}}
	var latest sql.NullInt64
	if err := d.QueryRow(`SELECT MAX(id) FROM audit_scans WHERE audit_task_id=$1`, taskID).Scan(&latest); err != nil {
		return out, err
	}
	rows, err := d.Query(`SELECT severity, status, last_scan_id FROM audit_candidates WHERE audit_task_id=$1`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var sev, st string
		var last sql.NullInt64
		if err := rows.Scan(&sev, &st, &last); err != nil {
			return out, err
		}
		out.Total++
		out.BySeverity[sev]++
		out.ByStatus[st]++
		if st == "open" {
			out.Open++
		}
		if latest.Valid {
			if last.Valid && last.Int64 == latest.Int64 {
				out.NewThisScan++
			} else if st == "open" {
				out.StaleThisScan++
			}
		}
	}
	return out, rows.Err()
}

// CreateAuditCandidate 人工新增一条候选（审计员在复核中发现扫描规则未覆盖的问题）。
// fingerprint 缺省时用一个稳定的合成值，避免与扫描写入的同位置候选冲突。
func (d *DB) CreateAuditCandidate(taskID int64, in AuditCandidateInput, status, note string) (*AuditCandidate, error) {
	fp := strings.TrimSpace(in.Fingerprint)
	if fp == "" {
		fp = fmt.Sprintf("manual:%s:%s:%d", in.RuleID, in.File, in.Line)
	}
	sev := strings.TrimSpace(in.Severity)
	switch sev {
	case "critical", "high", "medium", "low", "info":
	default:
		sev = "info"
	}
	if status == "" {
		status = "open"
	}
	switch status {
	case "open", "confirmed", "false_positive", "ignored", "fixed":
	default:
		return nil, fmt.Errorf("非法候选状态 %q", status)
	}
	c, err := scanAuditCandidate(d.QueryRow(`
INSERT INTO audit_candidates
    (audit_task_id, fingerprint, backend, rule_id, title, severity, file, line, symbol, snippet, cwe, status, note, last_seen_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,now())
RETURNING `+auditCandidateCols,
		taskID, fp, in.Backend, in.RuleID, in.Title, sev, in.File, in.Line, in.Symbol, in.Snippet, in.CWE, status, note), 0)
	if err != nil {
		return nil, err
	}
	refreshAuditTaskFindingCount(d, taskID)
	return &c, nil
}

// UpdateAuditCandidate 改候选的可编辑字段。fingerprint 不动（它是去重键）。
func (d *DB) UpdateAuditCandidate(taskID, id int64, in AuditCandidateInput, status, note string) (*AuditCandidate, error) {
	sev := strings.TrimSpace(in.Severity)
	switch sev {
	case "critical", "high", "medium", "low", "info":
	default:
		sev = "info"
	}
	if status == "" {
		status = "open"
	}
	switch status {
	case "open", "confirmed", "false_positive", "ignored", "fixed":
	default:
		return nil, fmt.Errorf("非法候选状态 %q", status)
	}
	c, err := scanAuditCandidate(d.QueryRow(`
UPDATE audit_candidates SET rule_id=$3, title=$4, severity=$5, file=$6, line=$7,
       symbol=$8, snippet=$9, cwe=$10, status=$11, note=$12
WHERE id=$2 AND audit_task_id=$1
RETURNING `+auditCandidateCols,
		taskID, id, in.RuleID, in.Title, sev, in.File, in.Line, in.Symbol, in.Snippet, in.CWE, status, note), 0)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	refreshAuditTaskFindingCount(d, taskID)
	return &c, nil
}

// DeleteAuditCandidate 删除一条候选（误报且不想留痕时用）。返回是否命中。
func (d *DB) DeleteAuditCandidate(taskID, id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM audit_candidates WHERE id=$1 AND audit_task_id=$2`, id, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n > 0 {
		refreshAuditTaskFindingCount(d, taskID)
	}
	return n > 0, err
}

// refreshAuditTaskFindingCount 把任务的 finding_count 重算成 open 候选数，
// 与 FinishAuditScan / SetAuditCandidateStatus 同一口径。
func refreshAuditTaskFindingCount(d *DB, taskID int64) {
	var open int
	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_candidates WHERE audit_task_id=$1 AND status='open'`, taskID).Scan(&open); err == nil {
		_, _ = d.Exec(`UPDATE audit_tasks SET finding_count=$2 WHERE id=$1`, taskID, open)
	}
}

// SetAuditCandidateStatus 改一条候选的处置状态。空 note 表示不改备注。
func (d *DB) SetAuditCandidateStatus(taskID, id int64, status, note string) (*AuditCandidate, error) {
	switch status {
	case "open", "confirmed", "false_positive", "ignored", "fixed":
	default:
		return nil, fmt.Errorf("非法候选状态 %q", status)
	}
	c, err := scanAuditCandidate(d.QueryRow(`
UPDATE audit_candidates SET status=$3,
       note=CASE WHEN $4='' THEN note ELSE $4 END
WHERE id=$2 AND audit_task_id=$1
RETURNING `+auditCandidateCols, taskID, id, status, note), 0)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// finding_count 跟 open 数走，与 FinishAuditScan 同一口径。
	var open int
	if err := d.QueryRow(`SELECT COUNT(*) FROM audit_candidates WHERE audit_task_id=$1 AND status='open'`, taskID).Scan(&open); err == nil {
		_, _ = d.Exec(`UPDATE audit_tasks SET finding_count=$2 WHERE id=$1`, taskID, open)
	}
	return &c, nil
}

// LatestAuditScan 取某任务最近一轮扫描（无记录返回 nil）。
func (d *DB) LatestAuditScan(taskID int64) (*AuditScan, error) {
	s, err := scanAuditScan(d.QueryRow(`
SELECT `+auditScanCols+` FROM audit_scans WHERE audit_task_id=$1 ORDER BY id DESC LIMIT 1`, taskID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ListAuditScans 取某任务的扫描历史（最新在前）。
func (d *DB) ListAuditScans(taskID int64, limit int) ([]AuditScan, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.Query(`
SELECT `+auditScanCols+` FROM audit_scans WHERE audit_task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditScan{}
	for rows.Next() {
		s, err := scanAuditScan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// severityOrder 供调用方稳定排序（导出/报告用）。
var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// SortAuditCandidates 按严重度 + 文件 + 行号稳定排序，导出前用。
func SortAuditCandidates(list []AuditCandidate) {
	sort.SliceStable(list, func(i, j int) bool {
		ri, ok := severityOrder[list[i].Severity]
		if !ok {
			ri = 9
		}
		rj, ok := severityOrder[list[j].Severity]
		if !ok {
			rj = 9
		}
		if ri != rj {
			return ri < rj
		}
		if list[i].File != list[j].File {
			return list[i].File < list[j].File
		}
		return list[i].Line < list[j].Line
	})
}
