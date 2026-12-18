package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 审计报告账本。报告是代码审计工作台的交付物：可从候选确定性编排，
// 也可人工撰写/编辑。与渗透 findings.report 独立——那边是漏洞附属正文，
// 这边是跨候选、可多次生成的独立对象，需要完整 CRUD。

var (
	ErrAuditReportNotFound = errors.New("audit report not found")
	ErrAuditReportInvalid  = errors.New("invalid audit report")
)

// AuditReport 是一条审计报告。
type AuditReport struct {
	ID           int64     `json:"id"`
	AuditTaskID  int64     `json:"audit_task_id"`
	Title        string    `json:"title"`
	Content      string    `json:"content"`
	Source       string    `json:"source"`
	Status       string    `json:"status"`
	CandidateIDs []int64   `json:"candidate_ids"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const auditReportCols = `id, audit_task_id, title, content, source, status, candidate_ids, created_at, updated_at`

func scanAuditReport(row interface{ Scan(...any) error }) (AuditReport, error) {
	var rep AuditReport
	var idsJSON string
	err := row.Scan(&rep.ID, &rep.AuditTaskID, &rep.Title, &rep.Content, &rep.Source, &rep.Status,
		&idsJSON, &rep.CreatedAt, &rep.UpdatedAt)
	if err != nil {
		return rep, err
	}
	rep.CandidateIDs = []int64{}
	_ = json.Unmarshal([]byte(idsJSON), &rep.CandidateIDs)
	return rep, nil
}

func normalizeAuditReport(title, content, source, status string) (string, string, string, string, error) {
	title = strings.Join(strings.Fields(title), " ")
	content = strings.TrimSpace(content)
	source = strings.TrimSpace(source)
	if source == "" {
		source = "manual"
	}
	if source != "generated" && source != "manual" {
		return "", "", "", "", fmt.Errorf("%w: 非法来源 %q", ErrAuditReportInvalid, source)
	}
	status = strings.TrimSpace(status)
	if status == "" {
		status = "draft"
	}
	if status != "draft" && status != "final" {
		return "", "", "", "", fmt.Errorf("%w: 非法状态 %q", ErrAuditReportInvalid, status)
	}
	return title, content, source, status, nil
}

// CreateAuditReport 新建一份报告。candidateIDs 作为溯源记录写入 jsonb。
func (d *DB) CreateAuditReport(taskID int64, title, content, source, status string, candidateIDs []int64) (*AuditReport, error) {
	title, content, source, status, err := normalizeAuditReport(title, content, source, status)
	if err != nil {
		return nil, err
	}
	if candidateIDs == nil {
		candidateIDs = []int64{}
	}
	idsJSON, _ := json.Marshal(candidateIDs)
	rep, err := scanAuditReport(d.QueryRow(`
INSERT INTO audit_reports(audit_task_id, title, content, source, status, candidate_ids)
VALUES ($1,$2,$3,$4,$5,$6::jsonb)
RETURNING `+auditReportCols, taskID, title, content, source, status, string(idsJSON)))
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// GetAuditReport 按 id 取报告（不带 task 约束，用于跨任务汇总后的单条读取）。
func (d *DB) GetAuditReport(id int64) (*AuditReport, error) {
	rep, err := scanAuditReport(d.QueryRow(`SELECT `+auditReportCols+` FROM audit_reports WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// ListAuditReports 列某任务的报告（最新在前）；taskID<=0 时列全部。
func (d *DB) ListAuditReports(taskID int64) ([]AuditReport, error) {
	q := `SELECT ` + auditReportCols + ` FROM audit_reports`
	args := []any{}
	if taskID > 0 {
		q += ` WHERE audit_task_id=$1`
		args = append(args, taskID)
	}
	q += ` ORDER BY updated_at DESC, id DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditReport{}
	for rows.Next() {
		rep, err := scanAuditReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// UpdateAuditReport 改报告的标题/正文/来源/状态。source 通常不变（生成 vs 人工
// 是出身），但人工改写生成报告后会把 source 标成 manual，所以这里允许改。
func (d *DB) UpdateAuditReport(id, taskID int64, title, content, source, status string) (*AuditReport, error) {
	title, content, source, status, err := normalizeAuditReport(title, content, source, status)
	if err != nil {
		return nil, err
	}
	rep, err := scanAuditReport(d.QueryRow(`
UPDATE audit_reports SET title=$2, content=$3, source=$4, status=$5
WHERE id=$1 AND audit_task_id=$6
RETURNING `+auditReportCols, id, title, content, source, status, taskID))
	if err == sql.ErrNoRows {
		return nil, ErrAuditReportNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// DeleteAuditReport 删除一份报告，返回是否命中。
func (d *DB) DeleteAuditReport(id, taskID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM audit_reports WHERE id=$1 AND audit_task_id=$2`, id, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// BuildAuditReportContent 从一批候选确定性编排 Markdown 报告正文。
// 不经模型：候选已有规则/位置/严重度/片段，确定性编排足以交付，且可重复生成。
func BuildAuditReportContent(taskName, sourcePath string, candidates []AuditCandidate) string {
	ordered := append([]AuditCandidate(nil), candidates...)
	SortAuditCandidates(ordered)

	var b strings.Builder
	b.WriteString("# 代码审计报告")
	if taskName != "" {
		b.WriteString("：")
		b.WriteString(taskName)
	}
	b.WriteString("\n\n")

	// 概览：总数 + 各严重度分布。
	bySev := map[string]int{}
	for _, c := range ordered {
		bySev[c.Severity]++
	}
	fmt.Fprintf(&b, "- 审计范围：`%s`\n", sourcePath)
	fmt.Fprintf(&b, "- 候选总数：%d\n", len(ordered))
	sevOrder := []string{"critical", "high", "medium", "low", "info"}
	sevLabel := map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "提示"}
	parts := []string{}
	for _, sev := range sevOrder {
		if n := bySev[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", sevLabel[sev], n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("- 严重度分布：" + strings.Join(parts, "、") + "\n")
	}
	b.WriteString("\n> 本报告由静态扫描候选确定性编排，命中不等于漏洞，需人工复核定性。\n\n")

	if len(ordered) == 0 {
		b.WriteString("本次扫描没有候选命中。\n")
		return b.String()
	}

	// 明细：逐条列出位置、规则、严重度、CWE、代码片段与判定备注。
	for i, c := range ordered {
		fmt.Fprintf(&b, "## %d. %s\n\n", i+1, fallback(c.Title, c.RuleID))
		fmt.Fprintf(&b, "- 严重度：%s\n", sevLabel[c.Severity])
		fmt.Fprintf(&b, "- 位置：`%s:%d`", c.File, c.Line)
		if c.Symbol != "" {
			fmt.Fprintf(&b, "（符号 `%s`）", c.Symbol)
		}
		b.WriteString("\n")
		if c.RuleID != "" {
			fmt.Fprintf(&b, "- 规则：`%s`\n", c.RuleID)
		}
		if c.CWE != "" {
			fmt.Fprintf(&b, "- CWE：%s\n", c.CWE)
		}
		if c.Note != "" {
			fmt.Fprintf(&b, "- 判定备注：%s\n", c.Note)
		}
		if c.Snippet != "" {
			b.WriteString("\n```\n")
			b.WriteString(c.Snippet)
			b.WriteString("\n```\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func fallback(a, b string) string {
	if s := strings.TrimSpace(a); s != "" {
		return s
	}
	return b
}

// GenerateAuditReportFromTask 读取任务的全部候选，编排并落一份 generated 报告。
// candidateIDs 记录纳入的候选，便于溯源。
func (d *DB) GenerateAuditReportFromTask(taskID int64, title string, statuses []string) (*AuditReport, error) {
	task, err := d.GetAuditTask(taskID)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, ErrAuditTaskNotFound
	}
	candidates, err := d.ListAuditCandidates(taskID, "", "", "", 2000)
	if err != nil {
		return nil, err
	}
	// 只纳入指定状态的候选；空 statuses 表示全部。
	want := map[string]bool{}
	for _, s := range statuses {
		want[s] = true
	}
	if len(want) > 0 {
		filtered := candidates[:0]
		for _, c := range candidates {
			if want[c.Status] {
				filtered = append(filtered, c)
			}
		}
		candidates = filtered
	}
	ids := make([]int64, 0, len(candidates))
	for _, c := range candidates {
		ids = append(ids, c.ID)
	}
	content := BuildAuditReportContent(task.Name, task.SourcePath, candidates)
	if strings.TrimSpace(title) == "" {
		title = task.Name + " · 代码审计报告"
	}
	return d.CreateAuditReport(taskID, title, content, "generated", "draft", ids)
}

// AuditReportStats 报告数量按状态/source 的汇总（报告页头部用）。
type AuditReportStats struct {
	Total     int `json:"total"`
	Draft     int `json:"draft"`
	Final     int `json:"final"`
	Generated int `json:"generated"`
	Manual    int `json:"manual"`
}

// ListAuditReportsWithTask 跨任务列全部报告，附带任务名（报告管理页用）。
type AuditReportWithTask struct {
	AuditReport
	TaskName string `json:"task_name"`
}

// ListAllAuditReports 跨任务列报告并回填任务名；任务被删的报告因级联已不存在，
// 这里用 LEFT JOIN 兜底，万一有孤儿也不至于整页查不出。
func (d *DB) ListAllAuditReports() ([]AuditReportWithTask, error) {
	rows, err := d.Query(`
SELECT r.id, r.audit_task_id, r.title, r.content, r.source, r.status, r.candidate_ids,
       r.created_at, r.updated_at, COALESCE(t.name,'')
FROM audit_reports r LEFT JOIN audit_tasks t ON t.id=r.audit_task_id
ORDER BY r.updated_at DESC, r.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditReportWithTask{}
	for rows.Next() {
		var rep AuditReportWithTask
		var idsJSON string
		if err := rows.Scan(&rep.ID, &rep.AuditTaskID, &rep.Title, &rep.Content, &rep.Source, &rep.Status,
			&idsJSON, &rep.CreatedAt, &rep.UpdatedAt, &rep.TaskName); err != nil {
			return nil, err
		}
		rep.CandidateIDs = []int64{}
		_ = json.Unmarshal([]byte(idsJSON), &rep.CandidateIDs)
		out = append(out, rep)
	}
	return out, rows.Err()
}
