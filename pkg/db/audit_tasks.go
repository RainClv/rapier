package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// 审计任务：代码审计工作台的一等对象。
// 与渗透的 tasks 完全独立——没有目标/资产/意图编排，只有"说明 + 源码路径 + 一个审计会话"。

const (
	MaxAuditTaskNameRunes = 120
	MaxAuditTaskDescRunes = 4000
	MaxAuditTaskPathRunes = 1024
)

var (
	ErrAuditTaskInvalid  = errors.New("invalid audit task")
	ErrAuditTaskNotFound = errors.New("audit task not found")
)

type AuditTask struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	SourcePath     string     `json:"source_path"`
	Backend        string     `json:"backend"`
	// ExcludeDirs 是逗号分隔的排除目录（相对源码根）。空 = 不排除。
	ExcludeDirs    string     `json:"exclude_dirs"`
	Status         string     `json:"status"`
	ConversationID *int64     `json:"conversation_id,omitempty"`
	FindingCount   int        `json:"finding_count"`
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const auditTaskCols = `id, name, description, source_path, backend, status,
       conversation_id, finding_count, last_run_at, created_at, updated_at, exclude_dirs`

func scanAuditTask(row interface{ Scan(...any) error }) (AuditTask, error) {
	var t AuditTask
	err := row.Scan(&t.ID, &t.Name, &t.Description, &t.SourcePath, &t.Backend, &t.Status,
		&t.ConversationID, &t.FindingCount, &t.LastRunAt, &t.CreatedAt, &t.UpdatedAt, &t.ExcludeDirs)
	return t, err
}

// NormalizeExcludeDirs 把用户输入的排除列表收敛成规范的逗号分隔串：
// 去空白、去空项、去首尾斜杠、去重、保持输入顺序。"./" 与 "." 表示根目录，
// 排除根等于什么都不扫，直接丢弃。
func NormalizeExcludeDirs(raw string) string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		p := strings.Trim(strings.ReplaceAll(strings.TrimSpace(part), "\\", "/"), "/")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") {
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return strings.Join(out, ",")
}

// ExcludeList 把存储形态拆回切片。
func (t *AuditTask) ExcludeList() []string {
	if t == nil {
		return nil
	}
	return strings.FieldsFunc(t.ExcludeDirs, func(r rune) bool { return r == ',' || r == ' ' })
}

func normalizeAuditTaskInput(name, description, sourcePath, backend string) (string, string, string, string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return "", "", "", "", fmt.Errorf("%w: 任务名称必填", ErrAuditTaskInvalid)
	}
	if utf8.RuneCountInString(name) > MaxAuditTaskNameRunes {
		return "", "", "", "", fmt.Errorf("%w: 任务名称超过 %d 字", ErrAuditTaskInvalid, MaxAuditTaskNameRunes)
	}
	description = strings.TrimSpace(description)
	if utf8.RuneCountInString(description) > MaxAuditTaskDescRunes {
		return "", "", "", "", fmt.Errorf("%w: 审计说明超过 %d 字", ErrAuditTaskInvalid, MaxAuditTaskDescRunes)
	}
	sourcePath = strings.TrimSpace(sourcePath)
	if sourcePath == "" {
		return "", "", "", "", fmt.Errorf("%w: 源码路径必填", ErrAuditTaskInvalid)
	}
	if utf8.RuneCountInString(sourcePath) > MaxAuditTaskPathRunes {
		return "", "", "", "", fmt.Errorf("%w: 源码路径过长", ErrAuditTaskInvalid)
	}
	if backend != "semgrep" {
		backend = "builtin"
	}
	return name, description, sourcePath, backend, nil
}

func (d *DB) CreateAuditTask(name, description, sourcePath, backend string) (*AuditTask, error) {
	return d.CreateAuditTaskWithExclude(name, description, sourcePath, backend, "")
}

// CreateAuditTaskWithExclude 建任务并带上排除目录。
func (d *DB) CreateAuditTaskWithExclude(name, description, sourcePath, backend, excludeDirs string) (*AuditTask, error) {
	name, description, sourcePath, backend, err := normalizeAuditTaskInput(name, description, sourcePath, backend)
	if err != nil {
		return nil, err
	}
	task, err := scanAuditTask(d.QueryRow(`
INSERT INTO audit_tasks(name, description, source_path, backend, exclude_dirs)
VALUES ($1,$2,$3,$4,$5)
RETURNING `+auditTaskCols, name, description, sourcePath, backend, NormalizeExcludeDirs(excludeDirs)))
	if err != nil {
		return nil, err
	}
	return &task, nil
}

func (d *DB) ListAuditTasks() ([]*AuditTask, error) {
	rows, err := d.Query(`SELECT ` + auditTaskCols + ` FROM audit_tasks ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := []*AuditTask{}
	for rows.Next() {
		t, err := scanAuditTask(rows)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, &t)
	}
	return tasks, rows.Err()
}

func (d *DB) GetAuditTask(id int64) (*AuditTask, error) {
	t, err := scanAuditTask(d.QueryRow(`SELECT `+auditTaskCols+` FROM audit_tasks WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// GetAuditTaskByConversation 反查会话绑定的审计任务；扫描工具用它取本次的源码范围。
func (d *DB) GetAuditTaskByConversation(conversationID int64) (*AuditTask, error) {
	t, err := scanAuditTask(d.QueryRow(
		`SELECT `+auditTaskCols+` FROM audit_tasks WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1`, conversationID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *DB) UpdateAuditTask(id int64, name, description, sourcePath, backend string) (*AuditTask, error) {
	return d.UpdateAuditTaskWithExclude(id, name, description, sourcePath, backend, "")
}

// UpdateAuditTaskWithExclude 更新任务，含排除目录。
func (d *DB) UpdateAuditTaskWithExclude(id int64, name, description, sourcePath, backend, excludeDirs string) (*AuditTask, error) {
	name, description, sourcePath, backend, err := normalizeAuditTaskInput(name, description, sourcePath, backend)
	if err != nil {
		return nil, err
	}
	t, err := scanAuditTask(d.QueryRow(`
UPDATE audit_tasks SET name=$2, description=$3, source_path=$4, backend=$5, exclude_dirs=$6
WHERE id=$1
RETURNING `+auditTaskCols, id, name, description, sourcePath, backend, NormalizeExcludeDirs(excludeDirs)))
	if err == sql.ErrNoRows {
		return nil, ErrAuditTaskNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// SetAuditTaskConversation 把任务绑到一个审计会话上（一个任务一个会话）。
func (d *DB) SetAuditTaskConversation(id, conversationID int64) (*AuditTask, error) {
	t, err := scanAuditTask(d.QueryRow(`
UPDATE audit_tasks SET conversation_id=$2 WHERE id=$1
RETURNING `+auditTaskCols, id, conversationID))
	if err == sql.ErrNoRows {
		return nil, ErrAuditTaskNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *DB) SetAuditTaskStatus(id int64, status string) error {
	switch status {
	case "draft", "running", "done", "failed":
	default:
		return fmt.Errorf("%w: 非法状态 %q", ErrAuditTaskInvalid, status)
	}
	_, err := d.Exec(`UPDATE audit_tasks SET status=$2, last_run_at=CASE WHEN $2='running' THEN now() ELSE last_run_at END WHERE id=$1`, id, status)
	return err
}

func (d *DB) DeleteAuditTask(id int64) (bool, error) {
	result, err := d.Exec(`DELETE FROM audit_tasks WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}
