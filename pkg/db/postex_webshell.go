package db

import (
	"database/sql"
	"errors"
	"time"
)

// Webshell 登记簿的读写入口（schema §P2）。
//
// 纪律：只登记命令执行入口的 URL/路径/类型/口令引用与状态，不存可执行载荷、
// 不代为发包。password_ref 是口令引用或备注，不是凭据本身——真实口令由操作者
// 自己保管。来源 intent 只做血缘，撤销继承的口径与 postex 四表一致（List 时过滤）。

// PostexWebshell 是一个登记的命令执行入口。
type PostexWebshell struct {
	ID             int64
	TaskID         int64
	SourceIntentID sql.NullInt64
	URL            string
	Path           string
	ShellType      string // eval / system / unknown
	PasswordRef    string // 口令引用或备注，不存真实凭据
	State          string // active / dead / cleaned / unknown
	Note           string
	LastVerifiedAt sql.NullTime
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// CreatePostexWebshell 登记一个 webshell。url 必填；重复 url（同任务）走 On Conflict 幂等。
func (d *DB) CreatePostexWebshell(taskID int64, sourceIntentID sql.NullInt64, url, path, shellType, passwordRef, state, note string) (*PostexWebshell, error) {
	if shellType == "" {
		shellType = "unknown"
	}
	if state == "" {
		state = "active"
	}
	var w PostexWebshell
	err := d.QueryRow(`
INSERT INTO postex_webshells(task_id,source_intent_id,url,path,shell_type,password_ref,state,note)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT DO NOTHING
RETURNING id,task_id,source_intent_id,url,path,shell_type,password_ref,state,note,last_verified_at,created_at,updated_at`,
		taskID, sourceIntentID, url, path, shellType, passwordRef, state, note,
	).Scan(&w.ID, &w.TaskID, &w.SourceIntentID, &w.URL, &w.Path, &w.ShellType, &w.PasswordRef,
		&w.State, &w.Note, &w.LastVerifiedAt, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		// 同 url 已存在（无唯一约束时 ON CONFLICT DO NOTHING 不会触发，这里按 url 回查）
		return d.findPostexWebshellByURL(taskID, url)
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func (d *DB) findPostexWebshellByURL(taskID int64, url string) (*PostexWebshell, error) {
	var w PostexWebshell
	err := d.QueryRow(`SELECT id,task_id,source_intent_id,url,path,shell_type,password_ref,state,note,last_verified_at,created_at,updated_at
FROM postex_webshells WHERE task_id=$1 AND url=$2 LIMIT 1`, taskID, url).Scan(
		&w.ID, &w.TaskID, &w.SourceIntentID, &w.URL, &w.Path, &w.ShellType, &w.PasswordRef,
		&w.State, &w.Note, &w.LastVerifiedAt, &w.CreatedAt, &w.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// ListPostexWebshells 返回任务的 webshell 登记簿。includeRevoked 语义对齐其他 postex
// List：true 时包含来源任务已撤销 knowledge 的写入（本表无 revoked_at，仅用于接口一致）。
func (d *DB) ListPostexWebshells(taskID int64, includeRevoked bool) ([]PostexWebshell, error) {
	q := `SELECT w.id,w.task_id,w.source_intent_id,w.url,w.path,w.shell_type,w.password_ref,w.state,w.note,w.last_verified_at,w.created_at,w.updated_at
FROM postex_webshells w`
	args := []any{taskID}
	if !includeRevoked {
		q += ` JOIN tasks t ON t.id=w.task_id AND t.knowledge_revoked_at IS NULL`
	}
	q += ` WHERE w.task_id=$1 ORDER BY w.created_at DESC, w.id DESC`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexWebshell
	for rows.Next() {
		var w PostexWebshell
		if err := rows.Scan(&w.ID, &w.TaskID, &w.SourceIntentID, &w.URL, &w.Path, &w.ShellType, &w.PasswordRef,
			&w.State, &w.Note, &w.LastVerifiedAt, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// UpdatePostexWebshellState 改状态（active/dead/cleaned/unknown）。last_verified_at 在标 active 时回填。
func (d *DB) UpdatePostexWebshellState(id int64, state string, verifiedNow bool) error {
	_, err := d.Exec(`UPDATE postex_webshells SET state=$2,
  last_verified_at=CASE WHEN $3 THEN now() ELSE last_verified_at END WHERE id=$1`, id, state, verifiedNow)
	return err
}

// UpdatePostexWebshell 更新可编辑字段（URL/路径/类型/口令引用/备注）。
func (d *DB) UpdatePostexWebshell(id int64, url, path, shellType, passwordRef, note string) error {
	_, err := d.Exec(`UPDATE postex_webshells SET url=$2,path=$3,shell_type=$4,password_ref=$5,note=$6 WHERE id=$1`,
		id, url, path, shellType, passwordRef, note)
	return err
}

// DeletePostexWebshell 删除一条登记（只删平台账本，不在目标机删文件）。
func (d *DB) DeletePostexWebshell(id int64) error {
	_, err := d.Exec(`DELETE FROM postex_webshells WHERE id=$1`, id)
	return err
}
