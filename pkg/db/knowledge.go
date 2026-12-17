package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// P1-2 全局图按来源撤销。
//
// 跨任务继承是「读取时按 task_relations 展开」而不是复制：fact / hint /
// finding / 执行轨迹都属于来源任务的 exploration，后续任务只拿到只读视图。
// 因此撤销一个来源只需在来源任务上置位，读取侧统一过滤；已写入后续任务的
// 内容不受影响，恢复后继承重新出现。
//
// 影响面就是 task_relations 的直接下游：来源的源不再递归展开，所以直接下游
// 即完整受影响的集合。

var ErrTaskNotFound = errors.New("任务不存在或已删除")

// KnowledgeSource is one direct source task this task inherits from.
type KnowledgeSource struct {
	TaskID    int64      `json:"task_id"`
	Desc      string     `json:"description"`
	Status    string     `json:"status"`
	Revoked   bool       `json:"revoked"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// KnowledgeDependent is one direct downstream task that reads this task.
type KnowledgeDependent struct {
	TaskID   int64     `json:"task_id"`
	Desc     string    `json:"description"`
	Status   string    `json:"status"`
	LinkedAt time.Time `json:"linked_at"`
	Revoked  bool      `json:"revoked"` // 下游自身是否也被撤销，仅作提示
}

// TaskKnowledge reports the revocation state of one task plus its direct
// sources and dependents. Both directions are needed by the UI: revoking this
// task cuts what dependents see; sources show why inherited context vanished.
type TaskKnowledge struct {
	TaskID     int64                `json:"task_id"`
	Revoked    bool                 `json:"revoked"`
	RevokedAt  *time.Time           `json:"revoked_at,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	Sources    []KnowledgeSource    `json:"sources"`
	Dependents []KnowledgeDependent `json:"dependents"`
}

// TaskKnowledgeStatus loads the full revocation view for one live task.
func (d *DB) TaskKnowledgeStatus(taskID int64) (*TaskKnowledge, error) {
	out := &TaskKnowledge{TaskID: taskID, Sources: []KnowledgeSource{}, Dependents: []KnowledgeDependent{}}
	var revokedAt sql.NullTime
	err := d.QueryRow(`
SELECT knowledge_revoked_at, COALESCE(knowledge_revoke_reason,'')
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&revokedAt, &out.Reason)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTaskNotFound
		}
		return nil, err
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		out.Revoked = true
		out.RevokedAt = &t
	}

	rows, err := d.Query(`
SELECT t.id, t.description, t.status, t.knowledge_revoked_at, COALESCE(t.knowledge_revoke_reason,'')
FROM task_relations r
JOIN tasks t ON t.id=r.source_task_id AND t.deleted_at IS NULL
WHERE r.task_id=$1
ORDER BY r.created_at, t.id`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var src KnowledgeSource
		var srcRevoked sql.NullTime
		if err := rows.Scan(&src.TaskID, &src.Desc, &src.Status, &srcRevoked, &src.Reason); err != nil {
			rows.Close()
			return nil, err
		}
		if srcRevoked.Valid {
			t := srcRevoked.Time
			src.Revoked = true
			src.RevokedAt = &t
		}
		out.Sources = append(out.Sources, src)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = d.Query(`
SELECT t.id, t.description, t.status, r.created_at, t.knowledge_revoked_at
FROM task_relations r
JOIN tasks t ON t.id=r.task_id AND t.deleted_at IS NULL
WHERE r.source_task_id=$1
ORDER BY r.created_at, t.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var dep KnowledgeDependent
		var depRevoked sql.NullTime
		if err := rows.Scan(&dep.TaskID, &dep.Desc, &dep.Status, &dep.LinkedAt, &depRevoked); err != nil {
			return nil, err
		}
		dep.Revoked = depRevoked.Valid
		out.Dependents = append(out.Dependents, dep)
	}
	return out, rows.Err()
}

// RevokeTaskKnowledge marks a task as an untrusted knowledge source. Reads that
// expand task_relations skip it immediately; the relations themselves are kept
// so Restore can bring the inheritance back without relinking tasks.
func (d *DB) RevokeTaskKnowledge(taskID int64, reason string) error {
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	res, err := d.Exec(`
UPDATE tasks
SET knowledge_revoked_at=COALESCE(knowledge_revoked_at, now()),
    knowledge_revoke_reason=CASE WHEN $2='' THEN knowledge_revoke_reason ELSE $2 END
WHERE id=$1 AND deleted_at IS NULL`, taskID, reason)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrTaskNotFound
	}
	return nil
}

// RestoreTaskKnowledge lifts the revocation flag. Already-derived downstream
// content is not rewritten; only future inheritance reads change.
func (d *DB) RestoreTaskKnowledge(taskID int64) error {
	res, err := d.Exec(`
UPDATE tasks SET knowledge_revoked_at=NULL, knowledge_revoke_reason=''
WHERE id=$1 AND deleted_at IS NULL`, taskID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrTaskNotFound
	}
	return nil
}

// KnowledgeRevoked is the read-side guard used by access checks that do not go
// through DirectSourceStores (e.g. finding detail by id).
func (d *DB) KnowledgeRevoked(taskID int64) (bool, error) {
	var revoked sql.NullTime
	err := d.QueryRow(`SELECT knowledge_revoked_at FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&revoked)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrTaskNotFound
		}
		return false, err
	}
	return revoked.Valid, nil
}
