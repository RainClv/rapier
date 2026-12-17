package db

import (
	"database/sql"
	"errors"
	"time"
)

// 编排 checkpoint（v4 P1）：串行利用链的已完成步骤账本 + 幂等键。
// 与 transcript/resume 互补——后者恢复整个 intent，这里让 worker 跳过链内已完成的步骤。

// IntentCheckpoint 是一条步骤完成记录。
type IntentCheckpoint struct {
	ID        int64
	IntentID  int64
	TaskID    sql.NullInt64
	StepKey   string
	State     string
	ResultRef string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// MarkCheckpoint 标记一个步骤完成/失败/跳过（幂等）。返回是否首次写入。
func (d *DB) MarkCheckpoint(intentID, taskID int64, stepKey, state, resultRef string) (bool, error) {
	if stepKey == "" {
		return false, errors.New("step_key 不能为空")
	}
	if state == "" {
		state = "done"
	}
	var nt sql.NullInt64
	if taskID > 0 {
		nt = sql.NullInt64{Int64: taskID, Valid: true}
	}
	// 先尝试纯插入：RETURNING 有行=首次（幂等键未命中）。
	var id int64
	err := d.QueryRow(`
INSERT INTO intent_checkpoints (intent_id,task_id,step_key,state,result_ref)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (intent_id,step_key) DO NOTHING
RETURNING id`, intentID, nt, stepKey, state, resultRef).Scan(&id)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// 已存在：更新状态（重跑同一步骤时刷新结果）。
	_, err = d.Exec(`UPDATE intent_checkpoints SET state=$3, result_ref=$4, updated_at=now()
WHERE intent_id=$1 AND step_key=$2`, intentID, stepKey, state, resultRef)
	return false, err
}

// IsCheckpointDone 判定某步骤是否已完成（用于 worker 跳过）。
func (d *DB) IsCheckpointDone(intentID int64, stepKey string) bool {
	var state string
	err := d.QueryRow(`SELECT state FROM intent_checkpoints WHERE intent_id=$1 AND step_key=$2`,
		intentID, stepKey).Scan(&state)
	return err == nil && state == "done"
}

// ListCheckpoints 列出一个 intent 的全部 checkpoint（供 worker 提示注入）。
func (d *DB) ListCheckpoints(intentID int64) ([]IntentCheckpoint, error) {
	rows, err := d.Query(`
SELECT id,intent_id,task_id,step_key,state,result_ref,created_at,updated_at
FROM intent_checkpoints WHERE intent_id=$1 ORDER BY id`, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IntentCheckpoint
	for rows.Next() {
		var c IntentCheckpoint
		if err := rows.Scan(&c.ID, &c.IntentID, &c.TaskID, &c.StepKey, &c.State, &c.ResultRef, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
