package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// ConversationGoal 是"用户一句话大目标"在会话侧的持久状态机。
// 执行真值仍在探索图/任务表；本表只保存会话侧视图、子任务计划与注入游标。
type ConversationGoal struct {
	ID                  int64
	ConversationID      int64
	GoalText            string
	Status              string // active/planning/running/settled/abandoned/blocked
	Plan                []GoalSubtask
	Acceptance          string
	BudgetUSD           float64
	BudgetTokens        int64
	LastInjectedEventID int64
	RequirePlanConfirm  bool
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// GoalSubtask 是目标计划里的一项。TaskID 在 spawn_task 成功后回填（plan 写回）。
// DependsOn 用 plan 内的下标（0-based）表示依赖的前置子任务。
type GoalSubtask struct {
	TaskID      int64  `json:"task_id,omitempty"`
	Index       int    `json:"index"`
	Description string `json:"description"`
	Goal        string `json:"goal"`
	DependsOn   []int  `json:"depends_on,omitempty"`
	Expected    string `json:"expected,omitempty"`
	Status      string `json:"status,omitempty"`
}

// GoalEvent 是一条待回灌/已回灌的任务事件。
type GoalEvent struct {
	ID             int64
	GoalID         int64
	ConversationID int64
	TaskID         int64
	Kind           string
	EventKey       string
	Payload        string
	Injected       bool
	CreatedAt      time.Time
}

const goalCols = `id, conversation_id, goal_text, status, plan, acceptance, budget_usd, budget_tokens, last_injected_event_id, require_plan_confirm, created_at, updated_at`

// CreateConversationGoal 登记一个会话目标。重复登记由上层 goal_open 工具用
// FindConversationGoal 去重后再决定是否调用本函数。
func (d *DB) CreateConversationGoal(convID int64, goalText, acceptance string, budgetUSD float64, budgetTokens int64, requireConfirm bool) (*ConversationGoal, error) {
	row := d.QueryRow(`
INSERT INTO conversation_goals(conversation_id, goal_text, acceptance, budget_usd, budget_tokens, require_plan_confirm)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING `+goalCols, convID, goalText, acceptance, budgetUSD, budgetTokens, requireConfirm)
	return scanGoal(row)
}

// FindConversationGoal 按 conversation_id + goal_text 找最近一条。
func (d *DB) FindConversationGoal(convID int64, goalText string) (*ConversationGoal, error) {
	g, err := scanGoal(d.QueryRow(`SELECT `+goalCols+` FROM conversation_goals
WHERE conversation_id=$1 AND goal_text=$2 ORDER BY id DESC LIMIT 1`, convID, goalText))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return g, err
}

// GetConversationGoal 按主键读取。
func (d *DB) GetConversationGoal(id int64) (*ConversationGoal, error) {
	g, err := scanGoal(d.QueryRow(`SELECT `+goalCols+` FROM conversation_goals WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return g, err
}

// ListActiveGoals 返回仍可推进的目标（供启动恢复 waiter）。
func (d *DB) ListActiveGoals() ([]*ConversationGoal, error) {
	rows, err := d.Query(`SELECT ` + goalCols + ` FROM conversation_goals
WHERE status IN ('active','planning','running','blocked') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ConversationGoal
	for rows.Next() {
		g, err := scanGoal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// UpdateGoalPlan 写回子任务计划并置状态。
func (d *DB) UpdateGoalPlan(id int64, plan []GoalSubtask, status string) error {
	b, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE conversation_goals SET plan=$2, status=$3, updated_at=now() WHERE id=$1`, id, string(b), status)
	return err
}

// UpdateGoalStatus 只改状态。
func (d *DB) UpdateGoalStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE conversation_goals SET status=$2, updated_at=now() WHERE id=$1`, id, status)
	return err
}

// SetGoalSubtaskTaskID 把 plan 中第 idx 项的 task_id 回填（spawn 成功后）。
func (d *DB) SetGoalSubtaskTaskID(id int64, idx int, taskID int64) error {
	g, err := d.GetConversationGoal(id)
	if err != nil || g == nil {
		if err != nil {
			return err
		}
		return fmt.Errorf("goal %d not found", id)
	}
	if idx < 0 || idx >= len(g.Plan) {
		return fmt.Errorf("goal %d subtask idx %d out of range", id, idx)
	}
	g.Plan[idx].TaskID = taskID
	return d.UpdateGoalPlan(id, g.Plan, g.Status)
}

// EnqueueGoalEvent 落一条事件（去重：同 goal_id + event_key 唯一）。返回是否新插入。
func (d *DB) EnqueueGoalEvent(goalID, convID, taskID int64, kind, eventKey, payload string) (bool, error) {
	res, err := d.Exec(`
INSERT INTO goal_events(goal_id, conversation_id, task_id, kind, event_key, payload)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (goal_id, event_key) DO NOTHING`, goalID, convID, nullableInt64(taskID), kind, eventKey, payload)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PendingGoalEvents 取某目标尚未注入的事件（按 id 升序，限量）。
func (d *DB) PendingGoalEvents(goalID int64, limit int) ([]*GoalEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, goal_id, conversation_id, task_id, kind, event_key, payload, injected, created_at
FROM goal_events WHERE goal_id=$1 AND injected=false ORDER BY id LIMIT $2`, goalID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*GoalEvent
	for rows.Next() {
		e := &GoalEvent{}
		var taskID sql.NullInt64
		var injectedAt sql.NullTime
		_ = injectedAt
		if err := rows.Scan(&e.ID, &e.GoalID, &e.ConversationID, &taskID, &e.Kind, &e.EventKey, &e.Payload, &e.Injected, &e.CreatedAt); err != nil {
			return nil, err
		}
		if taskID.Valid {
			e.TaskID = taskID.Int64
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkGoalEventsInjected 把给定事件置为已注入，并推进目标游标到 max(id)。
func (d *DB) MarkGoalEventsInjected(goalID int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE goal_events SET injected=true, injected_at=now() WHERE id=ANY($1::bigint[])`, ids); err != nil {
		return err
	}
	var maxID int64
	for _, id := range ids {
		if id > maxID {
			maxID = id
		}
	}
	if _, err := tx.Exec(`UPDATE conversation_goals SET last_injected_event_id=GREATEST(last_injected_event_id,$2), updated_at=now() WHERE id=$1`, goalID, maxID); err != nil {
		return err
	}
	return tx.Commit()
}

// CountGoalEventsByKind 统计某目标某类事件数（用于自动唤醒的循环防护）。
func (d *DB) CountGoalEventsByKind(goalID int64, kind string) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM goal_events WHERE goal_id=$1 AND kind=$2`, goalID, kind).Scan(&n)
	return n, err
}

// GetTaskByIDempotencyKey 幂等查任务：命中返回 task id（字符串），否则 0。
func (d *DB) GetTaskByIDempotencyKey(key string) (int64, error) {
	if key == "" {
		return 0, nil
	}
	var id int64
	err := d.QueryRow(`SELECT id FROM tasks WHERE idempotency_key=$1`, key).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

func scanGoal(row interface{ Scan(...any) error }) (*ConversationGoal, error) {
	g := &ConversationGoal{}
	var plan []byte
	var confirm bool
	err := row.Scan(&g.ID, &g.ConversationID, &g.GoalText, &g.Status, &plan, &g.Acceptance,
		&g.BudgetUSD, &g.BudgetTokens, &g.LastInjectedEventID, &confirm, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	g.RequirePlanConfirm = confirm
	if len(plan) > 0 {
		_ = json.Unmarshal(plan, &g.Plan)
	}
	return g, nil
}

func nullableInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}
