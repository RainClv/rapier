package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// C2 账本的读写入口（对应 schema.sql §Q）。
// 纪律：
//   - listener 主密钥以 hex 存 settings（key_ref 指向键名），不进 c2_listeners 表；
//   - beacon token 只存 SHA-256，明文只在注册响应里回一次；
//   - task 状态机 pending→sent→done/failed/cancelled；
//   - result 与 postex 工件挂接（postex_artifact_id），结果自动收证。

// C2Listener 是监听端点。
type C2Listener struct {
	ID        int64
	TaskID    sql.NullInt64
	Name      string
	BindAddr  string
	Profile   string
	KeyRef    string
	Enabled   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// C2Beacon 是一次 implant 注册（token 不在此结构体中，防误回显）。
type C2Beacon struct {
	ID              int64
	BeaconID        string
	ListenerID      int64
	TaskID          sql.NullInt64
	TokenHash       string
	Hostname        string
	Username        string
	Privilege       string
	OS              string
	Arch            string
	PID             int
	ExternalIP      string
	Tags            string
	State           string
	LastSeq         int64
	LastCheckin     sql.NullTime
	NextSleepMs     int
	PostexSessionID sql.NullInt64
	// 审批留痕（参考 Pojun 的注册即 pending 纪律）：谁在何时批/拒、拒绝原因。
	ApprovedBy   string
	ApprovedAt   sql.NullTime
	RejectReason string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// C2Task 是下发的命令。
type C2Task struct {
	ID             int64
	BeaconID       string
	TaskID         sql.NullInt64
	Cmd            string
	Shell          string
	TimeoutSec     int
	State          string
	SourceIntentID sql.NullInt64
	IssuedAt       sql.NullTime
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// C2Result 是回传结果。Output 不入此结构（落盘 body_file），只留哈希。
type C2Result struct {
	ID               int64
	C2TaskID         int64
	BeaconID         string
	ExitCode         int
	OutputSHA256     string
	OutputSize       int
	BodyFile         string
	DurationMs       int64
	HashVerified     bool
	PostexArtifactID sql.NullInt64
	CreatedAt        time.Time
}

// NewC2MasterKey 生成 32 字节随机主密钥（hex 编码，64 字符）。
func NewC2MasterKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CreateC2Listener 创建 listener，并生成主密钥存 settings。
// 返回 listener 与明文主密钥 hex（仅在创建时回一次，供 implant 生成用）。
func (d *DB) CreateC2Listener(taskID sql.NullInt64, name, bindAddr, profile string) (*C2Listener, string, error) {
	master, err := NewC2MasterKey()
	if err != nil {
		return nil, "", err
	}
	var l C2Listener
	tx, err := d.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRow(`
INSERT INTO c2_listeners (task_id, name, bind_addr, profile, key_ref)
VALUES ($1,$2,$3,$4,$5)
RETURNING id, task_id, name, bind_addr, profile, key_ref, enabled, created_at, updated_at`,
		taskID, name, bindAddr, profile, "", /* key_ref 待 id 确定后更新 */
	).Scan(&l.ID, &l.TaskID, &l.Name, &l.BindAddr, &l.Profile, &l.KeyRef, &l.Enabled, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, "", err
	}
	keyRef := fmt.Sprintf("c2.key.%d", l.ID)
	if _, err := tx.Exec(`UPDATE c2_listeners SET key_ref=$2 WHERE id=$1`, l.ID, keyRef); err != nil {
		return nil, "", err
	}
	if _, err := tx.Exec(`
INSERT INTO settings(key,value) VALUES ($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, keyRef, master); err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	l.KeyRef = keyRef
	return &l, master, nil
}

// ListenerMasterKey 读 listener 主密钥（hex）。
func (d *DB) ListenerMasterKey(listenerID int64) (string, error) {
	var keyRef string
	if err := d.QueryRow(`SELECT key_ref FROM c2_listeners WHERE id=$1`, listenerID).Scan(&keyRef); err != nil {
		return "", err
	}
	v, ok, err := d.GetSetting(keyRef)
	if err != nil || !ok {
		return "", fmt.Errorf("listener %d master key not found: %v", listenerID, err)
	}
	return v, nil
}

func (d *DB) GetC2Listener(id int64) (*C2Listener, error) {
	var l C2Listener
	err := d.QueryRow(`
SELECT id, task_id, name, bind_addr, profile, key_ref, enabled, created_at, updated_at
FROM c2_listeners WHERE id=$1`, id,
	).Scan(&l.ID, &l.TaskID, &l.Name, &l.BindAddr, &l.Profile, &l.KeyRef, &l.Enabled, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &l, err
}

// DeleteC2Listener 删除监听器及其全部关联数据。
//
// c2_beacons → c2_tasks / c2_results 是 ON DELETE CASCADE，会随 listener 一起清掉；
// 但 listener 的主密钥落在 settings 表的 c2.key.<id>（不在外键级联里），必须显式删除，
// 否则会留下再也无人引用的密钥——密钥留着没有价值，只增加攻击面。
//
// 返回被删除的 beacon 数，供 API 回显「一并删除了多少会话」。
func (d *DB) DeleteC2Listener(id int64) (beaconCount int64, err error) {
	var keyRef string
	err = d.QueryRow(`SELECT key_ref FROM c2_listeners WHERE id=$1`, id).Scan(&keyRef)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil // 幂等：已不存在视为成功
	}
	if err != nil {
		return 0, err
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRow(`SELECT count(*) FROM c2_beacons WHERE listener_id=$1`, id).Scan(&beaconCount); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM c2_listeners WHERE id=$1`, id); err != nil {
		return 0, err
	}
	// 主密钥在 settings（配对码是 listener 表自身的列，随行删除，无需单独清）。
	if keyRef != "" {
		if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, keyRef); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return beaconCount, nil
}

func (d *DB) ListC2Listeners() ([]C2Listener, error) {
	rows, err := d.Query(`
SELECT id, task_id, name, bind_addr, profile, key_ref, enabled, created_at, updated_at
FROM c2_listeners ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []C2Listener
	for rows.Next() {
		var l C2Listener
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Name, &l.BindAddr, &l.Profile, &l.KeyRef, &l.Enabled, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetC2ListenerByBeaconID 由 beacon_id 反查其 listener（处理 checkin 用）。
func (d *DB) GetC2ListenerByBeaconID(beaconID string) (*C2Listener, error) {
	var l C2Listener
	err := d.QueryRow(`
SELECT l.id, l.task_id, l.name, l.bind_addr, l.profile, l.key_ref, l.enabled, l.created_at, l.updated_at
FROM c2_listeners l JOIN c2_beacons b ON b.listener_id=l.id
WHERE b.beacon_id=$1`, beaconID,
	).Scan(&l.ID, &l.TaskID, &l.Name, &l.BindAddr, &l.Profile, &l.KeyRef, &l.Enabled, &l.CreatedAt, &l.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &l, err
}

// CreateC2Beacon 注册 beacon。tokenHash 由调用方算 sha256(token)。
//
// 审批纪律（参考 Pojun）：**新注册一律落 pending**，人工批准才 active。
// 重连时按已有审批痕迹决定去向，绝不无条件刷回 active——否则一个被拒绝的
// 载荷只要重连一次就能绕过审批重新上线：
//   - rejected / killed 是终态，保持原状（载荷必须重新投递并重新审批）；
//   - 已审批过（approved_at 非空）→ active，重连照常工作；
//   - 其余（pending）→ 保持 pending。
//
// last_seq 保留以防重放。
func (d *DB) CreateC2Beacon(beaconID string, listenerID int64, taskID sql.NullInt64, tokenHash string, hostname, username, privilege, os, arch string, pid int, externalIP, tags string) (*C2Beacon, error) {
	var b C2Beacon
	err := d.QueryRow(`
INSERT INTO c2_beacons (beacon_id, listener_id, task_id, token_hash, hostname, username, privilege, os, arch, pid, external_ip, tags, state, last_checkin)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending',now())
ON CONFLICT (beacon_id) DO UPDATE SET
  token_hash=EXCLUDED.token_hash, hostname=EXCLUDED.hostname, username=EXCLUDED.username,
  privilege=EXCLUDED.privilege, os=EXCLUDED.os, arch=EXCLUDED.arch, pid=EXCLUDED.pid,
  external_ip=EXCLUDED.external_ip, tags=EXCLUDED.tags, last_checkin=now(),
  state=CASE
    WHEN c2_beacons.state IN ('rejected','killed') THEN c2_beacons.state
    WHEN c2_beacons.approved_at IS NOT NULL THEN 'active'
    ELSE 'pending'
  END
RETURNING id, beacon_id, listener_id, task_id, token_hash, hostname, username, privilege, os, arch, pid, external_ip, tags,
          state, last_seq, last_checkin, next_sleep_ms, postex_session_id, approved_by, approved_at, reject_reason, created_at, updated_at`,
		beaconID, listenerID, taskID, tokenHash, hostname, username, privilege, os, arch, pid, externalIP, tags,
	).Scan(&b.ID, &b.BeaconID, &b.ListenerID, &b.TaskID, &b.TokenHash, &b.Hostname, &b.Username, &b.Privilege,
		&b.OS, &b.Arch, &b.PID, &b.ExternalIP, &b.Tags, &b.State, &b.LastSeq, &b.LastCheckin, &b.NextSleepMs,
		&b.PostexSessionID, &b.ApprovedBy, &b.ApprovedAt, &b.RejectReason, &b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func (d *DB) GetC2Beacon(beaconID string) (*C2Beacon, error) {
	var b C2Beacon
	err := d.QueryRow(`
SELECT id, beacon_id, listener_id, task_id, token_hash, hostname, username, privilege, os, arch, pid, external_ip, tags,
       state, last_seq, last_checkin, next_sleep_ms, postex_session_id, approved_by, approved_at, reject_reason, created_at, updated_at
FROM c2_beacons WHERE beacon_id=$1`, beaconID,
	).Scan(&b.ID, &b.BeaconID, &b.ListenerID, &b.TaskID, &b.TokenHash, &b.Hostname, &b.Username, &b.Privilege,
		&b.OS, &b.Arch, &b.PID, &b.ExternalIP, &b.Tags, &b.State, &b.LastSeq, &b.LastCheckin, &b.NextSleepMs,
		&b.PostexSessionID, &b.ApprovedBy, &b.ApprovedAt, &b.RejectReason, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &b, err
}

func (d *DB) ListC2Beacons(taskID sql.NullInt64) ([]C2Beacon, error) {
	q := `
SELECT id, beacon_id, listener_id, task_id, token_hash, hostname, username, privilege, os, arch, pid, external_ip, tags,
       state, last_seq, last_checkin, next_sleep_ms, postex_session_id, approved_by, approved_at, reject_reason, created_at, updated_at
FROM c2_beacons`
	var args []any
	if taskID.Valid {
		q += ` WHERE task_id=$1`
		args = append(args, taskID.Int64)
	}
	q += ` ORDER BY id`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []C2Beacon
	for rows.Next() {
		var b C2Beacon
		if err := rows.Scan(&b.ID, &b.BeaconID, &b.ListenerID, &b.TaskID, &b.TokenHash, &b.Hostname, &b.Username,
			&b.Privilege, &b.OS, &b.Arch, &b.PID, &b.ExternalIP, &b.Tags, &b.State, &b.LastSeq, &b.LastCheckin,
			&b.NextSleepMs, &b.PostexSessionID, &b.ApprovedBy, &b.ApprovedAt, &b.RejectReason,
			&b.CreatedAt, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// TouchC2Beacon 心跳：更新 last_checkin、last_seq、next_sleep_ms，并把 sent 的任务标为不可重复下发。
//
// state 的处理是审批机制的成败点：
//   - pending 必须保持 pending —— 待审批的会话还在心跳是正常的（载荷在轮询），
//     绝不能因为一次心跳就把它自动放行为 active，否则人工审批形同虚设；
//   - dead 可以在心跳后复活（网络恢复）；
//   - rejected 是终态，不再接受心跳（token 也已被换掉，正常走不到这里）；
//   - killed 不再接受心跳。
//
// 所以只在 state='dead' 时改回 active，其余状态原样保留。
func (d *DB) TouchC2Beacon(beaconID string, seq int64, nextSleepMs int) error {
	_, err := d.Exec(`
UPDATE c2_beacons
SET last_checkin=now(), last_seq=$2, next_sleep_ms=$3,
    state=CASE WHEN state='dead' THEN 'active' ELSE state END
WHERE beacon_id=$1 AND state NOT IN ('killed','rejected')`, beaconID, seq, nextSleepMs)
	return err
}

// SetC2BeaconState 无条件改状态（内部用：心跳超时标 dead、人工 Kill）。
func (d *DB) SetC2BeaconState(beaconID, state string) error {
	_, err := d.Exec(`UPDATE c2_beacons SET state=$2 WHERE beacon_id=$1`, beaconID, state)
	return err
}

// ErrC2BeaconNotPending 表示该会话不处于待审批状态（已批过或已拒绝）。
// 审批接口据此回 409 而不是 500——这是业务冲突，不是服务故障。
var ErrC2BeaconNotPending = errors.New("beacon 不在待审批状态")

// ApproveC2Beacon 把 pending 会话放行为 active，并留审批痕迹。
//
// 用 WHERE state='pending' 做条件更新（CAS），避免并发点两次把已拒绝的会话
// 又批回在线——拒绝是终态，不能被一次迟到的审批覆盖。
func (d *DB) ApproveC2Beacon(beaconID, operator string) error {
	res, err := d.Exec(`
UPDATE c2_beacons SET state='active', approved_by=$2, approved_at=now()
WHERE beacon_id=$1 AND state='pending'`, beaconID, operator)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrC2BeaconNotPending
	}
	return nil
}

// RejectC2Beacon 把 pending 会话置为 rejected 终态。
//
// 同时把 token_hash 换成一个不可能匹配的哨兵值：拒绝之后即使有人拿着
// 原来的 token 继续心跳，也过不了 token 校验——拒绝必须是真的拒绝，
// 而不只是 UI 上灰掉一行。
func (d *DB) RejectC2Beacon(beaconID, operator, reason string) error {
	if reason == "" {
		reason = "人工拒绝"
	}
	res, err := d.Exec(`
UPDATE c2_beacons
SET state='rejected', approved_by=$2, approved_at=now(), reject_reason=$3,
    token_hash='rejected:' || encode(gen_random_bytes(16), 'hex')
WHERE beacon_id=$1 AND state='pending'`, beaconID, operator, reason)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrC2BeaconNotPending
	}
	return nil
}

// LinkBeaconPostexSession 把 beacon 挂接到 postex 会话（checkin 自动登记时用）。
func (d *DB) LinkBeaconPostexSession(beaconID string, sessionID int64) error {
	_, err := d.Exec(`UPDATE c2_beacons SET postex_session_id=$2 WHERE beacon_id=$1`, beaconID, sessionID)
	return err
}

// EnqueueC2Task 下发命令（state=pending）。
func (d *DB) EnqueueC2Task(beaconID string, taskID sql.NullInt64, cmd, shell string, timeoutSec int, sourceIntentID sql.NullInt64) (*C2Task, error) {
	if timeoutSec <= 0 {
		timeoutSec = 120
	}
	var t C2Task
	err := d.QueryRow(`
INSERT INTO c2_tasks (beacon_id, task_id, cmd, shell, timeout_sec, source_intent_id)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, beacon_id, task_id, cmd, shell, timeout_sec, state, source_intent_id, issued_at, created_at, updated_at`,
		beaconID, taskID, cmd, shell, timeoutSec, sourceIntentID,
	).Scan(&t.ID, &t.BeaconID, &t.TaskID, &t.Cmd, &t.Shell, &t.TimeoutSec, &t.State, &t.SourceIntentID,
		&t.IssuedAt, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// ClaimC2Tasks 原子领取 beacon 的 pending 任务（标 issued_at + state=sent）。
// 用 RETURNING + 子查询确保同一任务只领一次（并发 checkin 安全）。
func (d *DB) ClaimC2Tasks(beaconID string, limit int) ([]C2Task, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := d.Query(`
UPDATE c2_tasks SET state='sent', issued_at=now()
WHERE id IN (
  SELECT id FROM c2_tasks WHERE beacon_id=$1 AND state='pending' ORDER BY id LIMIT $2
  FOR UPDATE SKIP LOCKED
)
RETURNING id, beacon_id, task_id, cmd, shell, timeout_sec, state, source_intent_id, issued_at, created_at, updated_at`,
		beaconID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []C2Task
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.BeaconID, &t.TaskID, &t.Cmd, &t.Shell, &t.TimeoutSec, &t.State,
			&t.SourceIntentID, &t.IssuedAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) ListC2Tasks(beaconID string, limit int) ([]C2Task, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, beacon_id, task_id, cmd, shell, timeout_sec, state, source_intent_id, issued_at, created_at, updated_at
FROM c2_tasks WHERE beacon_id=$1 ORDER BY id DESC LIMIT $2`, beaconID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []C2Task
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.BeaconID, &t.TaskID, &t.Cmd, &t.Shell, &t.TimeoutSec, &t.State,
			&t.SourceIntentID, &t.IssuedAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SaveC2Result 入库回传结果，并更新 task 状态。bodyFile 落盘由调用方负责。
func (d *DB) SaveC2Result(taskID int64, beaconID string, exitCode int, outputSHA256 string, outputSize int, bodyFile string, durationMs int64, hashVerified bool) (*C2Result, error) {
	var r C2Result
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRow(`
INSERT INTO c2_results (c2_task_id, beacon_id, exit_code, output_sha256, output_size, body_file, duration_ms, hash_verified)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
RETURNING id, c2_task_id, beacon_id, exit_code, output_sha256, output_size, body_file, duration_ms, hash_verified, postex_artifact_id, created_at`,
		taskID, beaconID, exitCode, outputSHA256, outputSize, bodyFile, durationMs, hashVerified,
	).Scan(&r.ID, &r.C2TaskID, &r.BeaconID, &r.ExitCode, &r.OutputSHA256, &r.OutputSize, &r.BodyFile,
		&r.DurationMs, &r.HashVerified, &r.PostexArtifactID, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	state := "done"
	if exitCode != 0 {
		state = "failed"
	}
	if _, err := tx.Exec(`UPDATE c2_tasks SET state=$2 WHERE id=$1`, taskID, state); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &r, nil
}

// LinkC2ResultArtifact 把结果与 postex 工件挂接（自动收证）。
func (d *DB) LinkC2ResultArtifact(resultID, artifactID int64) error {
	_, err := d.Exec(`UPDATE c2_results SET postex_artifact_id=$2 WHERE id=$1`, resultID, artifactID)
	return err
}

// GetC2Result 按 id 取单条回传结果（正文按 body_file 另行读取）。
func (d *DB) GetC2Result(id int64) (*C2Result, error) {
	var r C2Result
	err := d.QueryRow(`
SELECT id, c2_task_id, beacon_id, exit_code, output_sha256, output_size, body_file, duration_ms, hash_verified, postex_artifact_id, created_at
FROM c2_results WHERE id=$1`, id).Scan(&r.ID, &r.C2TaskID, &r.BeaconID, &r.ExitCode, &r.OutputSHA256,
		&r.OutputSize, &r.BodyFile, &r.DurationMs, &r.HashVerified, &r.PostexArtifactID, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (d *DB) ListC2Results(beaconID string, limit int) ([]C2Result, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, c2_task_id, beacon_id, exit_code, output_sha256, output_size, body_file, duration_ms, hash_verified, postex_artifact_id, created_at
FROM c2_results WHERE beacon_id=$1 ORDER BY id DESC LIMIT $2`, beaconID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []C2Result
	for rows.Next() {
		var r C2Result
		if err := rows.Scan(&r.ID, &r.C2TaskID, &r.BeaconID, &r.ExitCode, &r.OutputSHA256, &r.OutputSize,
			&r.BodyFile, &r.DurationMs, &r.HashVerified, &r.PostexArtifactID, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetC2ListenerPairCode 持久化 listener 的 checkin 配对码（bugfix：重启后仍可用）。
func (d *DB) SetC2ListenerPairCode(listenerID int64, code string) error {
	_, err := d.Exec(`UPDATE c2_listeners SET pair_code=$2 WHERE id=$1`, listenerID, code)
	return err
}

// ListenerPairCode 读 listener 的配对码（checkin 鉴权用）。
func (d *DB) ListenerPairCode(listenerID int64) (string, error) {
	var code string
	err := d.QueryRow(`SELECT pair_code FROM c2_listeners WHERE id=$1`, listenerID).Scan(&code)
	if err != nil {
		return "", err
	}
	return code, nil
}

// C2TaskBeaconID 返回任务所属 beacon（不存在时返回空串）。
// 用于结果回传时的归属校验：beacon 只能回传自己的任务。
func (d *DB) C2TaskBeaconID(taskID int64) (string, error) {
	var beaconID string
	err := d.QueryRow(`SELECT beacon_id FROM c2_tasks WHERE id=$1`, taskID).Scan(&beaconID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return beaconID, err
}
