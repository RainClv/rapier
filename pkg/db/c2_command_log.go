package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/governance"
)

// c2_command_log 是 C2 命令执行的 append-only 哈希链账本。
//
// 与 audit_events（模型/工具/审批链）刻意分开：那条链按 correlation_id 组织、
// 面向 agent 运行；这条按 beacon_id 组织、面向 C2 远程命令，记「谁在什么时候
// 给哪个 beacon 下发了什么命令、命令跑成什么样、结果哈希是多少」。
//
// 纪律：
//   - 只承诺「篡改与断链可发现」，不宣称绝对不可篡改（与 audit_events 同口径）；
//   - 审计写入失败不能中断 C2 主流程（调用方一律 best-effort，记日志即可）；
//   - 哈希只纳入业务字段与前序哈希，不含 ts/id，保证读取侧重算确定。
//
// 每个事件有两个参与者：下发（dispatch）由 JWT 管理面触发，带 operator；
// 回传（result）由 /c2/result 触发，operator 为空、带 exit_code/output_sha256。
// 两类事件串在同一 beacon 链上，形成完整的下发→执行→回收证据闭环。

// C2CommandLogEvent 是一条 C2 命令审计事件。
type C2CommandLogEvent struct {
	ID            int64     `json:"id"`
	Ts            time.Time `json:"ts"`
	BeaconID      string    `json:"beacon_id"`
	Kind          string    `json:"kind"`           // dispatch / result
	Operator      string    `json:"operator"`       // 下发者用户名；result 事件为空
	C2TaskID      int64     `json:"c2_task_id"`     // 关联 c2_tasks.id
	Cmd           string    `json:"cmd"`            // 命令原文（dispatch）；result 事件为空
	CommandSHA256 string    `json:"command_sha256"` // 命令指纹 sha256(cmd)，dispatch 时自动算；用于去重/检索
	ExitCode      int       `json:"exit_code"`      // 仅 result
	OutputSHA256  string    `json:"output_sha256"`  // 仅 result
	HashVerified  bool      `json:"hash_verified"`  // 仅 result
	PrevHash      string    `json:"prev_hash"`
	EventHash     string    `json:"event_hash"`
	Signature     string    `json:"signature,omitempty"` // HMAC 本地签名（可选，空=未启用）
}

// C2LogKind 稳定契约，前端按它分组，不要随意改名。
const (
	C2LogDispatch = "dispatch"
	C2LogResult   = "result"
)

const c2CommandLogSchema = `
CREATE TABLE IF NOT EXISTS c2_command_log (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    beacon_id      TEXT NOT NULL,
    kind           TEXT NOT NULL,
    operator       TEXT NOT NULL DEFAULT '',
    c2_task_id     BIGINT NOT NULL DEFAULT 0,
    cmd            TEXT NOT NULL DEFAULT '',
    command_sha256 TEXT NOT NULL DEFAULT '',      -- sha256(cmd)，dispatch 时算；去重/检索
    exit_code      INTEGER NOT NULL DEFAULT 0,
    output_sha256  TEXT NOT NULL DEFAULT '',
    hash_verified  BOOLEAN NOT NULL DEFAULT false,
    prev_hash      TEXT NOT NULL DEFAULT '',
    event_hash     TEXT NOT NULL,
    signature      TEXT NOT NULL DEFAULT ''
);
-- 旧库幂等补列：signature / command_sha256 晚于初版引入（与 audit_events 同口径）。
ALTER TABLE c2_command_log ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';
ALTER TABLE c2_command_log ADD COLUMN IF NOT EXISTS command_sha256 TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_c2_cmdlog_beacon ON c2_command_log(beacon_id, id);
CREATE INDEX IF NOT EXISTS idx_c2_cmdlog_task ON c2_command_log(c2_task_id, id);
CREATE INDEX IF NOT EXISTS idx_c2_cmdlog_kind ON c2_command_log(kind, ts);
CREATE INDEX IF NOT EXISTS idx_c2_cmdlog_cmdhash ON c2_command_log(command_sha256, id);
`

// EnsureC2CommandLogTable 建表，幂等。与 schema 迁移协调，避免长事务撞车。
func (d *DB) EnsureC2CommandLogTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(c2CommandLogSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// c2CommandLogHash 只把业务字段与前序哈希纳入计算，刻意不含 ts 与自增 id：
// 读取侧重算时不需要依赖数据库时间精度，断链判定才是确定的。
func c2CommandLogHash(e *C2CommandLogEvent) string {
	parts := []string{
		e.PrevHash,
		e.BeaconID,
		e.Kind,
		e.Operator,
		fmt.Sprintf("%d", e.C2TaskID),
		e.Cmd,
		e.CommandSHA256,
		fmt.Sprintf("%d", e.ExitCode),
		e.OutputSHA256,
		fmt.Sprintf("%t", e.HashVerified),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// AppendC2CommandLog 追加一条链事件。
// 同一 beacon 串行追加：先拿事务级 advisory lock，再取上一行哈希，保证并发
// 下发/回传不会写出两条 prev 相同的分叉。
func (d *DB) AppendC2CommandLog(e *C2CommandLogEvent) error {
	if e == nil || e.BeaconID == "" || e.Kind == "" {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, "c2cmd:"+e.BeaconID); err != nil {
		return err
	}
	prev := ""
	err = tx.QueryRow(`SELECT event_hash FROM c2_command_log WHERE beacon_id=$1 ORDER BY id DESC LIMIT 1`,
		e.BeaconID).Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	// 命令指纹：dispatch 事件从 cmd 自动算；调用方传入也以 cmd 为准重算，防伪造。
	if e.Kind == C2LogDispatch && e.Cmd != "" {
		sum := sha256.Sum256([]byte(e.Cmd))
		e.CommandSHA256 = hex.EncodeToString(sum[:])
	} else {
		e.CommandSHA256 = ""
	}
	e.PrevHash = prev
	e.EventHash = c2CommandLogHash(e)
	// 可选 HMAC 签名：与 audit_events 共用 audit_hmac_key（hex）。未配置时签名留空，
	// 存量行为完全不变；签名与哈希分开存，验签发现库权限下的删改。
	if hmacHex, ok, _ := d.GetSetting("audit_hmac_key"); ok && hmacHex != "" {
		if key, decErr := hex.DecodeString(hmacHex); decErr == nil && len(key) > 0 {
			e.Signature = governance.SignEvent(key, e.EventHash)
		}
	}
	if _, err := tx.Exec(`
INSERT INTO c2_command_log(beacon_id,kind,operator,c2_task_id,cmd,command_sha256,exit_code,output_sha256,hash_verified,prev_hash,event_hash,signature)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.BeaconID, e.Kind, e.Operator, e.C2TaskID, e.Cmd, e.CommandSHA256, e.ExitCode, e.OutputSHA256, e.HashVerified,
		e.PrevHash, e.EventHash, e.Signature); err != nil {
		return err
	}
	return tx.Commit()
}

// ListC2CommandLog 按 beacon 返回整条链（含哈希），供前端审计视图与人工复核。
// beaconID 为空时返回全表最近 limit 条。
func (d *DB) ListC2CommandLog(beaconID string, limit int) ([]C2CommandLogEvent, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	q := `
SELECT id, ts, beacon_id, kind, operator, c2_task_id, cmd, command_sha256, exit_code, output_sha256, hash_verified, prev_hash, event_hash, signature
FROM c2_command_log`
	var args []any
	if beaconID != "" {
		q += ` WHERE beacon_id=$1`
		args = append(args, beaconID)
	}
	q += ` ORDER BY id DESC LIMIT $` + fmt.Sprintf("%d", len(args)+1)
	args = append(args, limit)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// 必须 make 成非 nil 切片：nil 切片经 encoding/json 序列化是 null，
	// 前端拿到 null 后直接 .length/.map 会抛 TypeError 导致整页白屏。
	out := make([]C2CommandLogEvent, 0, 64)
	for rows.Next() {
		var e C2CommandLogEvent
		if err := rows.Scan(&e.ID, &e.Ts, &e.BeaconID, &e.Kind, &e.Operator, &e.C2TaskID, &e.Cmd, &e.CommandSHA256,
			&e.ExitCode, &e.OutputSHA256, &e.HashVerified, &e.PrevHash, &e.EventHash, &e.Signature); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListC2CommandLogByCmdHash 按命令指纹检索下发事件（去重/溯源用）。
// 传 beaconID 可限定单个 beacon；空则全表。
func (d *DB) ListC2CommandLogByCmdHash(commandSHA256, beaconID string, limit int) ([]C2CommandLogEvent, error) {
	if commandSHA256 == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	q := `SELECT id, ts, beacon_id, kind, operator, c2_task_id, cmd, command_sha256, exit_code,
	             output_sha256, hash_verified, prev_hash, event_hash, signature
	      FROM c2_command_log WHERE command_sha256=$1 AND kind=$2`
	args := []any{commandSHA256, C2LogDispatch}
	if beaconID != "" {
		q += ` AND beacon_id=$3`
		args = append(args, beaconID)
	}
	q += ` ORDER BY id DESC LIMIT $` + fmt.Sprintf("%d", len(args)+1)
	args = append(args, limit)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	// 必须 make 成非 nil 切片：nil 切片经 encoding/json 序列化是 null，
	// 前端拿到 null 后直接 .length/.map 会抛 TypeError 导致整页白屏。
	out := make([]C2CommandLogEvent, 0, 64)
	for rows.Next() {
		var e C2CommandLogEvent
		if err := rows.Scan(&e.ID, &e.Ts, &e.BeaconID, &e.Kind, &e.Operator, &e.C2TaskID, &e.Cmd, &e.CommandSHA256,
			&e.ExitCode, &e.OutputSHA256, &e.HashVerified, &e.PrevHash, &e.EventHash, &e.Signature); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CommandSHA256For 计算命令指纹（与 Append 内口径一致），给 API 层检索入参用。
func CommandSHA256For(cmd string) string {
	sum := sha256.Sum256([]byte(cmd))
	return hex.EncodeToString(sum[:])
}

// VerifyC2CommandLogDetailed 重算链上每条事件哈希并验签。
// 返回：brokenAt=首个哈希断裂点，badSignatureAt=首个签名无效点，signed=是否启用签名。
// 链按 beacon 组织，不同 beacon 交错落库，必须按 beacon 分别比对 prev。
func (d *DB) VerifyC2CommandLogDetailed(beaconID string) (brokenAt, badSignatureAt int64, signed bool, err error) {
	events, err := d.ListC2CommandLog(beaconID, 5000)
	if err != nil {
		return 0, 0, false, err
	}
	// 可选 HMAC 验签：与 audit_events 共用 audit_hmac_key；未配置时不验。
	var key []byte
	if hx, ok, _ := d.GetSetting("audit_hmac_key"); ok && hx != "" {
		key, _ = hex.DecodeString(hx)
	}
	signed = len(key) > 0

	// List 是倒序，重算需要正序。
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	last := ""
	for _, e := range events {
		if e.PrevHash != last || c2CommandLogHash(&e) != e.EventHash {
			brokenAt = e.ID
		}
		// 有签名但签名对不上（含 key 缺失但库里有签名的情形）→ 记为签名无效。
		if e.Signature != "" && !governance.VerifyEvent(key, e.EventHash, e.Signature) {
			if badSignatureAt == 0 {
				badSignatureAt = e.ID
			}
		}
		last = e.EventHash
	}
	return brokenAt, badSignatureAt, signed, nil
}

// C2AuditSummary 是给报告用的某任务 C2 命令审计摘要。
type C2AuditSummary struct {
	TaskID       int64
	BeaconCount  int  // 该任务关联的 beacon 数
	EventCount   int  // 审计事件总数
	DispatchCnt  int  // 下发事件数
	ResultCnt    int  // 回传事件数
	VerifiedCnt  int  // hash_verified=true 的结果数
	ChainBroken  bool // 任一 beacon 链断裂
	Signed       bool // 是否启用 HMAC 签名
	BadSignature bool // 任一事件签名无效
}

// C2AuditSummaryForTask 汇总某任务的 C2 命令审计状态。
// 通过 beacon.task_id 关联任务；逐个 beacon 验链，任一断裂即 ChainBroken=true。
// 无关联 beacon 时返回 nil，报告侧据此跳过该段（存量报告零变化）。
func (d *DB) C2AuditSummaryForTask(taskID int64) (*C2AuditSummary, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT beacon_id FROM c2_beacons WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	var beacons []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		beacons = append(beacons, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(beacons) == 0 {
		return nil, nil
	}

	s := &C2AuditSummary{TaskID: taskID, BeaconCount: len(beacons)}
	for _, beacon := range beacons {
		var cnt, dispatch, result, verified int
		if err := d.QueryRow(`
SELECT count(*),
       count(*) FILTER (WHERE kind=$2),
       count(*) FILTER (WHERE kind=$3),
       count(*) FILTER (WHERE kind=$3 AND hash_verified)
FROM c2_command_log WHERE beacon_id=$1`, beacon, C2LogDispatch, C2LogResult).Scan(&cnt, &dispatch, &result, &verified); err != nil {
			return nil, err
		}
		s.EventCount += cnt
		s.DispatchCnt += dispatch
		s.ResultCnt += result
		s.VerifiedCnt += verified
		broken, badSig, signed, err := d.VerifyC2CommandLogDetailed(beacon)
		if err != nil {
			return nil, err
		}
		if broken != 0 {
			s.ChainBroken = true
		}
		if badSig != 0 {
			s.BadSignature = true
		}
		if signed {
			s.Signed = true
		}
	}
	return s, nil
}

// VerifyC2CommandLog 是兼容包装：哈希断裂或签名无效任一发生即返回该事件 ID。
func (d *DB) VerifyC2CommandLog(beaconID string) (brokenAt int64, err error) {
	b, sig, _, err := d.VerifyC2CommandLogDetailed(beaconID)
	if err != nil {
		return 0, err
	}
	if b != 0 {
		return b, nil
	}
	return sig, nil
}
