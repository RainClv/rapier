package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/governance"
)

// audit_events 是 P1-1 的审计关联链：把一次任务的模型调用、工具调用、审批与
// 出站请求按 correlation_id 串起来，并用 prev_hash/event_hash 做成 append-only
// 哈希链。设计只承诺「篡改与断链可发现」，不宣称绝对不可篡改（没有签名，
// 也不阻止有库权限的人直接删表）。
//
// 与 run_events 的分工：run_events 记「这一轮为什么没跑成」的结构事件，本表记
// 「这一步是谁、在哪个关联下、做了什么」的取证链。两者都 best-effort，审计写入
// 失败不能中断 agent 运行。

// AuditEvent kinds —— 稳定契约，探针与前端按它分组，不要随意改名。
const (
	AuditRunStart   = "run_start"
	AuditModelCall  = "model_call"
	AuditToolCall   = "tool_call"
	AuditToolResult = "tool_result"
	AuditApproval   = "approval"
)

// AuditChainSettingKey 默认关闭：存量任务不写链、不产生额外查询，打开后才有
// 取证开销。与其它遥测开关一样存在 settings KV 表；server 的配置页也读这个键。
const AuditChainSettingKey = "audit_chain_enabled"

type AuditEvent struct {
	ID            int64     `json:"id"`
	Ts            time.Time `json:"ts"`
	TaskID        string    `json:"task_id"`
	IntentID      int64     `json:"intent_id"`
	CorrelationID string    `json:"correlation_id"`
	Kind          string    `json:"kind"`
	ModelCallID   string    `json:"model_call_id,omitempty"`
	ToolCallID    string    `json:"tool_call_id,omitempty"`
	ApprovalID    int64     `json:"approval_id,omitempty"`
	ResultHash    string    `json:"result_hash,omitempty"`
	PrevHash      string    `json:"prev_hash"`
	EventHash     string    `json:"event_hash"`
	Signature     string    `json:"signature,omitempty"` // HMAC 本地签名（可选，空=未启用）
	Detail        string    `json:"detail,omitempty"`
}

const auditEventsSchema = `
CREATE TABLE IF NOT EXISTS audit_events (
    id               BIGSERIAL PRIMARY KEY,
    ts               TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id          TEXT,
    intent_id        BIGINT,
    correlation_id   TEXT NOT NULL,
    kind             TEXT NOT NULL,
    model_call_id    TEXT,
    tool_call_id     TEXT,
    approval_id      BIGINT,
    result_hash      TEXT,
    prev_hash        TEXT NOT NULL DEFAULT '',
    event_hash       TEXT NOT NULL,
    signature        TEXT NOT NULL DEFAULT '',   -- 可选本地 HMAC 签名（v4 治理）
    detail           JSONB
);
-- 旧库幂等补列：signature 晚于初版引入。
ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS signature TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_audit_events_corr ON audit_events(correlation_id, id);
CREATE INDEX IF NOT EXISTS idx_audit_events_task ON audit_events(task_id, id);
CREATE INDEX IF NOT EXISTS idx_audit_events_kind ON audit_events(kind, ts);
`

// EnsureAuditEventsTable creates the audit chain table if it does not exist.
func (d *DB) EnsureAuditEventsTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(auditEventsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// canonicalDetail 把 detail 归一成紧凑 JSON，消除 JSONB 往返时的空格差异。
//
// 关键：写入时 Detail 来自 json.Marshal（紧凑、键有序），但落库列是 JSONB，
// 读回走 detail::text 会被 PostgreSQL 重排成带空格的形式（{"a":1} → {"a": 1}）。
// 若直接把读回的文本纳入哈希，重算值与写入时的 event_hash 永不相等，任何带
// detail 的事件都会被误判为断链（首个带 detail 的事件即报 broken）。
// 归一到紧凑 JSON 后，写入侧与读取侧得到同一字节串，存量链无需迁移即可校验。
// 非 JSON 文本（如 C2 的纯文本 detail）原样返回，保持既有口径。
func canonicalDetail(d string) string {
	if d == "" {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(d))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return d
	}
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return d
}

// auditHash 只把业务字段与前序哈希纳入计算，刻意不含 ts 与自增 id：读取侧
// 重算时不需要依赖数据库时间的精度，断链判定才是确定的。
func auditHash(e *AuditEvent) string {
	parts := []string{
		e.PrevHash,
		e.TaskID,
		fmt.Sprintf("%d", e.IntentID),
		e.CorrelationID,
		e.Kind,
		e.ModelCallID,
		e.ToolCallID,
		fmt.Sprintf("%d", e.ApprovalID),
		e.ResultHash,
		canonicalDetail(e.Detail),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// ResultHashFor 是工具结果/响应的统一摘要口径：sha256 原文，空内容返回空串。
func ResultHashFor(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// AppendAuditEvent 追加一条链事件。开关关闭时静默返回（存量行为不变）。
// 同一 correlation 串行追加：先拿事务级 advisory lock，再取上一行哈希，保证
// 并发工具调用不会写出两条 prev 相同的分叉。
func (d *DB) AppendAuditEvent(ctx context.Context, e *AuditEvent) error {
	if e == nil || e.Kind == "" || e.CorrelationID == "" {
		return nil
	}
	if !d.GetBool(AuditChainSettingKey, false) {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, e.CorrelationID); err != nil {
		return err
	}
	prev := ""
	err = tx.QueryRow(`SELECT event_hash FROM audit_events WHERE correlation_id=$1 ORDER BY id DESC LIMIT 1`,
		e.CorrelationID).Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	e.PrevHash = prev
	e.EventHash = auditHash(e)
	// 可选 HMAC 签名：配置了 audit_hmac_key（hex）才签，未配置时 signature 留空，
	// 存量行为完全不变。签名与哈希分开存，验签发现库权限下的删改。
	if hmacHex, ok, _ := d.GetSetting("audit_hmac_key"); ok && hmacHex != "" {
		if key, decErr := hex.DecodeString(hmacHex); decErr == nil && len(key) > 0 {
			e.Signature = governance.SignEvent(key, e.EventHash)
		}
	}
	var detail any
	if strings.TrimSpace(e.Detail) != "" {
		detail = json.RawMessage(e.Detail)
	}
	if _, err := tx.Exec(`
INSERT INTO audit_events(task_id,intent_id,correlation_id,kind,model_call_id,tool_call_id,
    approval_id,result_hash,prev_hash,event_hash,detail,signature)
VALUES (NULLIF($1,''),NULLIF($2,0),$3,$4,NULLIF($5,''),NULLIF($6,''),
    NULLIF($7,0),NULLIF($8,''),$9,$10,$11,$12)`,
		e.TaskID, e.IntentID, e.CorrelationID, e.Kind, e.ModelCallID, e.ToolCallID,
		e.ApprovalID, e.ResultHash, e.PrevHash, e.EventHash, detail, e.Signature); err != nil {
		return err
	}
	return tx.Commit()
}

// ListAuditChain 按任务返回整条链（含 seq 与哈希），供任务详情页展示与人工复核。
func (d *DB) ListAuditChain(taskID string, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, ts, COALESCE(task_id,''), COALESCE(intent_id,0), correlation_id, kind,
       COALESCE(model_call_id,''), COALESCE(tool_call_id,''), COALESCE(approval_id,0),
       COALESCE(result_hash,''), prev_hash, event_hash, COALESCE(detail::text,'')
FROM audit_events WHERE task_id=$1 ORDER BY id LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.Ts, &e.TaskID, &e.IntentID, &e.CorrelationID, &e.Kind,
			&e.ModelCallID, &e.ToolCallID, &e.ApprovalID, &e.ResultHash,
			&e.PrevHash, &e.EventHash, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyAuditChain 重算某任务每一条事件的哈希，返回首个断裂点（0=完整）。
// 链是「按 correlation 一链」而非按任务一链：多意图并发时不同关联号的记录会
// 交错落库，所以必须按 correlation 分别比对 prev，不能拿任务全局顺序比。
// 断裂只说明「有记录被改动或删除过」，不定位是谁改的——这是可发现性的边界。
func (d *DB) VerifyAuditChain(taskID string) (brokenAt int64, err error) {
	events, err := d.ListAuditChain(taskID, 5000)
	if err != nil {
		return 0, err
	}
	last := make(map[string]string, 8)
	for _, e := range events {
		if e.PrevHash != last[e.CorrelationID] || auditHash(&e) != e.EventHash {
			return e.ID, nil
		}
		last[e.CorrelationID] = e.EventHash
	}
	return 0, nil
}

// AuditCorrelations 返回某任务在时间窗内出现过的 correlation 集合，孤儿对账用。
func (d *DB) AuditCorrelations(taskID string, since time.Time) (map[string]bool, error) {
	rows, err := d.Query(`SELECT DISTINCT correlation_id FROM audit_events WHERE task_id=$1 AND ts>=$2`, taskID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
