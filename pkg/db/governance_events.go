package db

// 统一治理事件链（Governance Thread）：把配置变更、规则变更、审批决策、授权窗口、
// 任务生命周期收进一条 append-only 哈希链。每种事件带因果指针 caused_by，
// 使"谁改了配置 → 因此哪次审批放行 → 产出了什么结论"可被正向/反向遍历。
//
// 本链记治理决策（状态变更与依据），best-effort，用 HMAC 可验签。
// 链哈希只覆盖业务字段 + 前序哈希（不含 ts/id），读取侧可确定性重算。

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

// 治理事件 kind 稳定契约。格式 "<域>.<动作>，前端与探针按它分组，不要随意改名。
const (
	GovConfigChanged   = "config.changed"
	GovConfigBaseline  = "config.baseline"
	GovRuleCreated     = "rule.created"
	GovRuleUpdated     = "rule.updated"
	GovRuleDeleted     = "rule.deleted"
	GovRuleToggled     = "rule.toggled"
	GovBaselineCapture = "baseline.captured"
	GovApprovalDecided = "approval.decided"
	GovWindowSet       = "window.set"
	GovRunStarted      = "run.started"
	GovRunEnded        = "run.ended"
	GovVerdictRecorded = "verdict.recorded"
)

// 治理事件 scope，标识事件作用于哪类对象。
const (
	GovScopeConfig   = "config"
	GovScopeCommand  = "command"
	GovScopeAsset    = "asset"
	GovScopeTask     = "task"
	GovScopeApproval = "approval"
	GovScopeRun      = "run"
)

// GovernanceEvent 是一条治理事件。
type GovernanceEvent struct {
	ID        int64           `json:"id"`
	Ts        time.Time       `json:"ts"`
	Kind      string          `json:"kind"`
	Scope     string          `json:"scope"`
	Ref       string          `json:"ref"`       // 对象标识：setting key / rule id / task id / approval id
	Actor     string          `json:"actor"`     // 操作来源（用户/IP/系统标识）
	CausedBy  int64           `json:"caused_by"` // 因果指针：前序事件 id，0=无
	Before    json.RawMessage `json:"before,omitempty"`
	After     json.RawMessage `json:"after,omitempty"`
	Detail    string          `json:"detail,omitempty"` // 不可结构化的补充说明（如决策依据）
	PrevHash  string          `json:"prev_hash"`
	EventHash string          `json:"event_hash"`
	Signature string          `json:"signature,omitempty"`
}

// governanceHash 计算事件哈希。不含 ts/id（读取侧重算确定），含 caused_by 与 detail。
func governanceHash(e *GovernanceEvent) string {
	parts := []string{
		e.PrevHash,
		fmt.Sprintf("%d", e.CausedBy),
		e.Kind, e.Scope, e.Ref, e.Actor,
		canonicalJSON(e.Before), canonicalJSON(e.After),
		e.Detail,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// AppendGovernanceEvent 追加一条治理事件。全局 advisory lock 串行保证单链不分叉。
// caused_by<=0 时自动填当前链尾 id，让未显式指定因果的事件也按时间连成链。
// 可选 HMAC：配置 audit_hmac_key（hex）才签，未配置时 signature 留空。
func (d *DB) AppendGovernanceEvent(ctx context.Context, e *GovernanceEvent) error {
	if e == nil || e.Kind == "" {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('governance_events'))`); err != nil {
		return err
	}
	var prevHash string
	var prevID int64
	err = tx.QueryRowContext(ctx, `SELECT event_hash,id FROM governance_events ORDER BY id DESC LIMIT 1`).Scan(&prevHash, &prevID)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	e.PrevHash = prevHash
	if e.CausedBy <= 0 {
		e.CausedBy = prevID
	}
	e.EventHash = governanceHash(e)
	if hmacHex, ok, _ := d.GetSetting("audit_hmac_key"); ok && hmacHex != "" {
		if key, decErr := hex.DecodeString(hmacHex); decErr == nil && len(key) > 0 {
			e.Signature = governance.SignEvent(key, e.EventHash)
		}
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO governance_events(kind,scope,ref,actor,caused_by,before,after,detail,prev_hash,event_hash,signature)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING id,ts`,
		e.Kind, e.Scope, e.Ref, e.Actor, e.CausedBy,
		nullableJSON(e.Before), nullableJSON(e.After), e.Detail,
		e.PrevHash, e.EventHash, e.Signature)
	if err := row.Scan(&e.ID, &e.Ts); err != nil {
		return err
	}
	return tx.Commit()
}

// ListGovernanceEvents 按时间倒序返回。支持按 scope/kind 过滤（空=不过滤）。
func (d *DB) ListGovernanceEvents(limit int, scope, kind string) ([]GovernanceEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,ts,kind,scope,ref,actor,caused_by,
       COALESCE(before::text,''), COALESCE(after::text,''), COALESCE(detail,''),
       prev_hash,event_hash,COALESCE(signature,'')
FROM governance_events
WHERE ($2='' OR scope=$2) AND ($3='' OR kind=$3)
ORDER BY id DESC LIMIT $1`, limit, scope, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GovernanceEvent
	for rows.Next() {
		var e GovernanceEvent
		var before, after string
		if err := rows.Scan(&e.ID, &e.Ts, &e.Kind, &e.Scope, &e.Ref, &e.Actor, &e.CausedBy,
			&before, &after, &e.Detail, &e.PrevHash, &e.EventHash, &e.Signature); err != nil {
			return nil, err
		}
		if before != "" {
			e.Before = json.RawMessage(before)
		}
		if after != "" {
			e.After = json.RawMessage(after)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetGovernanceEvent 按 id 取单条（因果反查用）。
func (d *DB) GetGovernanceEvent(id int64) (*GovernanceEvent, error) {
	var e GovernanceEvent
	var before, after string
	err := d.QueryRow(`
SELECT id,ts,kind,scope,ref,actor,caused_by,
       COALESCE(before::text,''), COALESCE(after::text,''), COALESCE(detail,''),
       prev_hash,event_hash,COALESCE(signature,'')
FROM governance_events WHERE id=$1`, id).Scan(
		&e.ID, &e.Ts, &e.Kind, &e.Scope, &e.Ref, &e.Actor, &e.CausedBy,
		&before, &after, &e.Detail, &e.PrevHash, &e.EventHash, &e.Signature)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if before != "" {
		e.Before = json.RawMessage(before)
	}
	if after != "" {
		e.After = json.RawMessage(after)
	}
	return &e, nil
}

// VerifyGovernanceChain 重算哈希、prev 衔接、可选验签，返回首个异常事件 id（1-based 序号）。
func (d *DB) VerifyGovernanceChain() (brokenAt int, total int, err error) {
	rows, err := d.Query(`SELECT kind,scope,ref,actor,caused_by,
       COALESCE(before::text,''), COALESCE(after::text,''), COALESCE(detail,''),
       prev_hash,event_hash,COALESCE(signature,'')
FROM governance_events ORDER BY id ASC`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	var hmacKey []byte
	if v, ok, _ := d.GetSetting("audit_hmac_key"); ok && v != "" {
		hmacKey, _ = hex.DecodeString(v)
	}
	prev := ""
	idx := 0
	for rows.Next() {
		idx++
		var e GovernanceEvent
		var before, after string
		if err := rows.Scan(&e.Kind, &e.Scope, &e.Ref, &e.Actor, &e.CausedBy,
			&before, &after, &e.Detail, &e.PrevHash, &e.EventHash, &e.Signature); err != nil {
			return 0, idx, err
		}
		if before != "" {
			e.Before = json.RawMessage(before)
		}
		if after != "" {
			e.After = json.RawMessage(after)
		}
		if e.PrevHash != prev || governanceHash(&e) != e.EventHash {
			return idx, idx, nil
		}
		if e.Signature != "" && !governance.VerifyEvent(hmacKey, e.EventHash, e.Signature) {
			return idx, idx, nil
		}
		prev = e.EventHash
	}
	if err := rows.Err(); err != nil {
		return 0, idx, err
	}
	return 0, idx, nil
}
