package db

// 拦截规则变更审计：append-only 哈希链，记录 create/update/delete/toggle。
// 与 audit_events 的差别：规则变更是系统级操作，无 task/intent 上下文，故独立成链。
// 链哈希只覆盖业务字段 + 前序哈希（不含 ts 与自增 id），读取侧可确定性重算、判定断链。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// RuleChangeAction 是规则变更的稳定动作契约，前端按它分组展示。
const (
	RuleChangeCreate  = "create"
	RuleChangeUpdate  = "update"
	RuleChangeDelete  = "delete"
	RuleChangeToggle  = "toggle"
)

// RuleChangeScope 标识变更来自哪套规则表，前端按它分组。三套规则共用一条哈希链。
const (
	RuleScopeCommand = "command" // 命令拦截 intercept_rules
	RuleScopeAsset   = "asset"   // 全局资产黑名单 asset_intercept_rules
	RuleScopeTask    = "task"    // 任务级拦截/允许 task_intercept_rules
)

// InterceptRuleChange 是一条规则变更审计记录。
type InterceptRuleChange struct {
	ID        int64           `json:"id"`
	Ts        time.Time       `json:"ts"`
	Scope     string          `json:"scope"`
	Action    string          `json:"action"`
	RuleID    int64           `json:"rule_id"`
	RuleName  string          `json:"rule_name"`
	Actor     string          `json:"actor"`
	Before    json.RawMessage `json:"before,omitempty"`
	After     json.RawMessage `json:"after,omitempty"`
	PrevHash  string          `json:"prev_hash"`
	EventHash string          `json:"event_hash"`
}

// canonicalJSON 把 JSON 规范化成稳定字节串。PG 的 JSONB::text 会重排键序并加空格，
// 而写入侧 json.Marshal 是紧凑串——哈希必须在两侧口径一致，否则校验必然误判断链。
func canonicalJSON(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw) // 非 JSON 原样，两端都原样时仍一致
	}
	out, err := json.Marshal(v) // map 键序确定、无空格
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// ruleChangeHash 计算事件哈希。刻意不含 ts / id，保证读取侧重算确定。
func ruleChangeHash(c *InterceptRuleChange) string {
	before := canonicalJSON(c.Before)
	after := canonicalJSON(c.After)
	parts := []string{
		c.PrevHash, c.Scope, c.Action, fmt.Sprintf("%d", c.RuleID),
		c.RuleName, c.Actor, before, after,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// AppendRuleChange 追加一条规则变更审计。三套规则（command/asset/task）共用一条
// 哈希链，用 scope 区分来源。before/after 接受任意可 JSON 化的规则快照。
// 全局 advisory lock 串行，避免并发变更写出两条 prev_hash 相同的分叉。
func (d *DB) AppendRuleChange(ctx context.Context, scope, action string, ruleID int64, ruleName, actor string, before, after any) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// 固定 key 的 advisory lock：所有规则变更共用一个锁，保证单链不分叉。
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('intercept_rule_changes'))`); err != nil {
		return err
	}
	var prev string
	err = tx.QueryRowContext(ctx, `SELECT event_hash FROM intercept_rule_changes ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if scope == "" {
		scope = RuleScopeCommand
	}
	c := &InterceptRuleChange{
		Scope: scope, Action: action, RuleID: ruleID, RuleName: ruleName,
		Actor: actor, PrevHash: prev,
	}
	if before != nil {
		if raw, e := json.Marshal(before); e == nil {
			c.Before = raw
		}
	}
	if after != nil {
		if raw, e := json.Marshal(after); e == nil {
			c.After = raw
		}
	}
	c.EventHash = ruleChangeHash(c)

	_, err = tx.ExecContext(ctx, `
INSERT INTO intercept_rule_changes(scope,action,rule_id,rule_name,actor,before,after,prev_hash,event_hash)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		c.Scope, c.Action, c.RuleID, c.RuleName, c.Actor,
		nullableJSON(c.Before), nullableJSON(c.After), c.PrevHash, c.EventHash)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func nullableJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	return json.RawMessage(raw)
}

// ListRuleChanges 按时间倒序返回规则变更。limit<=0 用默认 200，上限 1000。
func (d *DB) ListRuleChanges(limit int) ([]InterceptRuleChange, error) {
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	rows, err := d.Query(`
SELECT id,ts,scope,action,rule_id,rule_name,actor,
       COALESCE(before::text,''), COALESCE(after::text,''), prev_hash,event_hash
FROM intercept_rule_changes ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InterceptRuleChange
	for rows.Next() {
		var c InterceptRuleChange
		var before, after string
		if err := rows.Scan(&c.ID, &c.Ts, &c.Scope, &c.Action, &c.RuleID, &c.RuleName, &c.Actor,
			&before, &after, &c.PrevHash, &c.EventHash); err != nil {
			return nil, err
		}
		if before != "" {
			c.Before = json.RawMessage(before)
		}
		if after != "" {
			c.After = json.RawMessage(after)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// VerifyRuleChangeChain 重算每条记录的哈希并比对 prev 衔接，返回首个断链位置（1-based 序号）。
// 全部一致返回 0。只承诺"篡改可发现"，不宣称绝对不可篡改。
func (d *DB) VerifyRuleChangeChain() (brokenAt int, total int, err error) {
	rows, err := d.Query(`SELECT COALESCE(scope,'command'),action,rule_id,rule_name,actor,
       COALESCE(before::text,''), COALESCE(after::text,''), prev_hash,event_hash
FROM intercept_rule_changes ORDER BY id ASC`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	prev := ""
	idx := 0
	for rows.Next() {
		idx++
		var c InterceptRuleChange
		var before, after string
		if err := rows.Scan(&c.Scope, &c.Action, &c.RuleID, &c.RuleName, &c.Actor,
			&before, &after, &c.PrevHash, &c.EventHash); err != nil {
			return 0, idx, err
		}
		if before != "" {
			c.Before = json.RawMessage(before)
		}
		if after != "" {
			c.After = json.RawMessage(after)
		}
		// prev 衔接：存储里的 prev_hash 必须等于上一条的 event_hash。
		if c.PrevHash != prev {
			return idx, idx, nil
		}
		if ruleChangeHash(&c) != c.EventHash {
			return idx, idx, nil
		}
		prev = c.EventHash
	}
	if err := rows.Err(); err != nil {
		return 0, idx, err
	}
	return 0, idx, nil
}
