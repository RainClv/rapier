package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/governance"
)

// 治理能力的 DB 入口（v4 P0）。纯逻辑在 internal/governance，本文件只做持久化。

// --- 授权凭证 ------------------------------------------------------------

// SaveAuthorization 写入授权凭证并固化其哈希。
func (d *DB) SaveAuthorization(a governance.Authorization) (*governance.Authorization, error) {
	a.AuthHash = "" // 由本层统一计算，不接受外部传入
	if a.CreatedAt <= 0 {
		a.CreatedAt = time.Now().Unix()
	}
	hash := governance.AuthorizationHash(a) // 必须在 CreatedAt 定稿后计算，读回才能对上
	var id int64
	err := d.QueryRow(`
INSERT INTO task_authorizations (task_id, document_ref, authorizer, scope_text, scope_assets, window_start, window_end, approver_sig, auth_hash, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,to_timestamp($10))
RETURNING id`, a.TaskID, a.DocumentRef, a.Authorizer, a.ScopeText, a.ScopeAssets,
		a.WindowStart, a.WindowEnd, a.ApproverSig, hash, a.CreatedAt).Scan(&id)
	if err != nil {
		return nil, err
	}
	a.ID = id
	a.AuthHash = hash
	return &a, nil
}

// GetAuthorizationForTask 取某任务最新一条授权凭证。
func (d *DB) GetAuthorizationForTask(taskID string) (*governance.Authorization, error) {
	var a governance.Authorization
	var created time.Time
	var hash string
	var assetsRaw string
	err := d.QueryRow(`
SELECT id, task_id, document_ref, authorizer, scope_text, scope_assets::text, window_start, window_end, approver_sig, auth_hash, created_at
FROM task_authorizations WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, taskID,
	).Scan(&a.ID, &a.TaskID, &a.DocumentRef, &a.Authorizer, &a.ScopeText, &assetsRaw,
		&a.WindowStart, &a.WindowEnd, &a.ApproverSig, &hash, &created)
	a.ScopeAssets = parseTextArray(assetsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.CreatedAt = created.Unix()
	// 校验固化哈希未被改动（篡改可发现）。
	if hash != governance.AuthorizationHash(a) {
		return nil, errors.New("authorization hash mismatch: record tampered")
	}
	a.AuthHash = hash
	return &a, nil
}

// --- 审计 HMAC -----------------------------------------------------------

// SetAuditSignature 给一条审计事件写签名（追加时用，配合 governance.SignEvent）。
func (d *DB) SetAuditSignature(eventID int64, sig string) error {
	_, err := d.Exec(`UPDATE audit_events SET signature=$2 WHERE id=$1`, eventID, sig)
	return err
}

// ListAuditChainAfter 游标分批：返回 id > after 的最多 limit 条，按 id 升序。
// 取代原硬截 5000 的做法，配合游标可分批读完任意长度链。
func (d *DB) ListAuditChainAfter(taskID string, after int64, limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	rows, err := d.Query(`
SELECT id, ts, COALESCE(task_id,''), COALESCE(intent_id,0), correlation_id, kind,
       COALESCE(model_call_id,''), COALESCE(tool_call_id,''), COALESCE(approval_id,0),
       COALESCE(result_hash,''), prev_hash, event_hash, COALESCE(detail::text,''), COALESCE(signature,'')
FROM audit_events WHERE task_id=$1 AND id>$2 ORDER BY id LIMIT $3`, taskID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.Ts, &e.TaskID, &e.IntentID, &e.CorrelationID, &e.Kind,
			&e.ModelCallID, &e.ToolCallID, &e.ApprovalID, &e.ResultHash,
			&e.PrevHash, &e.EventHash, &e.Detail, &e.Signature); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- MCP hash pin --------------------------------------------------------

// PinMCPTool 固化一个 MCP 工具定义的 hash（首次发现时调用）。
func (d *DB) PinMCPTool(serverID, toolName, definitionHash string) error {
	_, err := d.Exec(`
UPDATE mcp_tools_cache SET definition_hash=$3, pinned_hash=$3, drift_detected=false
WHERE server_id=$1 AND tool_name=$2`, serverID, toolName, definitionHash)
	return err
}

// CheckMCPDrift 比对当前定义 hash 与 pinned hash，不一致则标 drift_detected 并返回 true。
func (d *DB) CheckMCPDrift(serverID, toolName, definitionHash string) (bool, error) {
	var pinned string
	err := d.QueryRow(`SELECT pinned_hash FROM mcp_tools_cache WHERE server_id=$1 AND tool_name=$2`,
		serverID, toolName).Scan(&pinned)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // 未 pin 过：由调用方决定是否 pin
	}
	if err != nil {
		return false, err
	}
	drift := pinned != "" && pinned != definitionHash
	if drift {
		_, err = d.Exec(`UPDATE mcp_tools_cache SET definition_hash=$3, drift_detected=true WHERE server_id=$1 AND tool_name=$2`,
			serverID, toolName, definitionHash)
	}
	return drift, err
}

// --- Secret 访问审计 -----------------------------------------------------

// LogSecretAccess 记一次凭据访问（读/轮换/封解封）。
func (d *DB) LogSecretAccess(ref, action, actor string, ok bool) error {
	_, err := d.Exec(`INSERT INTO secret_access_log(ref, action, actor, ok) VALUES ($1,$2,$3,$4)`,
		ref, action, actor, ok)
	return err
}

// --- 自治档位（存 settings KV，读在 governance 层归一）------------------

const SettingAutonomy = "agent_autonomy"

func (d *DB) AutonomyLevel() string {
	v, ok, err := d.GetSetting(SettingAutonomy)
	if err != nil || !ok {
		return governance.AutonomySmart // 默认 smart，存量行为不因缺省值改变
	}
	return v
}

// --- 报告授权声明 --------------------------------------------------------

// AuthorizationStatementForTask 给报告用：绑定了授权凭证才生成声明，
// 无凭证返回空串——报告不输出该段，存量行为零变化。
func (d *DB) AuthorizationStatementForTask(taskID string) string {
	a, err := d.GetAuthorizationForTask(taskID)
	if err != nil || a == nil {
		return ""
	}
	return governance.AuthorizationStatement(*a)
}

// MarshalAuthForAPI 把授权凭证编成 API DTO json（不含敏感原文，只有 hash）。
func MarshalAuthForAPI(a *governance.Authorization) []byte {
	if a == nil {
		return []byte("null")
	}
	b, _ := json.Marshal(a)
	return b
}

// parseTextArray 解析 PostgreSQL text[] 的 ::text 输出（形如 {a,b,"c,d"}）。
// 本项目授权目标里的域名/IP/CIDR 不含逗号引号，做轻量解析即可。
func parseTextArray(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "NULL" {
		return []string{}
	}
	raw = strings.TrimSuffix(strings.TrimPrefix(raw, "{"), "}")
	if raw == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.Trim(p, `"`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
