package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// 后渗透账本的读写入口。对应 schema.sql §P 的四类实体 + 工件 + 绑定。
//
// 纪律（见 docs/能力.md）：
//   - 平台只登记外部 C2 句柄（c2_ref）与回显工件，不存可执行命令/连接本体；
//   - 凭据明文只在工具调用当时存在，DB 只留 ref + SHA-256 指纹；
//   - 来源任务 knowledge_revoked_at 非空时，其写入的实体对下游任务立即不可见
//     （撤销继承），恢复后重新可见——与 exploration_sources.go 同口径。
//
// 所有 List 方法都带 source revision 过滤：调用方传 includeRevoked=false
// 时，JOIN tasks 只取 knowledge_revoked_at IS NULL 的来源任务。

// PostexSession 是主机会话（与 HTTP cookie 会话正交）。
type PostexSession struct {
	ID              int64
	TaskID          int64
	SourceIntentID  sql.NullInt64
	Host            string
	AssetID         sql.NullInt64
	ParentSessionID sql.NullInt64
	UserName        string
	Privilege       string
	C2Ref           string
	State           string
	LastCheckin     sql.NullTime
	ExpiresAt       sql.NullTime
	RevokedAt       sql.NullTime
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// PostexCredential 只承载引用与指纹，没有原文字段。
type PostexCredential struct {
	ID             int64
	TaskID         int64
	SourceIntentID sql.NullInt64
	SessionID      sql.NullInt64
	Kind           string
	Scope          string
	Ref            string
	Fingerprint    string
	UsedForLateral bool
	RevokedAt      sql.NullTime
	CreatedAt      time.Time
}

// PostexFoothold 是持久化点，cleanup_state 由工具层流转，平台不执行清理。
type PostexFoothold struct {
	ID             int64
	TaskID         int64
	SourceIntentID sql.NullInt64
	SessionID      sql.NullInt64
	Mechanism      string
	TargetHost     string
	Location       string
	ExpiresAt      sql.NullTime
	CleanupState   string
	CleanupRef     string
	RevokedAt      sql.NullTime
	CreatedAt      time.Time
}

// PostexLoot 是外带回执，完整性靠 sha256_before/after + receipt_hash 判定。
type PostexLoot struct {
	ID              int64
	TaskID          int64
	SourceIntentID  sql.NullInt64
	SessionID       sql.NullInt64
	Kind            string
	Label           string
	SizeBytes       int64
	SHA256Before    string
	SHA256After     string
	Channel         string
	ReceiptHash     string
	RedactedPreview string
	CreatedAt       time.Time
}

// PostexArtifact 是工具侧派生的证据工件。
type PostexArtifact struct {
	ID            int64
	TaskID        int64
	SessionID     sql.NullInt64
	Kind          string
	CommandSHA256 string
	OutputSHA256  string
	BodyFile      string
	Provenance    []byte
	CreatedAt     time.Time
}

// PostexSummary 是汇总视图（前端能力状态卡的数据源）。
type PostexSummary struct {
	Enabled        bool
	Entries        int
	Sessions       int
	Footholds      int
	Credentials    int
	Loot           int
	PendingCleanup int
	Artifacts      int
	Webshells      int
}

// DirectPostexStores 说明来源任务是否仍可继承：来源任务被撤销知识时返回错误，
// 调用方应据此拒绝把该任务的后渗透实体作为下游规划输入。
func (d *DB) PostexSourceRevoked(taskID int64) (bool, error) {
	return d.KnowledgeRevoked(taskID)
}

// sourceVisibleClause 生成「来源任务未撤销」的 SQL 片段。
// 实体的 task_id 是写入它的任务；若该任务的知识被撤销，则实体不可继承。
const postexSourceVisible = `EXISTS (SELECT 1 FROM tasks t
    WHERE t.id = e.task_id AND t.deleted_at IS NULL AND t.knowledge_revoked_at IS NULL)`

// --- 会话 ---------------------------------------------------------------

func (d *DB) CreatePostexSession(taskID int64, sourceIntentID sql.NullInt64, host string, assetID sql.NullInt64, parentSessionID sql.NullInt64, userName, privilege, c2Ref string, expiresAt sql.NullTime) (*PostexSession, error) {
	if privilege == "" {
		privilege = "unknown"
	}
	var s PostexSession
	err := d.QueryRow(`
INSERT INTO postex_sessions
  (task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'active',$9)
RETURNING id, task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state,
          last_checkin, expires_at, revoked_at, created_at, updated_at`,
		taskID, sourceIntentID, host, assetID, parentSessionID, userName, privilege, c2Ref, expiresAt,
	).Scan(&s.ID, &s.TaskID, &s.SourceIntentID, &s.Host, &s.AssetID, &s.ParentSessionID,
		&s.UserName, &s.Privilege, &s.C2Ref, &s.State, &s.LastCheckin, &s.ExpiresAt, &s.RevokedAt,
		&s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// GetPostexSession 读取单条会话（不做撤销过滤：内部状态查询都要看得见）。
func (d *DB) GetPostexSession(id int64) (*PostexSession, error) {
	var s PostexSession
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state,
       last_checkin, expires_at, revoked_at, created_at, updated_at
FROM postex_sessions WHERE id=$1`, id,
	).Scan(&s.ID, &s.TaskID, &s.SourceIntentID, &s.Host, &s.AssetID, &s.ParentSessionID,
		&s.UserName, &s.Privilege, &s.C2Ref, &s.State, &s.LastCheckin, &s.ExpiresAt, &s.RevokedAt,
		&s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (d *DB) ListPostexSessions(taskID int64, includeRevoked bool) ([]PostexSession, error) {
	visible := postexSourceVisible
	if includeRevoked {
		visible = "TRUE"
	}
	rows, err := d.Query(`
SELECT id, task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state,
       last_checkin, expires_at, revoked_at, created_at, updated_at
FROM postex_sessions e
WHERE e.task_id=$1 AND `+visible+`
ORDER BY e.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexSession
	for rows.Next() {
		var s PostexSession
		if err := rows.Scan(&s.ID, &s.TaskID, &s.SourceIntentID, &s.Host, &s.AssetID, &s.ParentSessionID,
			&s.UserName, &s.Privilege, &s.C2Ref, &s.State, &s.LastCheckin, &s.ExpiresAt, &s.RevokedAt,
			&s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SetPostexSessionState 流转会话状态。revoked/expired 在设置时一并写 revoked_at，
// 便于工件升格判定时区分（verification.go 的 postex 升格路径）。
func (d *DB) SetPostexSessionState(id int64, state string) error {
	invalidating := state == "revoked" || state == "expired"
	return d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if invalidating {
			if _, err := tx.Exec(`UPDATE postex_sessions SET state=$2, revoked_at=COALESCE(revoked_at, now()) WHERE id=$1`, id, state); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`UPDATE postex_sessions SET state=$2 WHERE id=$1`, id, state); err != nil {
				return err
			}
		}
		// 会话撤销/过期会让该会话下所有 proof 工件失效——必须重算所有绑定了
		// 这些工件的 finding，否则 verified 会永久停在一条已关闭的会话上。
		if !invalidating {
			return nil
		}
		rows, err := tx.Query(`
SELECT DISTINCT b.finding_id FROM finding_postex_bindings b
JOIN postex_artifacts a ON a.id = b.artifact_id
WHERE a.session_id=$1`, id)
		if err != nil {
			return err
		}
		var affected []int64
		for rows.Next() {
			var fid int64
			if err := rows.Scan(&fid); err != nil {
				rows.Close()
				return err
			}
			affected = append(affected, fid)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, fid := range affected {
			if err := bumpEvidenceVersionTx(tx, fid); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DB) TouchPostexSessionCheckin(id int64, at time.Time) error {
	_, err := d.Exec(`UPDATE postex_sessions SET last_checkin=$2, state=CASE WHEN state='dead' THEN 'active' ELSE state END WHERE id=$1`, id, at)
	return err
}

// --- 凭据 ---------------------------------------------------------------

// CreatePostexCredential 只接收指纹与引用；调用方负责把明文 hash 好后传入，
// 明文绝不落库也不出现在返回值里。
func (d *DB) CreatePostexCredential(taskID int64, sourceIntentID sql.NullInt64, sessionID sql.NullInt64, kind, scope, ref, fingerprint string) (*PostexCredential, error) {
	var c PostexCredential
	err := d.QueryRow(`
INSERT INTO postex_credentials (task_id, source_intent_id, session_id, kind, scope, ref, fingerprint)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (task_id, fingerprint) DO UPDATE
  SET ref=EXCLUDED.ref, scope=EXCLUDED.scope
RETURNING id, task_id, source_intent_id, session_id, kind, scope, ref, fingerprint, used_for_lateral, revoked_at, created_at`,
		taskID, sourceIntentID, sessionID, kind, scope, ref, fingerprint,
	).Scan(&c.ID, &c.TaskID, &c.SourceIntentID, &c.SessionID, &c.Kind, &c.Scope, &c.Ref, &c.Fingerprint,
		&c.UsedForLateral, &c.RevokedAt, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) ListPostexCredentials(taskID int64, includeRevoked bool) ([]PostexCredential, error) {
	visible := postexSourceVisible
	if includeRevoked {
		visible = "TRUE"
	}
	rows, err := d.Query(`
SELECT id, task_id, source_intent_id, session_id, kind, scope, ref, fingerprint, used_for_lateral, revoked_at, created_at
FROM postex_credentials e
WHERE e.task_id=$1 AND `+visible+`
ORDER BY e.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexCredential
	for rows.Next() {
		var c PostexCredential
		if err := rows.Scan(&c.ID, &c.TaskID, &c.SourceIntentID, &c.SessionID, &c.Kind, &c.Scope, &c.Ref,
			&c.Fingerprint, &c.UsedForLateral, &c.RevokedAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) MarkPostexCredentialLateral(id int64) error {
	_, err := d.Exec(`UPDATE postex_credentials SET used_for_lateral=true WHERE id=$1`, id)
	return err
}

// --- 立足点 -------------------------------------------------------------

func (d *DB) CreatePostexFoothold(taskID int64, sourceIntentID sql.NullInt64, sessionID sql.NullInt64, mechanism, targetHost, location string, expiresAt sql.NullTime) (*PostexFoothold, error) {
	var f PostexFoothold
	err := d.QueryRow(`
INSERT INTO postex_footholds (task_id, source_intent_id, session_id, mechanism, target_host, location, expires_at)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, task_id, source_intent_id, session_id, mechanism, target_host, location, expires_at, cleanup_state, cleanup_ref, revoked_at, created_at`,
		taskID, sourceIntentID, sessionID, mechanism, targetHost, location, expiresAt,
	).Scan(&f.ID, &f.TaskID, &f.SourceIntentID, &f.SessionID, &f.Mechanism, &f.TargetHost, &f.Location,
		&f.ExpiresAt, &f.CleanupState, &f.CleanupRef, &f.RevokedAt, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (d *DB) ListPostexFootholds(taskID int64, includeRevoked bool) ([]PostexFoothold, error) {
	visible := postexSourceVisible
	if includeRevoked {
		visible = "TRUE"
	}
	rows, err := d.Query(`
SELECT id, task_id, source_intent_id, session_id, mechanism, target_host, location, expires_at, cleanup_state, cleanup_ref, revoked_at, created_at
FROM postex_footholds e
WHERE e.task_id=$1 AND `+visible+`
ORDER BY e.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexFoothold
	for rows.Next() {
		var f PostexFoothold
		if err := rows.Scan(&f.ID, &f.TaskID, &f.SourceIntentID, &f.SessionID, &f.Mechanism, &f.TargetHost,
			&f.Location, &f.ExpiresAt, &f.CleanupState, &f.CleanupRef, &f.RevokedAt, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SetPostexFootholdCleanup 登记清理状态（cleaned/failed/orphaned/pending）。
// 只改库，不在目标机执行任何清理动作。
func (d *DB) SetPostexFootholdCleanup(id int64, state string) error {
	_, err := d.Exec(`UPDATE postex_footholds SET cleanup_state=$2 WHERE id=$1`, id, state)
	return err
}

// OrphanPendingPostexFootholds Kill Switch 用：把待清理立足点标为 orphaned，
// 出清单人工处置，不自动去目标机执行清理。
func (d *DB) OrphanPendingPostexFootholds(taskID int64) (int64, error) {
	res, err := d.Exec(`UPDATE postex_footholds SET cleanup_state='orphaned'
WHERE task_id=$1 AND cleanup_state='pending'`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- 战利品 -------------------------------------------------------------

func (d *DB) CreatePostexLoot(taskID int64, sourceIntentID sql.NullInt64, sessionID sql.NullInt64, kind, label string, sizeBytes int64, shaBefore, shaAfter, channel, receiptHash, preview string) (*PostexLoot, error) {
	var l PostexLoot
	err := d.QueryRow(`
INSERT INTO postex_loot (task_id, source_intent_id, session_id, kind, label, size_bytes, sha256_before, sha256_after, channel, receipt_hash, redacted_preview)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
RETURNING id, task_id, source_intent_id, session_id, kind, label, size_bytes, sha256_before, sha256_after, channel, receipt_hash, redacted_preview, created_at`,
		taskID, sourceIntentID, sessionID, kind, label, sizeBytes, shaBefore, shaAfter, channel, receiptHash, preview,
	).Scan(&l.ID, &l.TaskID, &l.SourceIntentID, &l.SessionID, &l.Kind, &l.Label, &l.SizeBytes, &l.SHA256Before,
		&l.SHA256After, &l.Channel, &l.ReceiptHash, &l.RedactedPreview, &l.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (d *DB) ListPostexLoot(taskID int64, includeRevoked bool) ([]PostexLoot, error) {
	visible := postexSourceVisible
	if includeRevoked {
		visible = "TRUE"
	}
	rows, err := d.Query(`
SELECT id, task_id, source_intent_id, session_id, kind, label, size_bytes, sha256_before, sha256_after, channel, receipt_hash, redacted_preview, created_at
FROM postex_loot e
WHERE e.task_id=$1 AND `+visible+`
ORDER BY e.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexLoot
	for rows.Next() {
		var l PostexLoot
		if err := rows.Scan(&l.ID, &l.TaskID, &l.SourceIntentID, &l.SessionID, &l.Kind, &l.Label, &l.SizeBytes,
			&l.SHA256Before, &l.SHA256After, &l.Channel, &l.ReceiptHash, &l.RedactedPreview, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// --- 工件与绑定 ---------------------------------------------------------

func (d *DB) CreatePostexArtifact(taskID int64, sessionID sql.NullInt64, kind, commandSHA256, outputSHA256, bodyFile string, provenance []byte) (*PostexArtifact, error) {
	if len(provenance) == 0 {
		provenance = []byte("{}")
	}
	var a PostexArtifact
	err := d.QueryRow(`
INSERT INTO postex_artifacts (task_id, session_id, kind, command_sha256, output_sha256, body_file, provenance)
VALUES ($1,$2,$3,$4,$5,$6,$7)
RETURNING id, task_id, session_id, kind, command_sha256, output_sha256, body_file, provenance, created_at`,
		taskID, sessionID, kind, commandSHA256, outputSHA256, bodyFile, provenance,
	).Scan(&a.ID, &a.TaskID, &a.SessionID, &a.Kind, &a.CommandSHA256, &a.OutputSHA256, &a.BodyFile,
		&a.Provenance, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// BindPostexArtifact 绑定工件到 finding。role 由白名单约束（与 proofRoles 同源）。
// 绑定成功后立刻走唯一记账点重算证据等级，让 proof/verification 绑定即时把
// finding 升为 verified；重复绑定（ON CONFLICT DO NOTHING 未插入）不触发重算。
func (d *DB) BindPostexArtifact(findingID, artifactID int64, role string) error {
	return d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`
INSERT INTO finding_postex_bindings (finding_id, artifact_id, role) VALUES ($1,$2,$3)
ON CONFLICT DO NOTHING`, findingID, artifactID, role)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

// GetPostexArtifact 按 id 取单条工件（限本任务，防止跨任务读取正文）。
func (d *DB) GetPostexArtifact(taskID, artifactID int64) (*PostexArtifact, error) {
	var a PostexArtifact
	err := d.QueryRow(`
SELECT id, task_id, session_id, kind, command_sha256, output_sha256, body_file, provenance, created_at
FROM postex_artifacts WHERE task_id=$1 AND id=$2`, taskID, artifactID,
	).Scan(&a.ID, &a.TaskID, &a.SessionID, &a.Kind, &a.CommandSHA256, &a.OutputSHA256,
		&a.BodyFile, &a.Provenance, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListPostexArtifacts 列出工件；finding 非 nil 时只列绑定到该 finding 的。
func (d *DB) ListPostexArtifacts(taskID int64, findingID *int64) ([]PostexArtifact, error) {
	query := `
SELECT id, task_id, session_id, kind, command_sha256, output_sha256, body_file, provenance, created_at
FROM postex_artifacts e `
	var args []any
	if findingID != nil {
		query += `WHERE e.task_id=$1 AND EXISTS (SELECT 1 FROM finding_postex_bindings b
            WHERE b.artifact_id=e.id AND b.finding_id=$2) `
		args = append(args, taskID, *findingID)
	} else {
		query += `WHERE e.task_id=$1 `
		args = append(args, taskID)
	}
	query += `ORDER BY e.id`
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexArtifact
	for rows.Next() {
		var a PostexArtifact
		if err := rows.Scan(&a.ID, &a.TaskID, &a.SessionID, &a.Kind, &a.CommandSHA256, &a.OutputSHA256,
			&a.BodyFile, &a.Provenance, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UnbindPostexArtifact 解绑单条并在同一事务内触发证据重算：删掉唯一 proof 绑定后
// finding 自动降级，调用方无需（也不应）再手动补一次 recompute。
func (d *DB) UnbindPostexArtifact(findingID, artifactID int64, role string) error {
	return d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM finding_postex_bindings WHERE finding_id=$1 AND artifact_id=$2 AND role=$3`,
			findingID, artifactID, role)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

// --- 汇总 ---------------------------------------------------------------

// PostexSummaryForTask 汇总视图。entries 由调用方（API 层）从
// observed_endpoints ∩ probe 计算——那是前端实测入口，不属于本表账本。
func (d *DB) PostexSummaryForTask(taskID int64) (*PostexSummary, error) {
	var s PostexSummary
	err := d.QueryRow(`
SELECT
  (SELECT count(*) FROM postex_sessions WHERE task_id=$1),
  (SELECT count(*) FROM postex_footholds WHERE task_id=$1),
  (SELECT count(*) FROM postex_credentials WHERE task_id=$1),
  (SELECT count(*) FROM postex_loot WHERE task_id=$1),
  (SELECT count(*) FROM postex_footholds WHERE task_id=$1 AND cleanup_state='pending'),
  (SELECT count(*) FROM postex_artifacts WHERE task_id=$1),
  (SELECT count(*) FROM postex_webshells WHERE task_id=$1)`, taskID,
	).Scan(&s.Sessions, &s.Footholds, &s.Credentials, &s.Loot, &s.PendingCleanup, &s.Artifacts, &s.Webshells)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// --- 三图显式边（方案 §3.4）--------------------------------------------

// PostexEdge 是一条方向敏感的关系边。
type PostexEdge struct {
	ID             int64
	TaskID         int64
	SrcKind        string
	SrcID          int64
	Rel            string
	DstKind        string
	DstID          int64
	SourceIntentID sql.NullInt64
	ArtifactID     sql.NullInt64
	Note           string
	CreatedAt      time.Time
}

// AddPostexEdge 写入一条边（幂等）。source_intent_id / artifact_id 是边的证据锚点：
// 无工件的边是假设，前向遍历时不会把它当「已证实可达」。
func (d *DB) AddPostexEdge(taskID int64, srcKind string, srcID int64, rel, dstKind string, dstID int64, sourceIntentID sql.NullInt64, artifactID sql.NullInt64, note string) error {
	_, err := d.Exec(`
INSERT INTO postex_edges (task_id, src_kind, src_id, rel, dst_kind, dst_id, source_intent_id, artifact_id, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (task_id, src_kind, src_id, rel, dst_kind, dst_id) DO NOTHING`,
		taskID, srcKind, srcID, rel, dstKind, dstID, sourceIntentID, artifactID, note)
	return err
}

// ListPostexEdges 列出任务全部边（前端/报告可视化用）。
func (d *DB) ListPostexEdges(taskID int64) ([]PostexEdge, error) {
	rows, err := d.Query(`
SELECT id, task_id, src_kind, src_id, rel, dst_kind, dst_id, source_intent_id, artifact_id, note, created_at
FROM postex_edges WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexEdge
	for rows.Next() {
		var e PostexEdge
		if err := rows.Scan(&e.ID, &e.TaskID, &e.SrcKind, &e.SrcID, &e.Rel, &e.DstKind, &e.DstID,
			&e.SourceIntentID, &e.ArtifactID, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ReachStep 是前向可达性遍历的一步。ArtifactID 为 0 表示该跳只有假设边、无工件支撑。
type ReachStep struct {
	Rel        string
	DstKind    string
	DstID      int64
	ViaNote    string
	ArtifactID int64
}

// ReachableFrom 从 (kind,id) 出发沿指定关系做前向 BFS。
//
// 方向纪律（方案 §3.4）：can_reach / spawns 按边的 src→dst 前向扩展；
// grants / derived_from 凭据边严格单向——只从凭据流向它被授予的资产/身份，
// 绝不反向回放（拿到 A 的 hash 不等于能开 B，除非有 B→… 的正向边）。
//
// artifactOnly=true 时只走有 artifact_id 的边（已证实可达），用于收敛判据
// 「所有 can_reach 目标须有 confirmed session 或带工件的 negated cell」。
func (d *DB) ReachableFrom(taskID int64, srcKind string, srcID int64, rels []string, artifactOnly bool, maxHops int) (map[int64][]ReachStep, error) {
	if len(rels) == 0 {
		return nil, nil
	}
	if maxHops <= 0 {
		maxHops = 8
	}
	// 用参数化数组避免拼接 SQL；rels 是内部常量集合，无注入风险。
	relList := "{" + strings.Join(rels, ",") + "}"
	artifactGuard := ""
	if artifactOnly {
		artifactGuard = " AND artifact_id IS NOT NULL"
	}
	rows, err := d.Query(`
WITH RECURSIVE walk AS (
  SELECT $2::text AS kind, $3::bigint AS id, 0 AS depth
  UNION ALL
  SELECT e.dst_kind, e.dst_id, w.depth+1
  FROM walk w JOIN postex_edges e
    ON e.task_id=$1 AND e.src_kind=w.kind AND e.src_id=w.id
    AND e.rel = ANY($4::text[]) `+artifactGuard+`
  WHERE w.depth < $5
)
SELECT DISTINCT w.kind, w.id, w.depth FROM walk w WHERE w.depth > 0
ORDER BY w.depth, w.kind, w.id`, taskID, srcKind, srcID, relList, maxHops)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]ReachStep{}
	for rows.Next() {
		var kind string
		var id int64
		var depth int
		if err := rows.Scan(&kind, &id, &depth); err != nil {
			return nil, err
		}
		out[id] = append(out[id], ReachStep{DstKind: kind, DstID: id})
	}
	// 对每条可达目标，回填到达它的边的 rel/工件（取第一条，确定性）。
	for id, steps := range out {
		var rel string
		var dstKind string
		var note string
		var artID sql.NullInt64
		err := d.QueryRow(`
SELECT e.rel, e.dst_kind, e.note, e.artifact_id
FROM postex_edges e
WHERE e.task_id=$1 AND e.dst_id=$2 AND e.rel = ANY($3::text[])
ORDER BY e.id LIMIT 1`, taskID, id, relList).Scan(&rel, &dstKind, &note, &artID)
		if err == nil {
			a := int64(0)
			if artID.Valid {
				a = artID.Int64
			}
			for i := range steps {
				steps[i].Rel = rel
				steps[i].DstKind = dstKind
				steps[i].ViaNote = note
				steps[i].ArtifactID = a
			}
			out[id] = steps
		}
	}
	return out, rows.Err()
}

// CredentialsGranting 反向查询「哪些凭据能开目标资产/身份」。
// 注意这是只读反查（回答「手上哪把钥匙配这把锁」），不是沿凭据边反向扩展——
// 前向遍历仍严格单向，避免把「有目标」误当成「有权限」。
func (d *DB) CredentialsGranting(taskID int64, dstKind string, dstID int64) ([]PostexEdge, error) {
	rows, err := d.Query(`
SELECT id, task_id, src_kind, src_id, rel, dst_kind, dst_id, source_intent_id, artifact_id, note, created_at
FROM postex_edges
WHERE task_id=$1 AND dst_kind=$2 AND dst_id=$3 AND rel='grants'
ORDER BY id`, taskID, dstKind, dstID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PostexEdge
	for rows.Next() {
		var e PostexEdge
		if err := rows.Scan(&e.ID, &e.TaskID, &e.SrcKind, &e.SrcID, &e.Rel, &e.DstKind, &e.DstID,
			&e.SourceIntentID, &e.ArtifactID, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
