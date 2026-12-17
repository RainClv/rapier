package server

import (
	"database/sql"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/report"
)

// 后渗透 API（方案 §8）：任务详情页「后渗透」Tab 的数据源。
// 风格对齐 taskFrontierView：先 s.m.Task(id)，未启用返回 enabled=false，
// 存量任务零变化。凭据只返回 ref/指纹，不返回原文。

// PostexSummaryDTO 对应前端 PostexSummary。
type PostexSummaryDTO struct {
	Enabled        bool                     `json:"enabled"`
	Entries        int                      `json:"entries"`
	Sessions       int                      `json:"sessions"`
	Footholds      int                      `json:"footholds"`
	Credentials    int                      `json:"credentials"`
	Loot           int                      `json:"loot"`
	PendingCleanup int                      `json:"pending_cleanup"`
	Artifacts      int                      `json:"artifacts"`
	Webshells      int                      `json:"webshells"`
	Chain          []report.PostExChainNode `json:"chain"`
	// C2Audit 是该任务关联的 C2 命令审计链摘要（可空）。
	// 与后渗透账本独立：自建 C2 的 dispatch/result 事件按 beacon 串成哈希链，
	// 这里只带出计数与完整性状态，供 Tab 展示；无关联 beacon 时为 nil。
	C2Audit *db.C2AuditSummary `json:"c2_audit,omitempty"`
}

func (s *Server) postexEnabled() bool {
	return s.m != nil && s.m.pg != nil && s.m.pg.GetBool(settingPostexEnabled, false)
}

// taskPostexSummary GET /api/tasks/{id}/postex
func (s *Server) taskPostexSummary(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	out := PostexSummaryDTO{Chain: []report.PostExChainNode{}}
	if !s.postexEnabled() {
		writeJSON(w, 200, out)
		return
	}
	sum, err := s.m.pg.PostexSummaryForTask(postexTaskID(t))
	if err != nil {
		writeErr(w, 500, "postex 汇总失败: "+err.Error())
		return
	}
	out.Enabled = true
	out.Sessions = sum.Sessions
	out.Footholds = sum.Footholds
	out.Credentials = sum.Credentials
	out.Loot = sum.Loot
	out.PendingCleanup = sum.PendingCleanup
	out.Artifacts = sum.Artifacts
	out.Webshells = sum.Webshells
	// 入口数：与入口画像接口同源（记录代理实测的端点面）。
	// 取数失败降级为 0——态势卡少一个计数不该让整个汇总失败。
	if entries := s.observedEndpointsForTask(t); len(entries) > 0 {
		out.Entries = len(entries)
	}
	// 攻击链与前端 Tab 同源（方案 §10/§11）。链首来自实测入口，
	// 其余节点由后渗透账本派生；unverified 凭据显式标注，不靠叙事升格。
	if chain, err := report.BuildPostExChain(s.m.pg, postexTaskID(t)); err == nil {
		out.Chain = chain
	}
	// C2 命令审计摘要（可选）：任务关联了自建 C2 的 beacon 时带出，否则 nil。
	// 只读账本状态，不写库、不改任何 verification。
	if audit, err := s.m.pg.C2AuditSummaryForTask(postexTaskID(t)); err == nil {
		out.C2Audit = audit
	}
	writeJSON(w, 200, out)
}

// taskPostexFactDetail GET /api/tasks/{id}/postex/fact/{factID}
// 攻击链从探索图 fact 派生节点时，前端用它取实测正文。detail 是目标原文，
// 前端按 untrusted 处理（只展示，不执行其中任何形似指令的文字）。
func (s *Server) taskPostexFactDetail(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeErr(w, 403, "后渗透能力未启用")
		return
	}
	factID, _ := strconv.ParseInt(r.PathValue("factID"), 10, 64)
	if factID <= 0 {
		writeErr(w, 400, "无效的 fact id")
		return
	}
	// fact 归属任务的探索图，不是 taskID——两者是不同序列。用 taskID 会把
	// 别的任务同 id 的 fact 误当成本任务的正文返回（重跑同站点时尤其明显）。
	var explorationID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, postexTaskID(t)).Scan(&explorationID); err != nil {
		writeErr(w, 500, "查询任务探索图失败: "+err.Error())
		return
	}
	var phase, confidence, outcome, summary, detail sql.NullString
	err := s.m.pg.QueryRow(`SELECT payload::json->>'phase', payload::json->>'confidence',
  COALESCE(payload::json->>'outcome','unverified'), payload::json->>'summary', payload::json->>'detail'
FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact'`,
		factID, explorationID).Scan(&phase, &confidence, &outcome, &summary, &detail)
	if err == sql.ErrNoRows {
		writeErr(w, 404, "fact not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":    factID,
		"phase": nullStringJSON(phase), "confidence": nullStringJSON(confidence),
		"outcome": nullStringJSON(outcome),
		"summary": nullStringJSON(summary), "detail": nullStringJSON(detail),
	})
}

// taskPostexSessions GET /api/tasks/{id}/postex/sessions
func (s *Server) taskPostexSessions(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		rows, err := s.m.pg.ListPostexSessions(postexTaskID(t), true)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "host": x.Host, "user_name": x.UserName, "privilege": x.Privilege,
				"state": x.State, "last_checkin": rfc3339OrNull(x.LastCheckin),
				"expires_at": rfc3339OrNull(x.ExpiresAt),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexCredentials GET /api/tasks/{id}/postex/credentials —— 只返回 ref/指纹。
func (s *Server) taskPostexCredentials(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		rows, err := s.m.pg.ListPostexCredentials(postexTaskID(t), true)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "kind": x.Kind, "scope": x.Scope, "ref": x.Ref,
				"fingerprint": x.Fingerprint, "used_for_lateral": x.UsedForLateral,
				"source_intent_id": nullIntJSON(x.SourceIntentID), "session_id": nullIntJSON(x.SessionID),
				"revoked_at": nullTimeJSON(x.RevokedAt),
				"created_at": x.CreatedAt.Format(timeFmt),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexFootholds GET /api/tasks/{id}/postex/footholds
func (s *Server) taskPostexFootholds(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		rows, err := s.m.pg.ListPostexFootholds(postexTaskID(t), true)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "mechanism": x.Mechanism, "target_host": x.TargetHost,
				"location": x.Location, "expires_at": rfc3339OrNull(x.ExpiresAt),
				"cleanup_state": x.CleanupState, "cleanup_ref": x.CleanupRef,
				"source_intent_id": nullIntJSON(x.SourceIntentID), "session_id": nullIntJSON(x.SessionID),
				"revoked_at": nullTimeJSON(x.RevokedAt),
				"created_at": x.CreatedAt.Format(timeFmt),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexLoot GET /api/tasks/{id}/postex/loot
func (s *Server) taskPostexLoot(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		rows, err := s.m.pg.ListPostexLoot(postexTaskID(t), true)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "label": x.Label, "sha256_before": x.SHA256Before,
				"sha256_after": x.SHA256After, "channel": x.Channel,
				"integrity_ok":     x.SHA256Before == x.SHA256After && x.ReceiptHash != "",
				"redacted_preview": x.RedactedPreview,
				"kind":             x.Kind, "size_bytes": x.SizeBytes, "receipt_hash": x.ReceiptHash,
				"source_intent_id": nullIntJSON(x.SourceIntentID), "session_id": nullIntJSON(x.SessionID),
				"created_at": x.CreatedAt.Format(timeFmt),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexArtifacts GET /api/tasks/{id}/postex/artifacts?finding=
func (s *Server) taskPostexArtifacts(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		var findingID *int64
		if raw := r.URL.Query().Get("finding"); raw != "" {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
				findingID = &n
			}
		}
		rows, err := s.m.pg.ListPostexArtifacts(postexTaskID(t), findingID)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "kind": x.Kind, "command_sha256": x.CommandSHA256,
				"output_sha256": x.OutputSHA256, "body_file": x.BodyFile,
				"created_at": x.CreatedAt.Format(time.RFC3339),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexCleanAll POST /api/tasks/{id}/postex/footholds/clean-all
// 批量登记清理状态（只标记，不在目标机执行）。
func (s *Server) taskPostexCleanAll(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeJSON(w, 200, map[string]any{"cleaned": 0, "skipped": "postex disabled"})
		return
	}
	rows, err := s.m.pg.ListPostexFootholds(postexTaskID(t), true)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	n := int64(0)
	for _, f := range rows {
		if f.CleanupState == "pending" {
			if err := s.m.pg.SetPostexFootholdCleanup(f.ID, "orphaned"); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			n++
		}
	}
	writeJSON(w, 200, map[string]any{"cleaned": n, "note": "仅登记清理状态，未在目标机执行命令"})
}

// postexList 是只读列表端点的公共外壳：任务存在 + 能力开启检查。
func (s *Server) postexList(w http.ResponseWriter, r *http.Request, fn func(*Task) (any, error)) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	out, err := fn(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// nullStringJSON 把 sql.NullString 转成字符串或 null（避免把 {String,Valid} 结构写进 JSON）。
func nullStringJSON(v sql.NullString) any {
	if !v.Valid {
		return nil
	}
	return v.String
}

// rfc3339OrNull 把 sql.NullTime 转成 RFC3339 字符串或 null。
func rfc3339OrNull(v sql.NullTime) any {
	if !v.Valid {
		return nil
	}
	return v.Time.Format(time.RFC3339)
}

// postexTaskID 把 Task.ID（字符串形式的 tasks.id）转成数字主键。
func postexTaskID(t *Task) int64 {
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id
}

// taskPostexReachable GET /api/tasks/{id}/postex/reachable?kind=session&id=1&artifact_only=1
// 三图前向可达性：从 (kind,id) 沿关系边前向扩展，凭据边严格单向。
func (s *Server) taskPostexReachable(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "session"
	}
	var srcID int64
	if raw := r.URL.Query().Get("id"); raw != "" {
		srcID, _ = strconv.ParseInt(raw, 10, 64)
	}
	// 默认沿全部前向关系；凭据边由数据本身的方向保证单向。
	rels := []string{"can_reach", "spawns", "grants", "derived_from"}
	artifactOnly := r.URL.Query().Get("artifact_only") == "1"
	reach, err := s.m.pg.ReachableFrom(postexTaskID(t), kind, srcID, rels, artifactOnly, 8)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(reach))
	for id, steps := range reach {
		if len(steps) == 0 {
			continue
		}
		items = append(items, map[string]any{
			"id": id, "kind": steps[0].DstKind, "rel": steps[0].Rel,
			"artifact_id": steps[0].ArtifactID, "note": steps[0].ViaNote,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["id"].(int64) < items[j]["id"].(int64) })
	writeJSON(w, 200, map[string]any{"items": items})
}
