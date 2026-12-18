package server

// 治理 API（JWT 保护）：授权凭证、自治档位、HMAC 验签状态、finding 模板库。
// 治理链事件列表/因果/验链的路由在 server.go 单独注册（见 governance_api.go）。

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/internal/governance"
	"github.com/RainClv/rapier/pkg/db"
)

// mustJSON / mustJSONString 把治理快照编成 JSONB 字节。编失败返回 nil（空快照），
// 治理链写入 best-effort，不因快照序列化失败阻断业务操作。
func govJSONBytes(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func govJSONString(v string) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (s *Server) registerGovernanceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/governance/authorization/{taskID}", s.govGetAuthorization)
	mux.HandleFunc("POST /api/governance/authorization", s.govSaveAuthorization)
	mux.HandleFunc("GET /api/governance/autonomy", s.govGetAutonomy)
	mux.HandleFunc("PUT /api/governance/autonomy", s.govSetAutonomy)
	mux.HandleFunc("GET /api/governance/signature-status", s.govSignatureStatus)
	mux.HandleFunc("GET /api/governance/liveness/{taskID}", s.governanceLiveness)
}

// govGetAuthorization GET /api/governance/authorization/{taskID}
func (s *Server) govGetAuthorization(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	a, err := pg.GetAuthorizationForTask(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeJSON(w, 200, map[string]any{"bound": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"bound": true, "authorization": json.RawMessage(db.MarshalAuthForAPI(a)),
		"statement": pg.AuthorizationStatementForTask(taskID),
	})
}

// govSaveAuthorization POST /api/governance/authorization
func (s *Server) govSaveAuthorization(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req governance.Authorization
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.TaskID) == "" {
		writeErr(w, 400, "task_id 不能为空")
		return
	}
	saved, err := pg.SaveAuthorization(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 授权凭证写入也入治理链（caused_by 自动连当前链尾）。
	ev := &db.GovernanceEvent{
		Kind: db.GovConfigChanged, Scope: db.GovScopeTask, Ref: "authorization:" + req.TaskID,
		Actor: ruleChangeActor(r), After: govJSONBytes(saved), Detail: "保存授权凭证 " + req.DocumentRef,
	}
	if err := pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
		log.Printf("[governance] 授权凭证入链失败 task=%s: %v", req.TaskID, err)
	}
	writeJSON(w, 200, map[string]any{"authorization": json.RawMessage(db.MarshalAuthForAPI(saved))})
}

// govGetAutonomy GET /api/governance/autonomy
func (s *Server) govGetAutonomy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	level := pg.AutonomyLevel()
	writeJSON(w, 200, map[string]any{"autonomy": governance.NormalizeAutonomy(level), "raw": level})
}

// govSetAutonomy PUT /api/governance/autonomy  body: {"autonomy":"manual|smart|autonomous"}
func (s *Server) govSetAutonomy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Autonomy string `json:"autonomy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	level := governance.NormalizeAutonomy(req.Autonomy)
	old := pg.AutonomyLevel()
	if level == governance.NormalizeAutonomy(old) && strings.EqualFold(req.Autonomy, level) {
		writeJSON(w, 200, map[string]any{"autonomy": level})
		return
	}
	if err := pg.SetSetting(db.SettingAutonomy, level); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 档位变更后清空进程内抗疲劳计数：旧档位累计的连续放行次数对新档位无意义，
	// 不清会让新档位的第一次判定直接撞上疲劳阈值被强制回问。
	judgeFatigue.Reset()
	ev := &db.GovernanceEvent{
		Kind: db.GovConfigChanged, Scope: db.GovScopeConfig, Ref: db.SettingAutonomy,
		Actor: ruleChangeActor(r), Before: json.RawMessage(govJSONString(old)), After: json.RawMessage(govJSONString(level)),
	}
	if err := pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
		log.Printf("[governance] 自治档位变更入链失败: %v", err)
	}
	writeJSON(w, 200, map[string]any{"autonomy": level})
}

// govSignatureStatus GET /api/governance/signature-status —— HMAC 是否启用 + 治理链完整性。
func (s *Server) govSignatureStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	v, ok, _ := pg.GetSetting("audit_hmac_key")
	brokenAt, total, err := pg.VerifyGovernanceChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"hmac_enabled": ok && strings.TrimSpace(v) != "",
		"chain_ok":     brokenAt == 0, "broken_at": brokenAt, "total": total,
	})
}

// recordConfigChanges 把一次系统设置写入中真正变化的 key 逐条写 config.changed。
// 敏感键（key/secret/token/password）只记"已变更"，不把明文写进治理链。
func (s *Server) recordConfigChanges(r *http.Request, before map[string]string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	after, err := s.m.pg.SnapshotSettings()
	if err != nil {
		log.Printf("[governance] 配置快照失败: %v", err)
		return
	}
	diff := db.DiffSettings(before, after)
	if len(diff) == 0 {
		return
	}
	actor := ruleChangeActor(r)
	for key, pair := range diff {
		beforeVal, afterVal := pair[0], pair[1]
		if configKeySensitive(key) {
			beforeVal, afterVal = "[redacted]", "[redacted]"
		}
		ev := &db.GovernanceEvent{
			Kind: db.GovConfigChanged, Scope: db.GovScopeConfig, Ref: key,
			Actor:  actor,
			Before: []byte(govJSONString(beforeVal)), After: []byte(govJSONString(afterVal)),
			Detail: "系统设置变更",
		}
		if err := s.m.pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
			log.Printf("[governance] 配置变更入链失败 key=%s: %v", key, err)
		}
	}
}

// configKeySensitive 判断配置键是否含敏感值，敏感值不进治理链。
func configKeySensitive(key string) bool {
	k := strings.ToLower(key)
	for _, token := range []string{"key", "secret", "token", "password", "passwd", "credential"} {
		if strings.Contains(k, token) {
			return true
		}
	}
	return false
}

// --- finding 模板库 CRUD（治理 API 的一部分，报告复用措辞）---

func (s *Server) govListFindingTemplates(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListFindingTemplates(false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.FindingTemplate{}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) govUpsertFindingTemplate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var t db.FindingTemplate
	if err := decode(r, &t); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(t.Key) == "" {
		writeErr(w, 400, "key 不能为空")
		return
	}
	out, err := pg.UpsertFindingTemplate(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ev := &db.GovernanceEvent{
		Kind: db.GovConfigChanged, Scope: db.GovScopeConfig, Ref: "finding_template:" + t.Key,
		Actor: ruleChangeActor(r), After: govJSONBytes(out), Detail: " upsert finding 模板",
	}
	if err := pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
		log.Printf("[governance] 模板变更入链失败 key=%s: %v", t.Key, err)
	}
	writeJSON(w, 200, out)
}

func (s *Server) govDeleteFindingTemplate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad template id")
		return
	}
	if err := pg.DeleteFindingTemplate(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ev := &db.GovernanceEvent{
		Kind: db.GovConfigChanged, Scope: db.GovScopeConfig, Ref: "finding_template#" + strconv.FormatInt(id, 10),
		Actor: ruleChangeActor(r), Detail: "删除 finding 模板",
	}
	if err := pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
		log.Printf("[governance] 模板删除入链失败 id=%d: %v", id, err)
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}
