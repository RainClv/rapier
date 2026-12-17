package server

// 治理链只读 API：列表、因果展开、验链状态。治理事件由各写入点 best-effort 追加，
// 这里只读取证，不改任何状态。

import (
	"net/http"
	"strconv"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// governanceEvents GET /api/governance/events?limit=&scope=&kind=
// 返回治理事件列表 + 链完整性状态。
func (s *Server) governanceEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := pg.ListGovernanceEvents(limit, r.URL.Query().Get("scope"), r.URL.Query().Get("kind"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if events == nil {
		events = []db.GovernanceEvent{}
	}
	brokenAt, total, err := pg.VerifyGovernanceChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"items": events, "chain_ok": brokenAt == 0,
		"broken_at": brokenAt, "total": total,
	})
}

// governanceRuleBaseline POST /api/governance/rules/baseline?scope=command|asset
// 拍一条规则基线入链；GET 取最近基线；versions 取版本序列。
func (s *Server) governanceRuleBaseline(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = db.GovScopeCommand
	}
	switch r.Method {
	case http.MethodGet:
		ev, err := pg.LatestRuleBaseline(scope)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if ev == nil {
			writeJSON(w, 200, map[string]any{"baseline": nil})
			return
		}
		writeJSON(w, 200, map[string]any{"baseline": ev})
	case http.MethodPost:
		ev, err := pg.CaptureRuleBaseline(r.Context(), scope, ruleChangeActor(r))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"baseline": ev})
	default:
		writeErr(w, 405, "method not allowed")
	}
}

// governanceRuleVersions GET /api/governance/rules/versions?scope=command|asset
func (s *Server) governanceRuleVersions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = db.GovScopeCommand
	}
	versions, err := pg.ListRuleVersions(scope)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": versions})
}

// governanceCausality GET /api/governance/causality/{id}
// 从一条事件出发，正向展开所有 caused_by 指向它的下游事件（一层），
// 并附上它本身——用于"这次配置变更导致了哪些决策"的因果追问。
func (s *Server) governanceCausality(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad event id")
		return
	}
	anchor, err := pg.GetGovernanceEvent(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if anchor == nil {
		writeErr(w, 404, "event not found")
		return
	}
	all, err := pg.ListGovernanceEvents(1000, "", "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	downstream := make([]db.GovernanceEvent, 0)
	for _, e := range all {
		if e.CausedBy == id {
			downstream = append(downstream, e)
		}
	}
	writeJSON(w, 200, map[string]any{"anchor": anchor, "downstream": downstream})
}

// governanceLiveness GET /api/governance/liveness/{taskID} —— 任务空转分析（只读）。
func (s *Server) governanceLiveness(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	t, ok := s.m.Task(r.PathValue("taskID"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 从任务拿 exploration_id；task.ID 是字符串数字。
	var expID int64
	if err := pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, postexTaskID(t)).Scan(&expID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	lv, err := pg.AnalyzeTaskLiveness(expID, 30*time.Minute)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, lv)
}

// governanceVerify GET /api/governance/verify —— 验链状态 + 配置漂移。
func (s *Server) governanceVerify(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	brokenAt, total, err := pg.VerifyGovernanceChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	drift, err := pg.DetectConfigDrift()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"chain_ok": brokenAt == 0, "broken_at": brokenAt, "total": total,
		"drift": drift, "drift_count": len(drift),
	})
}
