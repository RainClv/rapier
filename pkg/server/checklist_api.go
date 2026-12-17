package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 方法学 checklist + Scope 面板 API（v4 P1）：把已有的 43 phase / 覆盖矩阵 /
// exec_mode / 自保护 / 授权窗口反向暴露成"人看结果"的视图。

type ChecklistPhase struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Group   string `json:"group"`
	Weight  int    `json:"weight"` // 高价值缺口判据（>=3）
	Facts   int    `json:"facts"`
	Intents int    `json:"intents"`
	Status  string `json:"status"` // covered / attempted / uncovered
}

// highValueWeight 是"高价值手法"的权重门槛（schema.sql 里 3 为注入/认证核心手法）。
// 运营调权重后 checklist 视图即时跟随，不写死 id 列表。
const highValueWeight = 3

func (s *Server) registerChecklistRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/checklist", s.taskChecklist)
	mux.HandleFunc("POST /api/tasks/{id}/checklist/chase", s.taskChecklistChase)
	mux.HandleFunc("POST /api/tasks/{id}/checklist/chase-high-value", s.taskChecklistChaseHighValue)
	mux.HandleFunc("GET /api/tasks/{id}/scope-view", s.taskScopeView)
	mux.HandleFunc("GET /api/findings/duplicates", s.findingDuplicates)
}

// taskChecklistChase 把「补某个手法缺口」交给 planner：写一条 hint 唤醒下一轮规划，
// 不直接派 intent、不直接打目标。与「从入口发起测试」同纪律——平台给方向，planner
// 决定具体怎么派，操作者不必手搓 summary/asset 锚点。
//
// 服务端现算 status，不信任请求体传来的状态：
//   - covered：已有结论，无需催，拒绝；
//   - uncovered / attempted：允许催。attempted（派过意图但无结论）正是最该换测点的。
//
// dedupe key 带 intents 数：uncovered 首次催写一条；planner 派了意图仍未出结论时
// intents+1，key 变化，允许再催一次且带上更具体的「换测点」提示。这样同一缺口既能
// 幂等去重、又不会在 attempted 后永久卡死。
func (s *Server) taskChecklistChase(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法写入提示")
		return
	}
	defer s.engine.decInflight(t.ID)

	var req struct {
		PhaseID string `json:"phase_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	phaseID := normalizePhaseID(req.PhaseID)
	if phaseID == "" {
		writeErr(w, 400, "phase_id 必填")
		return
	}
	phases, err := s.m.pg.ListMethodologyPhases()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	usage, err := phaseUsageMap(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	status, text, key, skip, err := chaseHintForPhase(t, phaseID, phases, usage)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if skip {
		writeErr(w, 409, "该手法未知或已有结论，无需催办")
		return
	}
	id, created, err := t.Store.AddNodeIdempotent(db.KindHint,
		map[string]any{"text": text, "source": "checklist_chase", "phase": phaseID}, 0, "active", "human", nil, key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		t.NotifyHint([]string{text})
		s.reviveTask(t)
	}
	writeJSON(w, 200, map[string]any{"id": id, "created": created, "status": status, "text": text})
}

// taskChecklistChaseHighValue 一次催办当前全部高价值缺口。与单条同纪律：只写 hint
// 唤醒 planner，不直接派意图。高价值口径与 checklist 视图一致（weight >= 3 且无结论）。
// 已覆盖项跳过、重复项幂等；只对新写入的 hint 做一次 notify + revive。
func (s *Server) taskChecklistChaseHighValue(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法写入提示")
		return
	}
	defer s.engine.decInflight(t.ID)

	phases, err := s.m.pg.ListMethodologyPhases()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	usage, err := phaseUsageMap(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	chased, skipped, createdCount := []string{}, []string{}, 0
	texts := make([]string, 0)
	for _, p := range phases {
		if p.Weight < highValueWeight || usage[p.ID].Facts > 0 {
			continue
		}
		_, text, key, skip, err := chaseHintForPhase(t, p.ID, phases, usage)
		if err != nil || skip {
			skipped = append(skipped, p.ID)
			continue
		}
		_, created, aErr := t.Store.AddNodeIdempotent(db.KindHint,
			map[string]any{"text": text, "source": "checklist_chase", "phase": p.ID}, 0, "active", "human", nil, key)
		if aErr != nil {
			skipped = append(skipped, p.ID)
			continue
		}
		chased = append(chased, p.ID)
		if created {
			createdCount++
			texts = append(texts, text)
		}
	}
	if createdCount > 0 {
		t.NotifyHint(texts)
		s.reviveTask(t)
	}
	writeJSON(w, 200, map[string]any{
		"chased": chased, "skipped": skipped, "created": createdCount,
		"note": fmt.Sprintf("已催办 %d 项高价值缺口（新写入 %d 条）；planner 下一轮会读到。", len(chased), createdCount),
	})
}

// phaseUsageMap 一次聚合查询产出 phase id → 使用情况，供单条/批量/视图共用，
// 避免批量催办对每个缺口各跑一遍 TechniqueCoverage。
func phaseUsageMap(t *Task) (map[string]db.PhaseUsage, error) {
	if t == nil {
		return map[string]db.PhaseUsage{}, nil
	}
	return phaseUsage(t.Store)
}

// phaseUsage 是 phaseUsageMap 的 store 版，供收敛门闭包使用（该处只持有 expStore）。
func phaseUsage(st *db.ExplorationStore) (map[string]db.PhaseUsage, error) {
	out := map[string]db.PhaseUsage{}
	if st == nil {
		return out, nil
	}
	rows, _, err := st.TechniqueCoverage()
	if err != nil {
		return nil, err
	}
	for _, u := range rows {
		out[u.ID] = u
	}
	return out, nil
}

// chaseHintForPhase 为单个 phase 构造催办内容。返回 skip=true 表示未知或已覆盖，
// 调用方据此跳过。key 带 intents 数：attempted 后允许换测点重催。
func chaseHintForPhase(t *Task, phaseID string, phases []db.MethodologyPhase, usage map[string]db.PhaseUsage) (status, text, key string, skip bool, err error) {
	var label string
	known := false
	for _, p := range phases {
		if p.ID == phaseID {
			label, known = p.Label, true
			break
		}
	}
	if !known {
		return "", "", "", true, nil
	}
	u := usage[phaseID]
	if u.Facts > 0 {
		return "", "", "", true, nil
	}
	intents := u.Intents
	status = "uncovered"
	if intents > 0 {
		status = "attempted"
	}
	name := label
	if name == "" {
		name = phaseID
	}
	text = fmt.Sprintf("方法学覆盖提醒：手法【%s】(%s) 在本任务尚无结论，请在下一轮规划中优先补上。", name, phaseID)
	if status == "attempted" {
		text += fmt.Sprintf("它已派过 %d 个意图仍无结论——别原样重派，换测点、换信道或换同向手法。", intents)
		if t.Store != nil {
			tried, lessons, sErr := t.Store.PhaseTriedSummary(phaseID, 5)
			if sErr == nil {
				if len(tried) > 0 {
					text += "已试方向（别重复）：" + strings.Join(tried, "；") + "。"
				}
				if len(lessons) > 0 {
					text += "历史结论：" + strings.Join(lessons, "；") + "。"
				}
			}
		}
		text += "这些都是线索不是证据；派前先看已有 fact，换一个未覆盖的测点再试。"
	} else {
		text += "它目前未覆盖，优先从当前资产面里找可打位置。"
	}
	text += "这是操作者从方法学 Checklist 发起的催办，请按最小验证纪律推进并留证。"
	key = fmt.Sprintf("checklist-chase:%s:i%d", phaseID, intents)
	return status, text, key, false, nil
}

// normalizePhaseID 与 agent.normalizePhase 同形（小写、去空白、下划线/空格转连字符）。
// 这里独立实现避免 server 反向依赖 agent 的内部函数；语义一致即可。
func normalizePhaseID(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.ReplaceAll(p, "_", "-")
	p = strings.ReplaceAll(p, " ", "-")
	return p
}

// findingDuplicates 返回跨任务疑似重复组（只读聚合，不自动合并）。
func (s *Server) findingDuplicates(w http.ResponseWriter, r *http.Request) {
	groups, err := s.m.pg.FindCrossTaskDuplicates()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if groups == nil {
		groups = []db.FindingDuplicateGroup{}
	}
	writeJSON(w, 200, map[string]any{"items": groups})
}

func (s *Server) taskChecklist(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	phases, err := s.m.pg.ListMethodologyPhases()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	usage, err := phaseUsageMap(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]ChecklistPhase, 0, len(phases))
	for _, p := range phases {
		u := usage[p.ID]
		status := "uncovered"
		if u.Facts > 0 {
			status = "covered"
		} else if u.Intents > 0 {
			status = "attempted"
		}
		items = append(items, ChecklistPhase{
			ID: p.ID, Label: p.Label, Group: p.Group, Weight: p.Weight,
			Facts: u.Facts, Intents: u.Intents, Status: status,
		})
	}
	covered, attempted := 0, 0
	highValueGaps := make([]string, 0)
	for _, it := range items {
		if it.Status == "covered" {
			covered++
		} else if it.Status == "attempted" {
			attempted++
		}
		if it.Status != "covered" && it.Weight >= highValueWeight {
			highValueGaps = append(highValueGaps, it.ID)
		}
	}
	highValueNote := ""
	if len(highValueGaps) > 0 {
		highValueNote = fmt.Sprintf("仍有 %d 项高价值手法（注入/认证核心）无结论——收尾前建议先催 planner 补齐，或由人确认此面不适用。", len(highValueGaps))
	}
	writeJSON(w, 200, map[string]any{
		"items": items, "total": len(items), "covered": covered,
		"attempted": attempted, "uncovered": len(items) - covered - attempted,
		"high_value_gaps": highValueGaps,
		"high_value_note": highValueNote,
	})
}

// ScopeView 把执行档位/阶段/授权窗口/自保护规则反向暴露成当前 scope 视图。
func (s *Server) taskScopeView(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var scope []db.TaskScope
	var err error
	if s.m.Assets() != nil {
		scope, err = s.m.Assets().ListTaskScope(postexTaskID(t))
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"exec_mode":          string(t.ExecMode),
		"workflow_phase":     string(t.WorkflowPhase),
		"authz_window_start": t.AuthzWindowStart,
		"authz_window_end":   t.AuthzWindowEnd,
		"scope":              scope,
		"note": "当前生效的执行边界：exec_mode 与 intercept 规则取交集；自保护默认拒本机/平台/云元数据；" +
			"postex_* 在 safe/scan 档拒。scope 列表外的资产可能被发现但不应越界执行。",
	})
}
