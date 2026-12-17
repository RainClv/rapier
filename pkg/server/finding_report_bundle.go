package server

import (
	"net/http"

	"github.com/RainClv/rapier/pkg/db"
)

// findingReportBundle 给任务详情「报告」Tab 一次性提供该任务全部 finding 的
// 完整报告（含 report 正文 / report_source / report_state）。复用 ListFindingsForExport
// 的富查询（findingDetailCols 带 report），一次 SQL 取全，避免前端逐条调详情的 N+1。
// 只包含真正属于该任务的独立 finding（有 task_id）；继承/节点型发现不在这里，
// 它们没有独立报告正文。顺序沿用 ListFindingsForExport 的严重度降序 + 时间倒序。
func (s *Server) findingReportBundle(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task")
	if taskID == "" {
		writeJSON(w, 200, map[string]any{"items": []any{}, "total": 0})
		return
	}
	t := s.m.ResolveTask(taskID)
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "total": 0})
		return
	}
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	assets := s.resolveFindingAssets(fs)
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingFromDB(f, assets))
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}
