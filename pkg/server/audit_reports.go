package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/RainClv/rapier/pkg/db"
)

// 审计报告 HTTP 层。报告是一等对象：列/读/建/改/删 + 从候选生成 + 导出。
// 任务级接口挂在 /api/audit-tasks/{id}/reports 下，跨任务汇总挂在 /api/audit-reports。

func reportPathID(w http.ResponseWriter, r *http.Request, key string) (int64, bool) {
	raw := r.PathValue(key)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "报告 id / 任务 id 非法")
		return 0, false
	}
	return id, true
}

func writeAuditReportError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrAuditReportNotFound):
		writeErr(w, http.StatusNotFound, "审计报告不存在")
	case errors.Is(err, db.ErrAuditTaskNotFound):
		writeErr(w, http.StatusNotFound, "审计任务不存在")
	case errors.Is(err, db.ErrAuditReportInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

type auditReportRequest struct {
	Title        string   `json:"title"`
	Content      string   `json:"content"`
	Source       string   `json:"source"`
	Status       string   `json:"status"`
	CandidateIDs []int64  `json:"candidate_ids"`
	Statuses     []string `json:"statuses"` // 仅生成接口用：纳入哪些候选状态
}

func decodeAuditReportRequest(w http.ResponseWriter, r *http.Request) (auditReportRequest, bool) {
	var req auditReportRequest
	if err := jsonDecode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败："+err.Error())
		return req, false
	}
	return req, true
}

// auditTaskReports 列某任务的报告。
func (s *Server) auditTaskReports(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := reportPathID(w, r, "id")
	if !ok {
		return
	}
	list, err := pg.ListAuditReports(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": list})
}

// createAuditReport 人工新建报告。
func (s *Server) createAuditReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := reportPathID(w, r, "id")
	if !ok {
		return
	}
	req, ok := decodeAuditReportRequest(w, r)
	if !ok {
		return
	}
	rep, err := pg.CreateAuditReport(taskID, req.Title, req.Content, req.Source, req.Status, req.CandidateIDs)
	if err != nil {
		writeAuditReportError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rep)
}

// generateAuditReport 从任务候选确定性编排一份报告。
func (s *Server) generateAuditReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, ok := reportPathID(w, r, "id")
	if !ok {
		return
	}
	req, ok := decodeAuditReportRequest(w, r)
	if !ok {
		return
	}
	rep, err := pg.GenerateAuditReportFromTask(taskID, req.Title, req.Statuses)
	if err != nil {
		writeAuditReportError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, rep)
}

// auditReportDetail 取一份报告的正文（报告列表不带正文，点开才拉）。
func (s *Server) auditReportDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := reportPathID(w, r, "rid")
	if !ok {
		return
	}
	rep, err := pg.GetAuditReport(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "审计报告不存在")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// updateAuditReport 改报告。rid 全局唯一，task 约束从报告自身取。
func (s *Server) updateAuditReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := reportPathID(w, r, "rid")
	if !ok {
		return
	}
	rep, err := pg.GetAuditReport(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "审计报告不存在")
		return
	}
	req, ok := decodeAuditReportRequest(w, r)
	if !ok {
		return
	}
	updated, err := pg.UpdateAuditReport(id, rep.AuditTaskID, req.Title, req.Content, req.Source, req.Status)
	if err != nil {
		writeAuditReportError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// deleteAuditReport 删报告。
func (s *Server) deleteAuditReport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := reportPathID(w, r, "rid")
	if !ok {
		return
	}
	rep, err := pg.GetAuditReport(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "审计报告不存在")
		return
	}
	deleted, err := pg.DeleteAuditReport(id, rep.AuditTaskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "审计报告不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// allAuditReports 跨任务列报告（报告管理页）。
func (s *Server) allAuditReports(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListAllAuditReports()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": list})
}

// auditReportExport 导出一份报告为 Markdown 文件下载。
func (s *Server) auditReportExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := reportPathID(w, r, "rid")
	if !ok {
		return
	}
	rep, err := pg.GetAuditReport(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep == nil {
		writeErr(w, http.StatusNotFound, "审计报告不存在")
		return
	}
	name := sanitizeFilename(rep.Title)
	if name == "" {
		name = fmt.Sprintf("audit-report-%d", rep.ID)
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s.md\"; filename*=UTF-8''%s",
		url.PathEscape(name), url.PathEscape(name+".md")))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(rep.Content))
}

// jsonDecode 是 json.NewDecoder(r.Body).Decode 的薄封装，集中在这里供本文件复用。
func jsonDecode(r *http.Request, dst any) error {
	return json.NewDecoder(r.Body).Decode(dst)
}
