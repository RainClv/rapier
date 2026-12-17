package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/codeaudit"
	"github.com/RainClv/rapier/pkg/db"
)

// 审计任务 HTTP 层。任务自带说明与源码路径；创建时同时建一条 codeaudit 会话并绑定，
// 之后该会话的扫描范围就是任务路径——不再走全局白名单登记。

type auditTaskRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	SourcePath  string `json:"source_path"`
	Backend     string `json:"backend"`
	ExcludeDirs string `json:"exclude_dirs"`
}

func decodeAuditTaskRequest(w http.ResponseWriter, r *http.Request) (auditTaskRequest, bool) {
	var req auditTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败："+err.Error())
		return req, false
	}
	return req, true
}

func writeAuditTaskError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrAuditTaskNotFound):
		writeErr(w, http.StatusNotFound, "审计任务不存在")
	case errors.Is(err, db.ErrAuditTaskInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) auditTasks(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tasks, err := pg.ListAuditTasks()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

// createAuditTask 建任务 + 建会话 + 双向绑定。
func (s *Server) createAuditTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	req, ok := decodeAuditTaskRequest(w, r)
	if !ok {
		return
	}
	// 路径必须是真实可读目录；符号链接逃逸在这里就被拦住，不等运行时。
	if err := validateAuditPath(req.SourcePath); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	task, err := pg.CreateAuditTaskWithExclude(req.Name, req.Description, req.SourcePath, req.Backend, req.ExcludeDirs)
	if err != nil {
		writeAuditTaskError(w, err)
		return
	}
	conv, err := pg.CreateConversation("codeaudit", task.Name, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "审计会话创建失败："+err.Error())
		return
	}
	bound, err := pg.SetAuditTaskConversation(task.ID, conv.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "任务绑定会话失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, bound)
}

// validateAuditPath 只做安全底线校验：必须是真实存在的绝对目录，且解析符号链接后
// 仍在原路径下（拒绝 ../ 与链接逃逸）。不再要求落在任何全局白名单里。
func validateAuditPath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("源码路径必填")
	}
	if !filepath.IsAbs(path) {
		return errors.New("源码路径必须是绝对路径，例如 /srv/repo")
	}
	_, err := codeaudit.ValidateRoot(path, []string{path})
	if err != nil {
		return err
	}
	return nil
}

func (s *Server) auditTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	task, err := pg.GetAuditTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "审计任务不存在")
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) updateAuditTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	req, ok := decodeAuditTaskRequest(w, r)
	if !ok {
		return
	}
	if err := validateAuditPath(req.SourcePath); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	task, err := pg.UpdateAuditTaskWithExclude(id, req.Name, req.Description, req.SourcePath, req.Backend, req.ExcludeDirs)
	if err != nil {
		writeAuditTaskError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) deleteAuditTask(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	// 先取会话 id：audit_tasks.conversation_id 是 ON DELETE SET NULL，删任务不会
	// 删会话，会话会变成孤儿继续出现在主 chat 的会话列表里。这里显式回收。
	task, err := pg.GetAuditTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "审计任务不存在")
		return
	}
	deleted, err := pg.DeleteAuditTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "审计任务不存在")
		return
	}
	if task.ConversationID != nil {
		// 会话删除失败不该让任务删除回滚——任务已经没了，孤儿会话最多是脏数据，
		// 而报错会让前端以为删除没成功。记一行日志，接口照常返回成功。
		if err := pg.DeleteConversation(*task.ConversationID); err != nil {
			log.Printf("[audit-task %d] 回收审计会话 %d 失败: %v", id, *task.ConversationID, err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// validateAuditPathProbe 供前端"校验路径"按钮用：只读探测，不落库。
func (s *Server) probeAuditPath(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	if err := validateAuditPath(req.Path); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": strings.TrimSpace(req.Path)})
}

// ---- 确定性扫描 ----

// runAuditScan 启动一轮扫描并把候选落库。不经过模型、不占对话——
// 扫描是确定性动作，把它挂在对话里跑会让"点了扫描但模型没空"变成一个
// 无法解释的状态，而且扫描结果还得靠模型转述才能落地。
//
// 扫描在后台 goroutine 里跑，接口立即返回 scan_id / task_id，前端据此轮询
// GET /api/audit-tasks/{id}/scan-progress 拿实时进度，扫完再刷新候选列表。
// 之所以不用 r.Context()：HTTP 请求返回后 context 即取消，后台扫描会被连带掐断；
// 用 context.Background() + 独立超时，让扫描生命周期与单次请求解耦。
func (s *Server) runAuditScan(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	task, err := pg.GetAuditTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "审计任务不存在")
		return
	}
	// 路径在创建/编辑时校验过，但目录可能在之后被删除或卸载——扫描前再验一次，
	// 否则错误会以"扫描失败"的形式出现，掩盖真实原因。
	if err := validateAuditPath(task.SourcePath); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	scanID, backend, err := s.launchAuditScan(pg, task)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "扫描启动失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"scan_id": scanID, "task_id": task.ID, "backend": backend, "accepted": true,
	})
}

// launchAuditScan 是一处收敛的扫描启动点：建 scan 记录 → 建内存进度 → 起后台 goroutine。
// HTTP handler 与「对话建任务」agent 工具共用它，保证两条入口的扫描语义完全一致。
// pg 由调用方传入（handler 已确保非 nil），避免在无 ResponseWriter 的 agent 路径里取 store。
func (s *Server) launchAuditScan(pg *db.DB, task *db.AuditTask) (scanID int64, backend string, err error) {
	cfg := s.m.CodeAuditConfig()
	cfg.Enabled = true
	cfg.Backend = task.Backend
	cfg.Roots = []string{task.SourcePath}
	cfg.Exclude = task.ExcludeList()
	cfg = cfg.Normalize()
	scan, err := pg.StartAuditScan(task.ID, cfg.Backend)
	if err != nil {
		return 0, "", err
	}
	globalAuditProgress.start(task.ID, scan.ID, 0)
	go s.runAuditScanAsync(task.ID, scan.ID, cfg, pg)
	return scan.ID, cfg.Backend, nil
}

// runAuditScanAsync 是后台扫描主体：跑引擎 → 上报进度 → 落终态。
func (s *Server) runAuditScanAsync(taskID, scanID int64, cfg codeaudit.Config, pg scanStore) {
	tracker := globalAuditProgress
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.TimeoutSec+30)*time.Second)
	defer cancel()

	tracker.update(taskID, scanID, func(p *auditScanProgress) { p.Phase = "scanning" })

	var res codeaudit.Result
	var scanErr error
	if cfg.Backend == "semgrep" {
		// Semgrep 是单进程黑盒，无法逐文件回调；用 phase 粗粒度推进度。
		res, scanErr = codeaudit.RunSemgrep(ctx, cfg, cfg.Roots[0], 2000)
	} else {
		res, scanErr = codeaudit.ScanTreeExcludingWithProgress(
			cfg.Roots[0], cfg.Roots, cfg.Exclude, 2000,
			func(pr codeaudit.ScanProgress) {
				tracker.update(taskID, scanID, func(p *auditScanProgress) {
					p.Total = pr.Total
					p.Processed = pr.Processed
					p.CurrentFile = pr.CurrentFile
					p.Findings = pr.Findings
				})
			},
		)
	}

	if scanErr != nil {
		tracker.finish(taskID, scanID, "failed", scanErr.Error())
	} else {
		tracker.finish(taskID, scanID, "finalizing", "")
	}

	// 扫描失败也要落终态：留下 running 的记录会让前端永远转圈。
	fin := db.AuditScanResult{BySeverity: map[string]int{}, Note: res.Note}
	if scanErr != nil {
		fin.Error = scanErr.Error()
	} else {
		fin.Total, fin.Unique = res.Total, res.Unique
		fin.Skipped, fin.Truncated = res.Skipped, res.Truncated
		fin.BySeverity = res.BySeverity
		for _, f := range res.Findings {
			fin.Candidates = append(fin.Candidates, db.AuditCandidateInput{
				Fingerprint: f.Fingerprint, Backend: cfg.Backend, RuleID: f.RuleID,
				Title: f.Title, Severity: f.Severity, File: f.File, Line: f.Line,
				Symbol: f.Symbol, Snippet: f.Snippet, CWE: f.CWE,
			})
		}
	}
	_, err := pg.FinishAuditScan(scanID, fin)
	phase, errMsg := "done", ""
	if scanErr != nil {
		phase, errMsg = "failed", scanErr.Error()
	} else if err != nil {
		phase, errMsg = "failed", "扫描结果落库失败："+err.Error()
	}
	tracker.finish(taskID, scanID, phase, errMsg)
}

// scanStore 是后台扫描需要的库操作窄接口，便于测试时替换。
type scanStore interface {
	FinishAuditScan(scanID int64, res db.AuditScanResult) (*db.AuditScan, error)
}

// auditScanProgressHandler 返回某任务当前扫描的实时进度。内存态缺失时（服务重启
// 或从未扫过）回退到库里最近一轮扫描的终态，前端据此也能显示"上次扫描完成"。
func (s *Server) auditScanProgressHandler(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	if p := globalAuditProgress.snapshot(id); p != nil {
		writeJSON(w, http.StatusOK, map[string]any{"progress": p, "live": true})
		return
	}
	latest, err := pg.LatestAuditScan(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if latest == nil {
		writeJSON(w, http.StatusOK, map[string]any{"progress": nil, "live": false})
		return
	}
	phase := "done"
	if latest.Status == "failed" {
		phase = "failed"
	}
	// 有一份落库的进度快照（Phase 非空）就用它恢复：重启后能显示中断前走到哪、命中多少。
	// 没有快照的老扫描退回终态摘要。
	if latest.ProgressPhase != "" {
		p := &auditScanProgress{
			ScanID: latest.ID, TaskID: id,
			Phase: latest.ProgressPhase, Processed: latest.ProgressProcessed,
			Total: latest.ProgressTotal, CurrentFile: latest.ProgressFile,
			Findings: latest.ProgressFindings, StartedAt: latest.StartedAt,
			Percent: calcPercent(latest.ProgressProcessed, latest.ProgressTotal),
		}
		if latest.Status == "done" {
			p.Percent = 100
			p.Phase = "done"
		}
		if latest.Status == "failed" {
			p.Phase = "failed"
			p.Error = latest.Error
		}
		writeJSON(w, http.StatusOK, map[string]any{"progress": p, "live": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"progress": &auditScanProgress{
			ScanID: latest.ID, TaskID: id, Phase: phase,
			Processed: 0, Total: 0, Percent: 100, Findings: latest.UniqueCount,
			StartedAt: latest.StartedAt,
		},
		"live": false,
	})
}

// auditScanStatus 供前端轮询最近一轮扫描（同步扫描下主要用于刷新页面）。
func (s *Server) auditScanStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	latest, err := pg.LatestAuditScan(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	scans, err := pg.ListAuditScans(id, 20)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"latest": latest, "scans": scans})
}

// ---- 候选清单 ----

// auditCandidates 列某任务的候选，带分布统计。
func (s *Server) auditCandidates(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	q := r.URL.Query()
	limit := 500
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	list, err := pg.ListAuditCandidates(id, q.Get("severity"), q.Get("status"), q.Get("q"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats, err := pg.AuditCandidateStats(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": list, "stats": stats})
}

// auditCandidateStatus 改一条候选的处置状态。
func (s *Server) auditCandidateStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	cid, ok := pathInt(r, "cid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "候选 id 非法")
		return
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	c, err := pg.SetAuditCandidateStatus(id, cid, strings.TrimSpace(req.Status), strings.TrimSpace(req.Note))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if c == nil {
		writeErr(w, http.StatusNotFound, "候选不存在")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// auditCandidateInput 是新增/编辑候选的请求体。与 db.AuditCandidateInput 对应，
// 额外带 status/note 供人工直接定性。
type auditCandidateInput struct {
	Fingerprint string `json:"fingerprint"`
	Backend     string `json:"backend"`
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Symbol      string `json:"symbol"`
	Snippet     string `json:"snippet"`
	CWE         string `json:"cwe"`
	Status      string `json:"status"`
	Note        string `json:"note"`
}

func (c auditCandidateInput) toDB() db.AuditCandidateInput {
	return db.AuditCandidateInput{
		Fingerprint: c.Fingerprint, Backend: c.Backend, RuleID: c.RuleID, Title: c.Title,
		Severity: c.Severity, File: c.File, Line: c.Line, Symbol: c.Symbol,
		Snippet: c.Snippet, CWE: c.CWE,
	}
}

// createAuditCandidate 人工新增一条候选（扫描规则未覆盖、复核中发现的问题）。
func (s *Server) createAuditCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	var req auditCandidateInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	c, err := pg.CreateAuditCandidate(id, req.toDB(), strings.TrimSpace(req.Status), strings.TrimSpace(req.Note))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// updateAuditCandidate 人工编辑一条候选。
func (s *Server) updateAuditCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	cid, ok := pathInt(r, "cid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "候选 id 非法")
		return
	}
	var req auditCandidateInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败")
		return
	}
	c, err := pg.UpdateAuditCandidate(id, cid, req.toDB(), strings.TrimSpace(req.Status), strings.TrimSpace(req.Note))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if c == nil {
		writeErr(w, http.StatusNotFound, "候选不存在")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// deleteAuditCandidate 删除一条候选。
func (s *Server) deleteAuditCandidate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	cid, ok := pathInt(r, "cid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "候选 id 非法")
		return
	}
	deleted, err := pg.DeleteAuditCandidate(id, cid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "候选不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": cid})
}

// auditTaskDetail 把任务 + 最近扫描 + 候选分布合成一个响应，
// 任务详情页首屏只要一次请求。
func (s *Server) auditTaskDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "审计任务 id 非法")
		return
	}
	task, err := pg.GetAuditTask(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "审计任务不存在")
		return
	}
	latest, err := pg.LatestAuditScan(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stats, err := pg.AuditCandidateStats(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task": task, "latest_scan": latest, "stats": stats,
	})
}
