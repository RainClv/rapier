package server

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// P1-1 审计链的只读入口与孤儿请求对账。
//
// 对账口径：只认 X-Rapier-Correlation 请求头。流量里出现该头、但同任务同时段
// 的 audit_events 里没有对应 correlation（工具调用/模型调用/审批），说明这个
// 请求不是经平台工具发起的（例如被绕过工具直接用 Bash/curl，或注入的额外请求），
// 记为孤儿。没有该头的流量（手工浏览、历史数据）不参与判定——无法归因就不告警，
// 避免把噪声做成告警疲劳。

type OrphanReport struct {
	TaskID              string   `json:"task_id"`
	WindowSeconds       int      `json:"window_seconds"`
	TrafficCorrelations []string `json:"traffic_correlations"`
	AuditCorrelations   []string `json:"audit_correlations"`
	Orphans             []string `json:"orphans"`
	OrphanCount         int      `json:"orphan_count"`
	Note                string   `json:"note,omitempty"`
}

// orphanCorrelations 返回「流量有、审计无」的关联 ID，去重且保持流量侧顺序。
// 纯函数，便于在没有流量库/数据库的环境里单测判定口径。
func orphanCorrelations(trafficCorrs, auditCorrs []string) []string {
	have := make(map[string]bool, len(auditCorrs))
	for _, c := range auditCorrs {
		have[c] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range trafficCorrs {
		if c == "" || have[c] || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func (s *Server) auditOrphans(taskID string, since time.Time) (*OrphanReport, error) {
	rep := &OrphanReport{TaskID: taskID, WindowSeconds: int(time.Since(since).Seconds())}
	if s.m == nil || s.m.pg == nil {
		rep.Note = "数据库未初始化"
		return rep, nil
	}
	// 审计链关闭时不会写 audit_events，此时对账必然把所有带头的流量算成孤儿。
	// 直接跳过，避免制造假告警；历史链仍可通过 chain/verify 查询。
	if !s.m.pg.GetBool(db.AuditChainSettingKey, false) {
		rep.Note = "审计链未开启，跳过对账"
		return rep, nil
	}
	auditSet, err := s.m.pg.AuditCorrelations(taskID, since)
	if err != nil {
		return nil, err
	}
	for c := range auditSet {
		rep.AuditCorrelations = append(rep.AuditCorrelations, c)
	}
	if s.m.traffic == nil {
		rep.Note = "流量代理未启用，无法对账"
		return rep, nil
	}
	all, err := s.m.traffic.RecentCorrelationIDs(since.Unix())
	if err != nil {
		return nil, err
	}
	prefix := "task:" + taskID
	for _, c := range all {
		if c == prefix || strings.HasPrefix(c, prefix+"/") {
			rep.TrafficCorrelations = append(rep.TrafficCorrelations, c)
		}
	}
	rep.Orphans = orphanCorrelations(rep.TrafficCorrelations, rep.AuditCorrelations)
	rep.OrphanCount = len(rep.Orphans)
	if rep.OrphanCount > 0 {
		sample := rep.Orphans
		if len(sample) > 3 {
			sample = sample[:3]
		}
		detail := "scope=orphan count=" + strconv.Itoa(rep.OrphanCount) +
			" sample=" + strings.Join(sample, ",")
		if err := s.m.pg.InsertRunEvent(&db.RunEvent{TaskID: taskID, Kind: db.RunEventOrphanRequest, Detail: detail}); err != nil {
			log.Printf("[audit] 孤儿告警入账失败: %v", err)
		}
	}
	return rep, nil
}

func (s *Server) getAuditChain(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task"))
	if taskID == "" {
		writeErr(w, 400, "缺少 task 参数")
		return
	}
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		limit, _ = strconv.Atoi(v)
	}
	events, err := s.m.pg.ListAuditChain(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "events": events, "count": len(events)})
}

func (s *Server) verifyAuditChain(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task"))
	if taskID == "" {
		writeErr(w, 400, "缺少 task 参数")
		return
	}
	brokenAt, err := s.m.pg.VerifyAuditChain(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"task_id": taskID, "ok": brokenAt == 0, "broken_at": brokenAt,
	})
}

func (s *Server) getAuditOrphans(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.URL.Query().Get("task"))
	if taskID == "" {
		writeErr(w, 400, "缺少 task 参数")
		return
	}
	window := 300
	if v := r.URL.Query().Get("window"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 86400 {
			window = n
		}
	}
	rep, err := s.auditOrphans(taskID, time.Now().Add(-time.Duration(window)*time.Second))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}
