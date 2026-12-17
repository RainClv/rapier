package server

// 用结构化字段补详细报告（不依赖模型）。
//
// 场景：reporter 写报告要调 LLM，额度不足时（402 insufficient_quota）会话秒退，
// 报告永远为空。但漏洞本身的结构化字段（名称/摘要/证据/影响/修复建议/CVSS）与
// 已捕获的流量都在库里——缺的只是「编成四段式交付物」这一层形。
//
// 与「批量补报告」的分工要说清楚：那条路是让模型按证据重写（解读、串联因果、
// 组织语言），质量上限高但有额度依赖；这条路是把已有事实确定性地重新排列，
// 不产生任何新判断，因此可以在零额度下把 21 条空报告变成可交付的正文。
// 二者写同一个字段，用 findings.report_source 区分（agent / template）。
//
// 刻意不做的事：
//   - 不覆盖模型报告（overwrite=false 时只填空报告）。模型报告是对证据的解读，
//     模板只是编排，后者覆盖前者是净损失。
//   - 不在正文里贴 RAW / 截图。导出层 AttachReproSteps 会并进本节末尾，正文重复
//     会让同一请求出现两遍，也会被 report lint 判为阻断项。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/report"
)

const (
	// 一次最多处理多少条。模板编排是纯 CPU + 几百次查库，不需要像补报告那样
	// 限并发；给个上限只是防止「一次点全表」把请求拖成分钟级。
	templateFillDefaultLimit = 50
	templateFillMaxLimit     = 200
)

type templateFillRequest struct {
	// IDs 显式指定要处理的漏洞；为空则按下面筛选项走查询。
	// 用字符串接收：前端把 finding_id 当字符串传（与其他 id 字段同口径，
	// JSON 里就是 "2172"），这里统一解析，避免前后端为数字/字符串再对一次账。
	IDs []string `json:"ids"`
	// 筛选项与漏洞列表页一一对应，避免「看到 21 条无报告，点完只处理 20 条」。
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	VulnClass  string `json:"vulnclass"`
	Task       string `json:"task"`
	Query      string `json:"query"`
	AssetScope string `json:"asset_scope"`
	Limit      int    `json:"limit"`
	// Overwrite 允许覆盖已有正文。默认只填空报告。
	Overwrite bool `json:"overwrite"`
	// DryRun 只统计候选，不写库——前端确认框据此显示真实条数。
	DryRun bool `json:"dry_run"`
}

type templateFillResult struct {
	Candidates int      `json:"candidates"`
	Filled     int      `json:"filled"`
	Skipped    int      `json:"skipped"`
	Failed     int      `json:"failed"`
	DryRun     bool     `json:"dry_run"`
	Overwrite  bool     `json:"overwrite"`
	Limit      int      `json:"limit"`
	Errors     []string `json:"errors,omitempty"`
}

// fillTemplateReports 是 POST /api/exploration/findings/report/template-fill。
func (s *Server) fillTemplateReports(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req templateFillRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON："+err.Error())
		return
	}

	limit := req.Limit
	if limit <= 0 {
		limit = templateFillDefaultLimit
	}
	if limit > templateFillMaxLimit {
		limit = templateFillMaxLimit
	}

	findings, err := s.templateFillCandidates(pg, req, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	res := templateFillResult{
		Candidates: len(findings),
		DryRun:     req.DryRun,
		Overwrite:  req.Overwrite,
		Limit:      limit,
	}
	if req.DryRun || len(findings) == 0 {
		writeJSON(w, http.StatusOK, res)
		return
	}

	assets := s.resolveFindingAssets(findings)
	ctx := r.Context()
	for _, f := range findings {
		md, buildErr := s.buildTemplateReport(ctx, pg, f, assets)
		if buildErr != nil {
			res.Failed++
			appendTemplateFillError(&res, fmt.Sprintf("#%d：%v", f.ID, buildErr))
			continue
		}
		n, writeErr := pg.SetFindingTemplateReport(ctx, f.ID, md, req.Overwrite)
		if writeErr != nil {
			res.Failed++
			appendTemplateFillError(&res, fmt.Sprintf("#%d：写入失败 %v", f.ID, writeErr))
			continue
		}
		if n == 0 {
			// 竞态：读候选时是空的，写的时候已经有了报告（模型恰好补上，或另一次
			// 编排先到）。这不是失败，如实计入 skipped。
			res.Skipped++
			continue
		}
		res.Filled++
	}
	writeJSON(w, http.StatusOK, res)
}

// templateFillCandidates 取本次要处理的漏洞。默认只取「空报告」：模板的定位是
// 把缺口补上，不是重排所有报告——对已有模型报告的漏洞跑模板，等于用编排结果
// 覆盖解读结果。overwrite 时才放宽到「缺口」全集（空报告 ∪ 证据已变）。
func (s *Server) templateFillCandidates(pg *db.DB, req templateFillRequest, limit int) ([]*db.DBFinding, error) {
	if len(req.IDs) > 0 {
		ids := make([]int64, 0, len(req.IDs))
		for _, raw := range req.IDs {
			id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err != nil || id <= 0 {
				continue
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("ids 里没有合法的漏洞 id：%v", req.IDs)
		}
		if len(ids) > limit {
			ids = ids[:limit]
		}
		return pg.ListFindingsForExport(db.FindingFilter{}, ids)
	}
	f := db.FindingFilter{
		Severity:   req.Severity,
		Status:     req.Status,
		VulnClass:  req.VulnClass,
		TaskID:     req.Task,
		Query:      req.Query,
		AssetScope: req.AssetScope,
		Sort:       "severity",
	}
	if req.Overwrite {
		f.ReportGap = true
	} else {
		f.ReportState = "missing"
	}
	list, _, err := pg.ListFindingsPage(f, 1, limit)
	return list, err
}

// buildTemplateReport 把一个漏洞的已落库事实编成四段式正文，并用与保存前同一
// 套 lint 自检。之所以在服务端先检查：模板一旦拼出阻断项（结构缺失、贴了 RAW），
// 写进库就是一份「自己都判为不合格」的交付物，宁可当场失败并报出原因。
func (s *Server) buildTemplateReport(ctx context.Context, pg *db.DB, f *db.DBFinding, assets map[int64]*db.Asset) (string, error) {
	traffic, err := pg.GetFindingTraffic(ctx, f.ID)
	if err != nil {
		return "", fmt.Errorf("读取关联流量失败：%w", err)
	}
	in := report.TemplateInput{
		Name:             f.Name,
		VulnClass:        f.VulnClass,
		Severity:         f.Severity,
		Summary:          f.Summary,
		Evidence:         f.Evidence,
		Impact:           f.Impact,
		Remediation:      f.Remediation,
		CVSSVector:       f.CVSSVector,
		Verification:     f.Verification,
		VerificationNote: f.VerificationNote,
		SourceRefs:       f.SourceRefs,
		EvidenceVersion:  f.EvidenceVersion,
		GeneratedAt:      time.Now(),
	}
	if len(f.AssetIDs) > 0 {
		for _, id := range f.AssetIDs {
			if a := assets[id]; a != nil {
				in.Assets = append(in.Assets, assetLabel(a))
			}
		}
	}
	if traffic != nil {
		var bound []string
		for _, b := range traffic.Bindings {
			in.Traffic = append(in.Traffic, report.TemplateTraffic{
				Method:          b.Snapshot.Method,
				URL:             b.Snapshot.URL,
				Status:          b.Snapshot.Status,
				Role:            b.Role,
				Note:            b.Note,
				SourceTrafficID: b.Snapshot.SourceTrafficID,
			})
			if id := strings.TrimSpace(b.Snapshot.SourceTrafficID); id != "" {
				bound = append(bound, id)
			}
		}
		in.Steps = buildTemplateSteps(f.ReproductionSteps)
		s.injectAuthorizationStatement(pg, f, &in)
		s.injectC2AuditStatement(pg, f, &in)
		s.injectIssueTemplate(pg, f, &in)
		md := report.BuildTemplateReport(in)
		if issues := report.LintFindingReport(md, bound); report.HasBlockingReportIssue(issues) {
			return "", fmt.Errorf("模板自检未通过：%s", report.FormatReportIssues(issues))
		}
		return md, nil
	}
	s.injectAuthorizationStatement(pg, f, &in)
	s.injectC2AuditStatement(pg, f, &in)
	s.injectIssueTemplate(pg, f, &in)
	md := report.BuildTemplateReport(in)
	if issues := report.LintFindingReport(md, nil); report.HasBlockingReportIssue(issues) {
		return "", fmt.Errorf("模板自检未通过：%s", report.FormatReportIssues(issues))
	}
	return md, nil
}

// buildTemplateSteps 把录制的原始报文提炼成「方法 + 路径 + 状态码」三元组。
// 只取首行，不碰头与体：正文是散文，报文由导出层统一附上。
func buildTemplateSteps(steps []db.ReproductionStep) []report.TemplateStep {
	out := make([]report.TemplateStep, 0, len(steps))
	for _, st := range steps {
		method, path := parseRequestLine(st.Request)
		if method == "" && path == "" && strings.TrimSpace(st.TrafficID) == "" {
			continue
		}
		out = append(out, report.TemplateStep{
			Index:           st.StepIndex,
			Method:          method,
			Path:            path,
			Status:          parseResponseStatus(st.Response),
			SourceTrafficID: st.TrafficID,
		})
	}
	return out
}

// parseRequestLine 从 RAW 请求首行取出方法与路径，如
// "POST /api/x HTTP/2.0" → ("POST", "/api/x")。取不出来就都返回空。
func parseRequestLine(raw string) (method, path string) {
	line := raw
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", ""
	}
	m := strings.ToUpper(fields[0])
	switch m {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE":
		return m, fields[1]
	default:
		return "", ""
	}
}

// parseResponseStatus 从 RAW 响应首行取状态码，如 "HTTP/1.1 200 OK" → 200。
func parseResponseStatus(raw string) int {
	line := raw
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
		return 0
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 100 || n > 599 {
		return 0
	}
	return n
}

// appendTemplateFillError 只保留前几条失败原因：接口返回是给人看的，几十条
// 堆在 JSON 里没人读，前三条足够定位是哪一类问题（缺流量/写库失败/自检不过）。
func appendTemplateFillError(res *templateFillResult, msg string) {
	if len(res.Errors) >= 3 {
		return
	}
	res.Errors = append(res.Errors, msg)
}
