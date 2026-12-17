package server

// P16-3：报告模板矩阵的只读预览入口。
//
// 取数纪律（规划硬约束）：只经 db.GetFinding 拿漏洞正文与结构化字段、经
// db.GetFindingTraffic 拿已绑定流量，不用列表查询、不另起 SQL、不读写 findings.report。
// 这条接口只返回编排放好的正文供调用方预览/复制，不写库——矩阵里的 ticket/brief
// 本就不满足四段 lint，写进 findings.report 只会产出残次交付物。
//
// 没有 LLM、没有网络、没有概率判断：模板与 ATT&CK 参照都是确定性的。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/report"
)

type matrixReportRequest struct {
	FindingID string `json:"finding_id"`
	Template  string `json:"template"`
}

type matrixReportResponse struct {
	FindingID         int64                    `json:"finding_id"`
	Template          string                   `json:"template"`
	TemplateName      string                   `json:"template_name"`
	Report            string                   `json:"report"`
	ATTACK            []report.ATTACKTechnique `json:"attack"`
	Note              string                   `json:"note"`
	EvidenceHash      string                   `json:"evidence_hash"`
	EvidenceVersion   int64                    `json:"evidence_version"`
	NarrativeReusable bool                     `json:"narrative_reusable"`
	Issues            []string                 `json:"issues,omitempty"`
}

const matrixReportDefaultTemplate = "delivery"

var (
	errMatrixFindingMissing = errors.New("漏洞不存在")
	errMatrixBadTemplate    = errors.New("模板参数不合法")
)

// findingReportMatrix 是 POST /api/exploration/findings/report/matrix。
func (s *Server) findingReportMatrix(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req matrixReportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON："+err.Error())
		return
	}
	fid, err := strconv.ParseInt(strings.TrimSpace(req.FindingID), 10, 64)
	if err != nil || fid <= 0 {
		writeErr(w, http.StatusBadRequest, "finding_id 必须是正整数")
		return
	}
	tmpl := strings.TrimSpace(req.Template)
	if tmpl == "" {
		tmpl = matrixReportDefaultTemplate
	}
	if _, ok := report.ResolveTemplate(tmpl); !ok {
		writeErr(w, http.StatusBadRequest, errMatrixBadTemplate.Error())
		return
	}

	res, err := s.buildMatrixReport(r.Context(), pg, fid, tmpl)
	if err != nil {
		switch {
		case errors.Is(err, errMatrixFindingMissing):
			writeErr(w, http.StatusNotFound, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// buildMatrixReport 是纯读编排：GetFinding → GetFindingTraffic → 证据校验 →
// 冻结快照 → 确定性渲染。拆出来便于单测用合成输入证明两条取数都被消费，
// 不必每次起库。V2.3.0 起走 report 包的快照管线，响应带出证据指纹。
func (s *Server) buildMatrixReport(ctx context.Context, pg *db.DB, findingID int64, tmpl string) (matrixReportResponse, error) {
	f, err := pg.GetFinding(findingID)
	if err != nil {
		return matrixReportResponse{}, fmt.Errorf("读取漏洞失败：%w", err)
	}
	if f == nil {
		return matrixReportResponse{}, errMatrixFindingMissing
	}
	traffic, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return matrixReportResponse{}, fmt.Errorf("读取关联流量失败：%w", err)
	}

	spec, ok := report.ResolveTemplate(tmpl)
	if !ok {
		return matrixReportResponse{}, errMatrixBadTemplate
	}
	snap, err := report.PrepareReportSnapshot(f, traffic, buildTemplateSteps(f.ReproductionSteps), tmpl, time.Now())
	if err != nil {
		return matrixReportResponse{}, err
	}
	// C2 命令审计摘要（可选）：任务有关联 beacon 时附上，否则严格零变化。
	s.injectC2AuditStatement(pg, f, &snap.Input)
	md, techs, err := report.RenderReport(snap)
	if err != nil {
		return matrixReportResponse{}, err
	}
	note := "仅预览，不写库；ATT&CK 为类别级参照，不构成证据、不改验证状态。"
	if spec.WritesReport {
		note = "delivery 为唯一可通过报告自检并写入 findings.report 的模板；本接口仍只预览，不写库。"
	}
	return matrixReportResponse{
		FindingID:         f.ID,
		Template:          string(spec.ID),
		TemplateName:      spec.Name,
		Report:            md,
		ATTACK:            techs,
		Note:              note,
		EvidenceHash:      snap.EvidenceHash,
		EvidenceVersion:   snap.EvidenceVersion,
		NarrativeReusable: snap.NarrativeReusable,
		Issues:            snap.Issues,
	}, nil
}

// matrixInputFromFinding 把 GetFinding + GetFindingTraffic 的结果压成 TemplateInput。
// 与 buildTemplateReport 的差别：这里不查 assets 表（避免第三种取数），资产用 id
// 如实标注；调用方若要可读标签，可在落库路径用 template-fill，不在预览接口里混。
func matrixInputFromFinding(f *db.DBFinding, traffic *db.FindingTraffic) report.TemplateInput {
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
	for _, id := range f.AssetIDs {
		in.Assets = append(in.Assets, fmt.Sprintf("资产 #%d", id))
	}
	in.Steps = buildTemplateSteps(f.ReproductionSteps)
	if traffic != nil {
		for _, b := range traffic.Bindings {
			in.Traffic = append(in.Traffic, report.TemplateTraffic{
				Method:          b.Snapshot.Method,
				URL:             b.Snapshot.URL,
				Status:          b.Snapshot.Status,
				Role:            b.Role,
				Note:            b.Note,
				SourceTrafficID: b.Snapshot.SourceTrafficID,
			})
		}
	}
	return in
}
