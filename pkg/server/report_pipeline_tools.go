package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/report"
)

// V2.3.0：把报告管线的三步暴露给 reporter / planner。与 HTTP 预览共用同一
// 组 report 包纯函数，避免「接口一套口径、agent 另一套口径」。
// 三个工具都不写库：落库仍走既有 update_finding_report / template-fill 闸门。

func (s *Server) reportPipelineTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolCheckReportEvidence(),
		s.toolPrepareReportSnapshot(),
		s.toolRenderReport(),
	}
}

var reportPipelineToolAgents = json.RawMessage(`["planner","reporter","mainagent","auto"]`)

func (s *Server) seedReportPipelineTools() {
	for _, t := range s.reportPipelineTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, reportPipelineToolAgents)
	}
}

type reportPipelineInput struct {
	FindingID string `json:"finding_id"`
	Template  string `json:"template"`
}

func reportPipelineArgs(in json.RawMessage) (reportPipelineInput, error) {
	var a reportPipelineInput
	if err := json.Unmarshal(in, &a); err != nil {
		return a, fmt.Errorf("参数不是合法 JSON：%w", err)
	}
	id := parseProfileID(json.RawMessage(a.FindingID))
	if id <= 0 {
		return a, fmt.Errorf("finding_id 为必填且必须是正整数")
	}
	a.FindingID = fmt.Sprintf("%d", id)
	if a.Template == "" {
		a.Template = string(report.TemplateDelivery)
	}
	return a, nil
}

func (s *Server) reportPipelineSources(ctx context.Context, id int64) (*db.DBFinding, *db.FindingTraffic, error) {
	f, err := s.m.PG().GetFinding(id)
	if err != nil {
		return nil, nil, fmt.Errorf("读取漏洞失败：%w", err)
	}
	if f == nil {
		return nil, nil, fmt.Errorf("漏洞 #%d 不存在", id)
	}
	traffic, err := s.m.PG().GetFindingTraffic(ctx, id)
	if err != nil {
		return nil, nil, fmt.Errorf("读取关联流量失败：%w", err)
	}
	return f, traffic, nil
}

func (s *Server) toolCheckReportEvidence() actool.CoreTool {
	return roTool("check_report_evidence",
		"校验一个漏洞的报告证据是否齐备：证据描述长度、已绑定流量、已落库报告与证据版本是否一致、验证状态。"+
			"只返回检查结果，不写库、不渲染。进入报告阶段或写报告前先调用。",
		objSchema(map[string]any{
			"finding_id": strParam("漏洞记录 ID（finding_report_context 返回的独立 ID，不是探索节点 ID）"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			a, err := reportPipelineArgs(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(json.RawMessage(a.FindingID))
			f, traffic, err := s.reportPipelineSources(ctx, id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			issues := report.CheckReportEvidence(f, traffic)
			return jsonResult(map[string]any{
				"finding_id":       f.ID,
				"ready":            len(issues) == 0,
				"issues":           issues,
				"evidence_version": f.EvidenceVersion,
				"evidence_hash":    report.EvidenceHash(f, traffic),
				"verification":     f.Verification,
			})
		})
}

func (s *Server) toolPrepareReportSnapshot() actool.CoreTool {
	return roTool("prepare_report_snapshot",
		"冻结一次报告产出所需的证据快照：finding 关键字段 + 全部绑定流量，计算稳定指纹。"+
			"已落库且证据版本一致的报告正文会被标记为可复用，避免重复生成。"+
			"只返回快照摘要，不写库、不渲染正文。",
		objSchema(map[string]any{
			"finding_id": strParam("漏洞记录 ID"),
			"template":   strParam("可选：delivery / ticket / brief，默认 delivery"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			a, err := reportPipelineArgs(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			f, traffic, err := s.reportPipelineSources(ctx, parseProfileID(json.RawMessage(a.FindingID)))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			snap, err := report.PrepareReportSnapshot(f, traffic, buildTemplateSteps(f.ReproductionSteps), a.Template, time.Now())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"finding_id":         snap.FindingID,
				"template":           string(snap.Template),
				"evidence_version":   snap.EvidenceVersion,
				"evidence_hash":      snap.EvidenceHash,
				"narrative_reusable": snap.NarrativeReusable,
				"binding_count":      len(snap.Input.Traffic),
				"issues":             snap.Issues,
			})
		})
}

func (s *Server) toolRenderReport() actool.CoreTool {
	return roTool("render_report",
		"按 check_report_evidence → prepare_report_snapshot → render_report 的同一口径产出报告正文。"+
			"证据版本一致时复用已落库正文，否则按确定性模板编排；正文首行带证据指纹。"+
			"本工具只预览，不写 findings.report，落库仍走既有写报告工具与证据版本 CAS。",
		objSchema(map[string]any{
			"finding_id": strParam("漏洞记录 ID"),
			"template":   strParam("可选：delivery / ticket / brief，默认 delivery"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			a, err := reportPipelineArgs(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			f, traffic, err := s.reportPipelineSources(ctx, parseProfileID(json.RawMessage(a.FindingID)))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			snap, err := report.PrepareReportSnapshot(f, traffic, buildTemplateSteps(f.ReproductionSteps), a.Template, time.Now())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			md, techs, err := report.RenderReport(snap)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"finding_id":         snap.FindingID,
				"template":           string(snap.Template),
				"report":             md,
				"attack":             techs,
				"evidence_hash":      snap.EvidenceHash,
				"evidence_version":   snap.EvidenceVersion,
				"narrative_reusable": snap.NarrativeReusable,
				"issues":             snap.Issues,
			})
		})
}
