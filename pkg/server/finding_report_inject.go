package server

// 报告治理附注注入：授权声明、C2 命令审计摘要、issue 模板复用措辞。
// 三者都只在能取到真实数据时填入 TemplateInput 对应字段，取不到时留空——
// report 包对空字段零输出，存量报告行为不变。

import (
	"strconv"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/report"
)

// injectAuthorizationStatement 给报告填入绑定的授权声明（含凭证哈希）。
// 未绑定授权凭证时留空，报告不输出该段。
func (s *Server) injectAuthorizationStatement(pg *db.DB, f *db.DBFinding, in *report.TemplateInput) {
	if pg == nil || f == nil || in == nil || f.TaskID == nil {
		return
	}
	in.AuthorizationStatement = pg.AuthorizationStatementForTask(strconv.FormatInt(*f.TaskID, 10))
}

// injectC2AuditStatement 给报告填入 C2 命令审计摘要（事件数/链完整性/签名状态）。
// 任务无关联 beacon 时摘要为 nil，报告不输出该段。
func (s *Server) injectC2AuditStatement(pg *db.DB, f *db.DBFinding, in *report.TemplateInput) {
	if pg == nil || f == nil || in == nil || f.TaskID == nil {
		return
	}
	sum, err := pg.C2AuditSummaryForTask(*f.TaskID)
	if err != nil || sum == nil || sum.BeaconCount == 0 {
		return
	}
	in.C2AuditStatement = report.C2AuditStatementFrom(sum)
}

// injectIssueTemplate 按漏洞类别匹配 issue 模板，填入复用措辞。
// 未命中模板时留空，报告沿用结构化字段（存量行为）。模板只提供措辞，
// 等级/验证/证据仍来自已落库字段。
func (s *Server) injectIssueTemplate(pg *db.DB, f *db.DBFinding, in *report.TemplateInput) {
	if pg == nil || f == nil || in == nil {
		return
	}
	tmpl := pg.MatchFindingTemplate(f.VulnClass)
	if tmpl == nil {
		return
	}
	if tmpl.Description != "" {
		in.TemplateDescription = tmpl.Description
	}
	if tmpl.Remediation != "" {
		in.TemplateRemediation = tmpl.Remediation
	}
}

