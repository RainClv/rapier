package report

// P16-3：报告模板矩阵。把「同一份已落库事实」按不同交付场景编成不同形态的
// 正文，而不是给一份模板加开关。三种模板共用 TemplateInput，不产生新事实。
//
// 边界：
//   - 只有 delivery 是四段式详细报告，能通过 LintFindingReport 并写入 findings.report；
//     ticket / brief 是预览型交付物，刻意不写库——它们不满足四段 lint，也不该
//     覆盖模型报告或模板正文。
//   - 模板选择是显式 id，不由模型猜、不按严重等级自动切；调用方传什么就用什么。
//   - 全文确定性：同样输入（含 GeneratedAt）必然得到同样正文，便于审阅与回归。

import (
	"fmt"
	"strings"
	"time"
)

// TemplateID 是模板矩阵里的稳定标识，进入 API 入参与响应。
type TemplateID string

const (
	TemplateDelivery TemplateID = "delivery" // 四段式交付报告（可写入 findings.report）
	TemplateTicket   TemplateID = "ticket"   // 修复工单（预览）
	TemplateBrief    TemplateID = "brief"    // 风险摘要（预览）
)

// TemplateSpec 是矩阵的一行。WritesReport 明确区分「能落库」与「只能预览」，
// 防止调用方把 ticket 写进 findings.report 后被 lint 判为残次。
type TemplateSpec struct {
	ID           TemplateID `json:"id"`
	Name         string     `json:"name"`
	Purpose      string     `json:"purpose"`
	WritesReport bool       `json:"writes_report"`
}

var matrixTemplates = []TemplateSpec{
	{
		ID:           TemplateDelivery,
		Name:         "标准交付报告",
		Purpose:      "四段式详细报告，含证据定位与 ATT&CK 参照；唯一可写入 findings.report 的模板",
		WritesReport: true,
	},
	{
		ID:           TemplateTicket,
		Name:         "修复工单",
		Purpose:      "面向研发工单系统，突出影响与修复动作，证据只给定位不给正文",
		WritesReport: false,
	},
	{
		ID:           TemplateBrief,
		Name:         "风险摘要",
		Purpose:      "面向管理层与交接，给等级/验证状态/资产与风险判断，不展开复现细节",
		WritesReport: false,
	},
}

// MatrixTemplates 返回矩阵快照。返回副本，调用方改不动包内状态。
func MatrixTemplates() []TemplateSpec {
	out := make([]TemplateSpec, len(matrixTemplates))
	copy(out, matrixTemplates)
	return out
}

// ResolveTemplate 按 id 解析模板，大小写与首尾空白不敏感。
func ResolveTemplate(raw string) (TemplateSpec, bool) {
	want := strings.ToLower(strings.TrimSpace(raw))
	for _, spec := range matrixTemplates {
		if string(spec.ID) == want {
			return spec, true
		}
	}
	return TemplateSpec{}, false
}

// BuildMatrixReport 按模板 id 编排正文，同时返回该条目的 ATT&CK 参照。
// 未知模板返回错误；模板矩阵不做默认兜底——静默换模板比报错更危险。
func BuildMatrixReport(in TemplateInput, id TemplateID) (string, []ATTACKTechnique, error) {
	spec, ok := ResolveTemplate(string(id))
	if !ok {
		return "", nil, fmt.Errorf("未知报告模板 %q（可选：delivery / ticket / brief）", id)
	}
	techs := MapATTACK(in.VulnClass)
	var md string
	switch spec.ID {
	case TemplateDelivery:
		md = BuildTemplateReport(in) + "\n\n" + ATTACKMarkdown(in.VulnClass, techs) + "\n"
	case TemplateTicket:
		md = buildTicketReport(in, techs)
	case TemplateBrief:
		md = buildBriefReport(in, techs)
	}
	return md, techs, nil
}

// matrixProvenance 是三种模板共用的首行来源声明。ticket / brief 不是四段报告，
// 但同样要自证「未经模型撰写、只是确定性编排」，避免被误当成模型解读。
func matrixProvenance(in TemplateInput, kind string) string {
	at := in.GeneratedAt
	if at.IsZero() {
		at = time.Now()
	}
	ver := "未记录证据版本"
	if in.EvidenceVersion > 0 {
		ver = fmt.Sprintf("证据版本 %d", in.EvidenceVersion)
	}
	return fmt.Sprintf("> 本%s由结构化字段与已捕获证据确定性编排，未经模型撰写。依据%s，生成于 %s。",
		kind, ver, at.Format("2006-01-02 15:04"))
}

// buildTicketReport 面向修复动作：先给定位信息，再给影响与修复方案，最后给
// 证据规模与 ATT&CK 参照。不复述摘要全文——工单读者要的是「改什么」。
func buildTicketReport(in TemplateInput, techs []ATTACKTechnique) string {
	var b strings.Builder
	b.WriteString(matrixProvenance(in, "修复工单"))
	b.WriteString("\n\n# ")
	b.WriteString(templateTitle(in))
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "- 漏洞类别：%s\n", nzStr(in.VulnClass, "未分类"))
	fmt.Fprintf(&b, "- 严重等级：%s\n", templateSeverityLabel(in.Severity))
	fmt.Fprintf(&b, "- 验证状态：%s\n", templateVerificationLabel(in))
	if len(in.Assets) > 0 {
		fmt.Fprintf(&b, "- 涉及资产：%s\n", templateAssetLine(in.Assets))
	}

	b.WriteString("\n## 影响\n\n")
	if impact := strings.TrimSpace(in.Impact); impact != "" {
		b.WriteString(impact)
	} else if summary := strings.TrimSpace(in.Summary); summary != "" {
		fmt.Fprintf(&b, "登记记录描述：%s", templateOneLine(summary))
	} else {
		b.WriteString("漏洞登记记录未填写影响面；请按类别与下述证据规模自行评估业务影响，本工单不代为推断。")
	}

	b.WriteString("\n\n## 修复动作\n\n")
	if rem := strings.TrimSpace(in.Remediation); rem != "" {
		b.WriteString(rem)
	} else {
		fmt.Fprintf(&b, "未留下针对性方案；按类别通用处置：%s", templateClassFix(in.VulnClass))
	}
	b.WriteString("\n\n修复上线后，用本报告定位的证据做同一组请求回归；预期不再命中原触发路径。")

	b.WriteString("\n\n## 证据定位\n\n")
	fmt.Fprintf(&b, "本条已绑定 %d 条流量、%d 个录制复现步骤", len(in.Traffic), len(in.Steps))
	if len(in.Traffic) == 0 && len(in.Steps) == 0 {
		b.WriteString("；当前无可用证据，复现需在目标可达时重新抓取后绑定，本工单不声称已复现")
	} else {
		b.WriteString("；原始请求报文与截图由系统统一并入标准交付报告的复现流程段")
	}
	b.WriteString("。\n\n" + ATTACKMarkdown(in.VulnClass, techs) + "\n")
	return b.String()
}

// buildBriefReport 面向快速交接：给等级、验证状态、资产与一句话风险判断，
// 不展开复现步骤，也不贴任何报文。ATT&CK 段只列战术名，便于看覆盖。
func buildBriefReport(in TemplateInput, techs []ATTACKTechnique) string {
	var b strings.Builder
	b.WriteString(matrixProvenance(in, "风险摘要"))
	b.WriteString("\n\n# 风险摘要：")
	b.WriteString(templateTitle(in))
	b.WriteString("\n\n")
	fmt.Fprintf(&b, "- 严重等级：%s", templateSeverityLabel(in.Severity))
	if cvss := strings.TrimSpace(in.CVSSVector); cvss != "" {
		fmt.Fprintf(&b, "（CVSS：%s）", cvss)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- 验证状态：%s\n", templateVerificationLabel(in))
	fmt.Fprintf(&b, "- 漏洞类别：%s\n", nzStr(in.VulnClass, "未分类"))
	if len(in.Assets) > 0 {
		fmt.Fprintf(&b, "- 涉及资产：%s\n", templateAssetLine(in.Assets))
	}

	b.WriteString("\n## 风险判断\n\n")
	if summary := strings.TrimSpace(in.Summary); summary != "" {
		b.WriteString(templateOneLine(summary))
	} else {
		fmt.Fprintf(&b, "登记记录未写摘要；按类别「%s」已知 %d 条绑定流量，风险细节见标准交付报告。",
			nzStr(in.VulnClass, "未分类"), len(in.Traffic))
	}
	b.WriteString("\n\n本摘要只重述已登记事实与证据规模，不改变该漏洞的验证状态或影响等级；")
	b.WriteString("需要复现步骤与修复方案时，切到标准交付报告或修复工单。")

	b.WriteString("\n\n## 战术覆盖\n\n")
	if len(techs) == 0 {
		b.WriteString("该类别无确定性 ATT&CK 参照，不在此处臆测战术归属。\n")
	} else {
		for _, t := range techs {
			fmt.Fprintf(&b, "- %s：%s（%s）\n", t.ID, t.Tactic, t.Name)
		}
		b.WriteString("\n战术名为类别级参照，不构成漏洞成立的证据。\n")
	}
	return b.String()
}
