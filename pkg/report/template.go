package report

// 不依赖模型的结构化报告编排。
//
// 背景：reporter 写报告要调 LLM。额度不足时（insufficient_quota）会话秒退，
// 报告永远为空，而漏洞本身的结构化字段（名称/摘要/证据/影响/修复建议/CVSS）
// 和已捕获流量都是齐的——缺的只是「把它们编成四段式交付物」这一层形。
//
// 三条硬约束：
//  1. 只编排、不生成。正文里的每一句都来自已落库事实（字段、绑定流量的方法/
//     URL/状态码、复现步骤），不做推断、不补数字、不写「可能」「疑似」。
//  2. 与模型报告同格式。仍然四段主线（漏洞描述/形成原因/漏洞复现流程/修复建议）。
//     证据原文与截图直接内联进「漏洞复现流程」对应步骤：导出层 AttachReproSteps
//     按 URL 把原始请求与截图插到叙述步骤下方，正文（入库态）本身不预贴 RAW——
//     否则导出时同一请求会出现两遍，且会被自己的 lint 判为阻断。
//  3. 来源必须自证。首行写明「自动编排、未经模型撰写」并带上证据版本，读者
//     据此判断这份报告能承担多大的交付责任（模型报告是对证据的解读，模板只是
//     对事实的重新排列）。
//
// 因此本文件没有任何随机性、没有时间以外的外部输入：同样的输入必然产出同样的
// 正文，便于测试与审阅。

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// TemplateTraffic 是一条已绑定流量的编排视图。
type TemplateTraffic struct {
	Method          string
	URL             string
	Status          int
	Role            string
	Note            string
	SourceTrafficID string
}

// TemplateStep 是一条已录制复现步骤的编排视图。
type TemplateStep struct {
	Index           int
	Method          string
	Path            string
	Status          int
	SourceTrafficID string
}

// TemplateInput 是编排一份报告所需的全部事实。字段缺省不报错，缺什么就如实
// 说什么——「无证据」本身是可用信息，编造才是不可用信息。
type TemplateInput struct {
	Name             string
	VulnClass        string
	Severity         string
	Summary          string
	Evidence         string
	Impact           string
	Remediation      string
	CVSSVector       string
	Verification     string
	VerificationNote string
	Assets           []string
	// 刻意不接收 TaskDescription：任务描述是内部运维元信息，实测里包含
	// 「worker 可用 Read/Bash 按路径打开：/Users/…/xlsx」这类操作指令与本机路径。
	// 把它写进交付物既泄露内部环境，也不是读者需要的信息；漏洞名称/类别/资产
	// 已经足够定位「这是什么、打的是谁」。
	Traffic []TemplateTraffic
	Steps   []TemplateStep
	// SourceRefs 是已落库的白盒定位（P1-M2），只作修复建议的追溯锚点。
	SourceRefs      []db.SourceRef
	EvidenceVersion int64
	// AuthorizationStatement 是绑定的授权声明（含凭证哈希），由报告入口从
	// task_authorizations 取。为空时不输出该段——存量报告零变化。
	AuthorizationStatement string
	// C2AuditStatement 是绑定的 C2 命令审计摘要（事件数/链完整性/签名状态），
	// 由报告入口从 c2_command_log 取。为空时不输出该段——存量报告零变化。
	C2AuditStatement string
	// TemplateDescription / TemplateRemediation 是从 issue 模板库命中的复用段落
	// （v4 P1）。非空时优先于结构化字段，让一份写好的漏洞描述/修复建议跨任务复用；
	// 空时沿用原行为。模板只提供措辞，事实（等级/验证/证据）仍来自已落库字段。
	TemplateDescription string
	TemplateRemediation string
	GeneratedAt         time.Time
}

// C2AuditStatementFrom 把 C2 命令审计摘要编成报告附注。
// 只陈述可复核的事实（事件计数、链完整性、签名状态），不据此升级任何 finding 的 verification。
// 摘要为 nil 时返回空串——无 C2 会话的任务报告零变化。
func C2AuditStatementFrom(s *db.C2AuditSummary) string {
	if s == nil || s.BeaconCount == 0 {
		return ""
	}
	chain := "完整"
	if s.ChainBroken {
		chain = "断链（检测到哈希断裂）"
	}
	sig := "未启用"
	if s.Signed {
		sig = "已启用，验签通过"
		if s.BadSignature {
			sig = "已启用，签名无效（验签失败）"
		}
	}
	var b strings.Builder
	b.WriteString("## 命令执行审计链\n\n")
	fmt.Fprintf(&b, "本任务关联 %d 个 C2 会话，命令审计链记录 %d 条事件（下发 %d / 回传 %d，其中 %d 条回传通过哈希校验）。",
		s.BeaconCount, s.EventCount, s.DispatchCnt, s.ResultCnt, s.VerifiedCnt)
	fmt.Fprintf(&b, "链完整性：%s；HMAC 签名：%s。", chain, sig)
	b.WriteString("该摘要仅陈述审计链状态，不构成漏洞验证或目标达成证明。")
	return b.String()
}

// templateSectionMinRunes 与 lint 的段落下限同口径：低于它 lint 会报「一句话
// 空话」警告。编排时主动补一句来自事实的说明，而不是让校验器去挑毛病。
const templateSectionMinRunes = 60

// BuildTemplateReport 把结构化事实编排成带正式报告头的四段式 Markdown 报告。
// 报告头给交付对象一眼可见的等级/验证状态/类型/资产/时间；来源声明（未经模型
// 撰写）移到末尾附注，避免内部口吻占据交付物的第一行。
func BuildTemplateReport(in TemplateInput) string {
	var b strings.Builder

	b.WriteString(templateReportHeader(in))
	b.WriteString("\n\n## 漏洞描述\n\n")
	b.WriteString(templateDescription(in))
	b.WriteString("\n\n## 形成原因\n\n")
	b.WriteString(templateCause(in))
	b.WriteString("\n\n## 漏洞复现流程\n\n")
	b.WriteString(templateRepro(in))
	b.WriteString("\n\n## 修复建议\n\n")
	b.WriteString(templateRemediation(in))
	// 来源声明放末尾附注：读者先看结论，末尾再交代这份正文是怎么来的。
	b.WriteString("\n\n---\n\n")
	b.WriteString(templateProvenance(in))
	b.WriteString("\n")
	// 授权声明（可选）：绑定了授权凭证时附在末尾，是"学习研究与未授权攻击"的区分证据。
	if stmt := strings.TrimSpace(in.AuthorizationStatement); stmt != "" {
		b.WriteString("\n\n")
		b.WriteString(stmt)
		b.WriteString("\n")
	}
	// C2 命令审计声明（可选）：任务有 C2 会话时附在末尾，给读者一条可复核的命令执行链摘要。
	if stmt := strings.TrimSpace(in.C2AuditStatement); stmt != "" {
		b.WriteString("\n\n")
		b.WriteString(stmt)
		b.WriteString("\n")
	}

	return b.String()
}

// templateReportHeader 是交付物的正式抬头：标题 + 关键元信息。
// 元信息只放读者判断优先级所必需的字段；内部字段（证据版本、生成方式）不在这里。
func templateReportHeader(in TemplateInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", cleanProse(templateTitle(in)))

	fmt.Fprintf(&b, "- **严重等级**：%s", templateSeverityLabel(in.Severity))
	if cvss := strings.TrimSpace(in.CVSSVector); cvss != "" {
		// CVSSVector 本身已形如 CVSS:3.1/...，去掉重复前缀，只在前面标注版本。
		vec := strings.TrimPrefix(cvss, "CVSS:")
		fmt.Fprintf(&b, "（CVSS %s）", vec)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "- **验证状态**：%s\n", templateVerificationLabel(in))
	fmt.Fprintf(&b, "- **漏洞类型**：%s\n", cleanVulnClass(in.VulnClass))
	if len(in.Assets) > 0 {
		fmt.Fprintf(&b, "- **涉及资产**：%s\n", templateAssetLine(in.Assets))
	}
	at := in.GeneratedAt
	if at.IsZero() {
		at = time.Now()
	}
	fmt.Fprintf(&b, "- **生成时间**：%s", at.Format("2006-01-02 15:04"))
	return b.String()
}

// templateProvenance 是首行的来源声明。它同时承担两个作用：让交付对象知道这份
// 报告没有经过模型解读，以及在模型额度恢复后能精确定位「哪些报告待升级」。
func templateProvenance(in TemplateInput) string {
	at := in.GeneratedAt
	if at.IsZero() {
		at = time.Now()
	}
	ver := "未记录证据版本"
	if in.EvidenceVersion > 0 {
		ver = fmt.Sprintf("证据版本 %d", in.EvidenceVersion)
	}
	return fmt.Sprintf("> 本报告由结构化字段与已捕获证据自动编排，未经模型撰写。依据%s，生成于 %s。",
		ver, at.Format("2006-01-02 15:04"))
}

// templateDescription 给出漏洞的文字描述。等级/类型/资产/验证状态已在报告头
// 统一展示，本段不再重复，只保留上报者写的摘要。摘要经 cleanProse 去掉源码路径
// 与技术括号注释——交付对象是读结论的人，不需要源码行号与内部编号。
func templateDescription(in TemplateInput) string {
	if t := strings.TrimSpace(in.TemplateDescription); t != "" {
		return cleanProse(t)
	}
	summary := cleanProse(in.Summary)
	if summary != "" {
		return summary
	}
	return "该漏洞没有留下文字摘要，仅登记了类别与证据，具体表现见「漏洞复现流程」内嵌的原始请求与截图。"
}

// templateAssetLine 把资产压成一行。上限 4 个：漏洞常常挂在「域名 + 若干
// endpoint」上，全量铺开会把这一行变成日志，而读者只需要知道「打的是谁」。
func templateAssetLine(assets []string) string {
	const maxShown = 4
	uniq := make([]string, 0, len(assets))
	seen := map[string]bool{}
	for _, a := range assets {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] {
			continue
		}
		seen[a] = true
		uniq = append(uniq, a)
	}
	if len(uniq) <= maxShown {
		return strings.Join(uniq, " / ")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(uniq[:maxShown], " / "), len(uniq))
}

// templateCause 给「形成原因」。这里有一条明确的边界：本次测试没有目标源码，
// 所以只能给**类别层面**的成因归类 + 上报记录描述的行为，绝不能说「第 N 行缺少
// 校验」。句子里的「按类别归因」「未定位到具体位置」是刻意保留的限定语。
func templateCause(in TemplateInput) string {
	var b strings.Builder
	cls := cleanVulnClass(in.VulnClass)
	fmt.Fprintf(&b, "按类别归因，本条属于 %s：%s", cls, templateClassCause(in.VulnClass))

	b.WriteString("\n\n本次测试未取得目标源码或配置，成因判断停留在接口行为层，没有定位到具体的代码位置；")
	b.WriteString("若需要精确到实现层的结论，应在取得源码后结合上文的请求路径复核。")

	if impact := cleanProse(in.Impact); impact != "" {
		fmt.Fprintf(&b, "\n\n影响面：%s", impact)
	}
	return b.String()
}

// evidenceChain 是 evidence 里以「【链N】」开头的一段完整攻击链。
type evidenceChain struct {
	heading string // 如「链1」或「链3」
	body    string // 该段全文（含请求/响应/源码定位/观测），原样保留
}

// splitEvidenceChains 把上报者的 evidence 按「【链N】」切成若干段。
// 这种分链叙述是实测里最有说服力的复现记录（带 traffic id、请求响应、
// 源码行号、真假对照），模板必须完整承载，不能压成一句观测摘录。
// 没有链结构时返回 nil，调用方退回原有叙述逻辑。
func splitEvidenceChains(evidence string) []evidenceChain {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" {
		return nil
	}
	// 定位所有「【链...】」标记的起点（按行首）。
	type mark struct {
		at      int // 「【链」在 evidence 中的起始位置
		bodyAt  int // 标题行「】」之后的位置（正文起点）
		heading string
	}
	var marks []mark
	for i := 0; i < len(evidence); {
		lineEnd := strings.IndexByte(evidence[i:], '\n')
		if lineEnd < 0 {
			lineEnd = len(evidence) - i
		}
		line := evidence[i : i+lineEnd]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "【链") {
			if close := strings.Index(trimmed, "】"); close > 0 {
				// 把「【链N】」相对行首的偏移换算成 evidence 绝对位置。
				// 注意：「【」和「】」都是 3 字节 UTF-8，切片必须用 len("【")/len("】")
				// 跳过整个字符，不能用 [1:]——那会从「【」的中间字节（0x80）切起，
				// 产出非法 UTF-8，写库时报 22021 invalid byte sequence。
				lead := strings.Index(line, "【")
				marks = append(marks, mark{
					at:      i + lead,
					bodyAt:  i + lead + close + len("】"),
					heading: strings.TrimSpace(trimmed[len("【"):close]),
				})
			}
		}
		i += lineEnd + 1
	}
	if len(marks) == 0 {
		return nil
	}
	var out []evidenceChain
	for j, m := range marks {
		end := len(evidence)
		if j+1 < len(marks) {
			end = marks[j+1].at
		}
		// 正文从标题行「】」之后开始，到下一条「【链」之前，原样保留。
		body := strings.TrimSpace(evidence[m.bodyAt:end])
		out = append(out, evidenceChain{heading: m.heading, body: body})
	}
	return out
}

// templateRepro 写「漏洞复现流程」。优先原样承载 evidence 里的分链实测记录
// （【链1】…【链6】：请求/响应、traffic id、源码定位、真假对照、观测结论）；
// 没有链结构时退回录制步骤/绑定流量/观测摘录的确定性叙述。
func templateRepro(in TemplateInput) string {
	// 有分链 evidence 时，完整嵌入——这是上报者最可核验的复现证据，
	// 压成几句摘录会丢掉 traffic id、源码行号与对照实验，说服力大幅下降。
	if chains := splitEvidenceChains(in.Evidence); len(chains) > 0 {
		var out strings.Builder
		for i, c := range chains {
			out.WriteString("\n\n### ")
			// 统一编号为「步骤 N」；原链标题作为说明附在后面。
			fmt.Fprintf(&out, "步骤 %d", i+1)
			if c.heading != "" {
				fmt.Fprintf(&out, "：%s", c.heading)
			}
			out.WriteString("\n\n")
			out.WriteString(strings.TrimSpace(c.body))
		}
		return out.String()
	}

	var b strings.Builder

	if len(in.Traffic) == 0 && len(in.Steps) == 0 {
		// 没有绑定流量/录制步骤时，仍要如实引用上报记录里已有的实测结论，
		// 不能一句「未复现」抹掉正文里明明写着的观测结果——那会让报告自相矛盾
		// （描述段说实测弹窗/数据外带，复现段却说无法证明）。
		if sent := templateFirstSentence(in.Summary); sent != "" {
			fmt.Fprintf(&b, "按上报记录，触发路径为：%s", sent)
		}
		if ev := templateEvidenceObservations(in.Evidence); ev != "" {
			fmt.Fprintf(&b, "\n\n上报记录中的实测观测：%s", ev)
		}
		b.WriteString("\n\n上述触发路径与观测结果引自上报记录；该漏洞未绑定原始流量报文，也无法机读重放，")
		b.WriteString("因此具体请求须在目标可达时按上报路径重新抓取并绑定后才能作为机器可核验的证明。")
		b.WriteString("验证等级保持原样，本报告不因文字描述擅自升格。")
		return b.String()
	}

	// 证据原文与截图直接内联进每个步骤（导出层 AttachReproSteps 按 URL 归位），
	// 不再写「以下流程对应本漏洞已绑定的 N 条流量」「紧接在本节末尾」这类引导话。

	// 优先用录制的步骤（带方法/路径/状态码），没有则退回绑定流量。
	if len(in.Steps) > 0 {
		for i, st := range in.Steps {
			fmt.Fprintf(&b, "%d. %s", i+1, templateStepAction(st))
			if st.Status > 0 {
				fmt.Fprintf(&b, "，服务端返回 %d", st.Status)
			}
			b.WriteString("。\n")
		}
	} else {
		for i, tr := range in.Traffic {
			fmt.Fprintf(&b, "%d. %s %s", i+1, nzStr(tr.Method, "请求"), nzStr(tr.URL, "（目标地址缺失）"))
			if tr.Status > 0 {
				fmt.Fprintf(&b, "，服务端返回 %d", tr.Status)
			}
			if lbl := trafficRoleLabel(tr.Role); lbl != "" {
				fmt.Fprintf(&b, "（该请求在本次测试中作为%s）", lbl)
			}
			if note := strings.TrimSpace(tr.Note); note != "" {
				fmt.Fprintf(&b, "，用途说明：%s", templateOneLine(note))
			}
			b.WriteString("。\n")
		}
	}

	b.WriteString("\n上述请求均由本次测试直接发出，凭证携带情况以各步骤内嵌的原始报文头为准；")
	b.WriteString("返回内容与上述状态码一致，即说明该接口在没有额外授权校验的情况下完成了业务处理。")

	return b.String()
}

func templateStepAction(st TemplateStep) string {
	verb := "向"
	method := strings.ToUpper(strings.TrimSpace(st.Method))
	path := strings.TrimSpace(st.Path)
	switch {
	case method != "" && path != "":
		return fmt.Sprintf("%s %s %s 发起请求", verb, method, path)
	case path != "":
		return fmt.Sprintf("%s %s 发起请求", verb, path)
	default:
		return "按文末原始报文重放该步骤"
	}
}

// templateRemediation 优先引用漏洞登记时写下的 remediation（那已经是针对该漏洞
// 的具体方案），没有才退回类别级通用建议 + 三条基线。
func templateRemediation(in TemplateInput) string {
	var b strings.Builder
	if rem := strings.TrimSpace(in.Remediation); rem != "" {
		// 有针对该漏洞的具体方案时，原样引用即可——再拼三条通用基线只会稀释
		// 已写好的处置，让交付物显得模板化。
		b.WriteString("以下修复方案引自该漏洞的处置建议记录：\n\n")
		b.WriteString(rem)
		b.WriteString("\n\n")
	} else if tmpl := strings.TrimSpace(in.TemplateRemediation); tmpl != "" {
		// 自身没有针对性方案、但 issue 模板库命中了同类漏洞的复用建议（v4 P1）。
		b.WriteString("以下修复建议复自模板库：\n\n")
		b.WriteString(cleanProse(tmpl))
		b.WriteString("\n\n")
	} else {
		// 只有类别级通用建议时，才补三条基线，把方向落到可执行的通用要求。
		b.WriteString("该漏洞没有留下针对性修复方案，按类别给出通用处置：")
		b.WriteString(templateClassFix(in.VulnClass))
		b.WriteString("\n\n")
		b.WriteString("落地时建议同时满足三条基线：在服务端对每个请求做身份与对象归属校验，")
		b.WriteString("不依赖前端隐藏入口；涉及的凭证、密钥与业务数据按最小权限授予；")
		b.WriteString("对敏感读取与批量枚举行为记录审计日志，便于事后发现同类调用。\n\n")
	}
	b.WriteString("修复上线后，建议用同一组请求回归验证：预期不再返回敏感数据、不再进入受保护分支。")
	if len(in.SourceRefs) > 0 {
		b.WriteString("\n\n白盒审计定位到的源码位置（静态候选，需人工复核后修改）：\n\n")
		for i, ref := range in.SourceRefs {
			b.WriteString(fmt.Sprintf("%d. `%s:%d`", i+1, ref.File, ref.Line))
			if ref.RuleID != "" {
				b.WriteString("（规则 " + ref.RuleID + "")
				if ref.CWE != "" {
					b.WriteString("，" + ref.CWE)
				}
				b.WriteString("）")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// classCauseRule 是「类别关键词 → 共性成因」的一条确定性规则。
type classCauseRule struct {
	keys  []string
	cause string
}

// templateClassCauseRules 有序列出各类漏洞的共性成因。复合漏洞（如
// 「XSS + 越权 + JWT 算法混淆」）会同时命中多条，成因必须逐条列出，
// 而不是用旧实现里 switch 的「第一个命中」以偏概全地冒充整条漏洞的成因。
var templateClassCauseRules = []classCauseRule{
	{[]string{"jwt", "算法混淆", "alg confusion", "cwe-347"}, "令牌验签没有固定算法白名单，公钥被当作 HMAC 密钥使用，攻击者可自造对称签名令牌冒充任意用户身份。"},
	{[]string{"xss", "跨站", "cwe-79"}, "响应把外部输入直接写回页面，没有做输出编码，脚本在受害者浏览器里执行。"},
	{[]string{"authorization", "idor", "越权", "cwe-639", "cwe-284"}, "服务端在处理对象引用时没有校验请求者与目标的归属关系，请求中带出对象标识即可取回或改写不属于自己的数据。"},
	{[]string{"authentication", "unauth", "未授权", "匿名", "cwe-306", "cwe-287"}, "接口把「已登录」当作唯一门槛，或根本没有设置门槛，匿名请求也能进入业务处理逻辑并拿到结果。"},
	{[]string{"rate-limit", "brute", "暴力", "枚举", "cwe-307"}, "认证与查询入口没有对单位时间内的尝试次数做限制，口令或标识空间可以被在线枚举。"},
	{[]string{"私钥", "密钥", "sensitive", "信息泄露", "disclosure", "cwe-200", "cwe-321"}, "敏感数据（配置、密钥或业务记录）被放在匿名可达的读取面上，访问控制没有覆盖到该接口。"},
	{[]string{"sql", "注入", "cwe-89"}, "SQL 语句由外部输入拼接而成，参数没有走绑定，输入可以改变查询语义。"},
	{[]string{"ssrf", "cwe-918"}, "服务端按外部输入发起请求，没有限制目标地址范围，内网与元数据端点因此可达。"},
	{[]string{"upload", "上传", "cwe-434"}, "上传接口只校验扩展名或 MIME，没有校验实际内容与可执行性，文件可能被当作脚本解释。"},
	{[]string{"csrf", "cwe-352"}, "状态变更接口没有校验请求来源或 CSRF token，第三方页面可以代用户发起操作。"},
}

// templateClassCause 给出类别层面的成因。单类别返回一句话；复合类别逐条列出
// 所有命中的成因（①②③），不取第一个以偏概全。它给的是共性成因，不针对具体
// 目标下结论——所以 templateCause 里必须同时带「按类别归因」「未定位到代码位置」。
func templateClassCause(class string) string {
	c := strings.ToLower(class)
	var hits []string
	for _, rule := range templateClassCauseRules {
		if containsAny(c, rule.keys...) && !containsStr(hits, rule.cause) {
			hits = append(hits, rule.cause)
		}
	}
	if len(hits) == 0 {
		return "服务端对不可信输入的信任边界划分不完整，外部可控的参数进入了本应受保护的处理分支。"
	}
	if len(hits) == 1 {
		return hits[0]
	}
	// 复合漏洞：逐条列成因。序号用 circled numbers，最多 9 条（规则表远小于此）。
	var b strings.Builder
	marks := []string{"①", "②", "③", "④", "⑤", "⑥", "⑦", "⑧", "⑨"}
	for i, h := range hits {
		mark := "•"
		if i < len(marks) {
			mark = marks[i]
		}
		b.WriteString(mark)
		b.WriteString(h)
		if i < len(hits)-1 {
			// 成因句自带句号，避免「。；」的重复标点。
			if !strings.HasSuffix(h, "。") {
				b.WriteString("；")
			}
		}
	}
	return b.String()
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// templateClassFix 是类别级通用修复方向，仅在漏洞没有针对性 remediation 时使用。
func templateClassFix(class string) string {
	c := strings.ToLower(class)
	switch {
	case containsAny(c, "authorization", "idor", "越权", "cwe-639", "cwe-284"):
		return "在服务端对每个对象级操作做归属校验：以会话身份反查对象所有者，不信任请求里传入的 id；对批量接口同样逐条校验，不能只在列表层过滤。"
	case containsAny(c, "authentication", "unauth", "未授权", "匿名", "cwe-306", "cwe-287"):
		return "为接口补上认证与授权两层校验，并在网关层统一拦截未认证请求，避免新增接口时遗漏。"
	case containsAny(c, "rate-limit", "brute", "暴力", "枚举", "cwe-307"):
		return "对认证与枚举入口加频率限制与失败计数，超阈值后延迟响应或锁定，并记录来源 IP 便于审计。"
	case containsAny(c, "私钥", "密钥", "sensitive", "信息泄露", "disclosure", "cwe-200", "cwe-321"):
		return "把该接口收回到需要认证的后端路由，敏感字段改为服务端持有、按需下发；已泄露的密钥与配置应立即轮换。"
	case containsAny(c, "sql", "注入", "cwe-89"):
		return "改用参数化查询或预编译语句，禁止把外部输入拼进 SQL；同时收敛数据库账号权限。"
	case containsAny(c, "xss", "跨站", "cwe-79"):
		return "按输出上下文做编码，并对富文本走白名单过滤；补上 CSP 作为纵深防御。"
	case containsAny(c, "ssrf", "cwe-918"):
		return "对出站请求做目标白名单与地址解析后校验，禁止访问内网与元数据地址段。"
	case containsAny(c, "upload", "上传", "cwe-434"):
		return "校验文件真实类型与内容，落盘目录禁止脚本执行，文件名与路径由服务端生成。"
	default:
		return "在该接口的入口处补齐输入校验与权限判断，把外部可控参数收敛到明确的白名单内。"
	}
}

func templateSeverityLabel(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "未分级"
	}
}

func templateVerificationLabel(in TemplateInput) string {
	switch strings.TrimSpace(in.Verification) {
	case "verified":
		switch {
		case strings.HasPrefix(in.VerificationNote, "retest:"):
			return "已由独立复测确认"
		case strings.HasPrefix(in.VerificationNote, "review:"):
			return "已由独立复核重放确认"
		default:
			return "已绑定可复现的流量证据"
		}
	case "untestable":
		return "已做独立复核但被环境/凭据挡住，无法判定"
	default:
		return "仅上报者自述，尚未独立复现"
	}
}

// templateTitle 优先用可读名称，其次类别，最后兜底——与页面展示口径一致。
func templateTitle(in TemplateInput) string {
	if name := strings.TrimSpace(in.Name); name != "" {
		return name
	}
	if cls := strings.TrimSpace(in.VulnClass); cls != "" {
		return cls
	}
	return "未命名漏洞"
}

// templateFirstSentence 取摘要的首句作为引文，最多 80 字。只取原文，不改写：
// 引文一旦被改写就不再是被引用者的意思。上限比摘要本身短，是因为它要嵌进
// 「归类依据是……」这句里，太长会把成因段变成第二份摘要。
func templateFirstSentence(s string) string {
	s = strings.TrimSpace(templateOneLine(s))
	if s == "" {
		return ""
	}
	for _, sep := range []string{"。", "；", "——", "\n"} {
		if i := strings.Index(s, sep); i > 0 {
			s = s[:i]
			break
		}
	}
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 80 {
		// 截断时用省略号收尾，不再补句号——「…。」在交付物里读起来像笔误。
		return string(r[:80]) + "…"
	}
	if !strings.HasSuffix(s, "。") {
		s += "。"
	}
	return s
}

// templateEvidenceObservations 从上报的 evidence 文字里挑出「实测结论」句，
// 供复现流程在无绑定流量时如实引用。只取原文句子、不改写，最多 3 句，
// 每句截到 120 字，避免把整段证据复制进正文。挑不到就返回空串。
func templateEvidenceObservations(evidence string) string {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" {
		return ""
	}
	marks := []string{"实测", "验证", "观测", "捕获", "dialog", "逐字相等", "返回 200", "成功", "读到", "执行"}
	// 按中文句号/分号/换行切句，保留标记词所在句。
	parts := strings.FieldsFunc(evidence, func(r rune) bool {
		return r == '。' || r == '；' || r == '\n'
	})
	var picked []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || !containsAny(p, marks...) {
			continue
		}
		if r := []rune(p); len(r) > 120 {
			p = string(r[:120]) + "…"
		}
		picked = append(picked, p+"。")
		if len(picked) >= 3 {
			break
		}
	}
	return strings.Join(picked, "")
}

// templateOneLine 把多行文本压成一行，供清单式叙述使用。
func templateOneLine(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.Join(strings.Fields(s), " ")
}

func nzStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ---- 报告美化：清洗交付物里的技术噪音 ----
//
// 交付对象读的是「这是什么、怎么证明、怎么修」，不是源码定位与内部编号。
// 这些清洗只作用于描述/成因/类型元信息，绝不碰复现流程（evidence 分链原文）——
// 那里面的 traffic id、请求报文、观测数据是实证，必须原样保留。

var (
	// 源码路径 + 行号：build/server.js:637、frontend/src/app/x.ts:40-65、insecurity.js:211
	srcLocRe = regexp.MustCompile(`[\w./-]+\.(?:js|ts|go|py|java|php|rb|cs)(?::\d+(?:-\d+)?)?`)
	// 括号技术注释：只删含明确技术标记的括号，避免误删正常语义。不限长度，
	// 以免长注释（含多个源码行号）匹配不到而留下空括号。
	techParenRe = regexp.MustCompile(`（[^）]*(?:鉴权中间件|未限定|algorithms|sanitizeSecure|jsonwebtoken|jws|alg|混淆|canActivate|innerHTML|DomSanitizer|偏移|编译产物|sha256|:54|:58|enabled)[^）]*）`)
	// 中文标点两侧多余空白：「X、 Y」→「X、Y」。
	spaceAroundPunctRe = regexp.MustCompile(`\s*([、，；。])\s*`)
	// 连接词后紧跟中文前的多余空格：「可能导致 会话」→「可能导致会话」。
	spaceBeforeCJKAfterConnectorRe = regexp.MustCompile(`(可能导致|属于|依据)\s+([\x{4e00}-\x{9fff}])`)
	// 删路径后残留的「被 <空格> 在」语病：「被  在签发」→「被服务端在签发」。
	danglingBeiZaiRe = regexp.MustCompile(`被\s+在`)
	// CWE 编号：CWE-79、CWE-862/639、CWE-347
	cweRe = regexp.MustCompile(`CWE-\d+(?:/\d+)*`)
	// 英文别名括号：（Stored XSS）、(Cross-Site Request Forgery ...)
	aliasParenRe = regexp.MustCompile(`[（(][A-Za-z][^)）]{0,60}[)）]`)
	// 中英/数字粘连边界（删路径后可能出现）：saveLoginIp把 -> saveLoginIp 把。
	asciiBeforeCJK = regexp.MustCompile(`([a-zA-Z0-9])([\x{4e00}-\x{9fff}])`)
	cjkBeforeAscii = regexp.MustCompile(`([\x{4e00}-\x{9fff}])([a-zA-Z0-9])`)
)

// cleanVulnClass 把漏洞类型压成干净的中文名：去 CWE 编号、去英文别名括号、
// 去 ⇒ 会话接管这类推断尾巴只保留到最后一个可读中文类目。用于头部「漏洞类型」。
func cleanVulnClass(class string) string {
	s := strings.TrimSpace(class)
	if s == "" {
		return "未分类"
	}
	s = cweRe.ReplaceAllString(s, "")
	s = aliasParenRe.ReplaceAllString(s, "")
	// 去掉残留的 + / ⇒ 连接符。
	s = strings.ReplaceAll(s, "+", "、")
	s = strings.ReplaceAll(s, "⇒", "，可能导致")
	// 收紧密接中文标点两侧的空白：「X、 Y」→「X、Y」，「能 会话」→「能会话」。
	s = strings.Join(strings.Fields(s), " ")
	s = spaceAroundPunctRe.ReplaceAllString(s, "${1}")
	s = spaceBeforeCJKAfterConnectorRe.ReplaceAllString(s, "${1}${2}")
	s = strings.Trim(s, " 、，")
	// 「缺失对象级授权越权写入他人用户记录」这类拼接，插入顿号提升可读性由
	// 原文本身决定，不再做语义推断。
	return s
}

// cleanProse 清洗描述/成因正文：删源码路径行号与明确的技术括号注释，
// 再收紧多余空格。保留技术缩写（alg / payload 等）——它们是复现理解的必要信息。
func cleanProse(s string) string {
	out := srcLocRe.ReplaceAllString(s, "")
	out = techParenRe.ReplaceAllString(out, "")
	// 清理删路径/括号后残留的空括号、孤立标点与语病。
	out = strings.ReplaceAll(out, "（）", "")
	out = strings.ReplaceAll(out, "（；", "，")
	out = danglingBeiZaiRe.ReplaceAllString(out, "被服务端在")
	out = strings.ReplaceAll(out, "，，", "，")
	out = strings.ReplaceAll(out, "  ", " ")
	// 中英文粘连处补空格：saveLoginIp把 → saveLoginIp 把。
	out = asciiBeforeCJK.ReplaceAllString(out, "${1} ${2}")
	out = cjkBeforeAscii.ReplaceAllString(out, "${1} ${2}")
	return strings.TrimSpace(out)
}
