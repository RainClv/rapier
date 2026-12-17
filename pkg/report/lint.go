package report

// 漏洞详细报告的确定性校验。报告由 LLM 撰写，提示词只能约束「应该怎么写」，
// 不能保证「写出来是什么」。这里把提示词里的硬性纪律（四段主线、PROSE-ONLY、
// 不贴 RAW、不留占位符）翻译成可判定的规则，供保存前检查与测试复用。
//
// 设计取舍：
//   - 只把「结构性缺失」和「正文贴 RAW」定为阻断项（ReportIssueError）。这两类
//     一旦入库就是交付物残次，且模型在同一会话里能立即改写。
//   - 段落过短、超长、占位符、PoC 脚本、traffic 引用失效都只报警告：它们是质量
//     信号而非硬错误，直接拒收会让「模型能力不足」变成「报告永远为空」。
//   - 不引入任何置信度/概率判断，全部是文本事实的确定性断言。

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ReportIssueLevel 表示校验项的严重程度：Error 阻断保存，Warn 仅提示。
type ReportIssueLevel int

const (
	ReportIssueWarn ReportIssueLevel = iota
	ReportIssueError
)

// ReportIssue 是一条校验结果。Section 标明落在哪一段（可为空）。
type ReportIssue struct {
	Level   ReportIssueLevel
	Section string
	Message string
}

// reportRequiredSections 是补天口径的四段主线，顺序即报告顺序。
var reportRequiredSections = []string{"漏洞描述", "形成原因", "漏洞复现流程", "修复建议"}

// reportSectionMinRunes 是单段正文的最小体量。低于它的段落基本是「缺少校验」
// 这类一句话空话，提示但不阻断。
const reportSectionMinRunes = 60

// reportMaxRunes 是整篇报告的长度上限。超出通常意味着模型把报文/脚本塞进了正文
// （旧九段式报告的实测长度在 2 万字以上），提示但不阻断。
const reportMaxRunes = 15000

// reportHeadingPrefix 匹配 Markdown 标题并剥离常见编号（1. / 一、/ (1)）。
var reportHeadingPrefix = regexp.MustCompile(`^#{1,4}[ \t]*(?:[0-9]+[.、)）][ \t]*|[一二三四五六七八九十]+[、.．)）][ \t]*)?`)

// reportFenceRE 匹配任意围栏代码块的开头，用于判断块语言与块内内容。
var reportFenceRE = regexp.MustCompile("(?m)^```([A-Za-z0-9_+-]*)")

// reportPoCInFence 判断 fenced code 是否像可直接重放的 PoC 脚本。
var reportPoCInFence = regexp.MustCompile(`(?i)\b(curl|wget|nc\s|ncat|python[0-9.]*\s+-c|requests\.|http\.client)\b`)

// reportPlaceholders 是模型偷懒时最常见的占位痕迹。
var reportPlaceholders = []string{"TODO", "待补充", "此处省略", "略去", "【待填", "XXXX", "……（略）"}

// LintFindingReport 对一份详细报告正文做确定性校验。boundTrafficIDs 是该漏洞
// 已绑定的流量 ID 集合，用于判断正文里的 traffic: 截图引用是否指向真实证据；
// 传 nil 表示跳过该项（例如尚未绑定任何流量的漏洞）。
//
// 返回顺序固定：先阻断项，再警告项，同级别内按段落顺序与规则顺序排列，便于
// 直接展示给模型或写进测试断言。
func LintFindingReport(md string, boundTrafficIDs []string) []ReportIssue {
	body := strings.TrimSpace(md)
	if body == "" {
		return []ReportIssue{{Level: ReportIssueError, Message: "报告为空：必须写入四段正文后再保存"}}
	}

	var issues []ReportIssue
	sections, order := splitReportSections(body)

	// 1) 四段主线必须齐。缺失是结构性错误：读者拿到的是一份没有成因或没有
	//    复现流程的报告，无法据此复现或修复。
	for _, want := range reportRequiredSections {
		text, ok := sections[want]
		if !ok {
			issues = append(issues, ReportIssue{
				Level:   ReportIssueError,
				Section: want,
				Message: fmt.Sprintf("缺少「%s」章节：四段主线（%s）必须逐段写出", want, strings.Join(reportRequiredSections, " / ")),
			})
			continue
		}
		if n := len([]rune(strings.TrimSpace(text))); n < reportSectionMinRunes {
			issues = append(issues, ReportIssue{
				Level:   ReportIssueWarn,
				Section: want,
				Message: fmt.Sprintf("「%s」正文仅 %d 字，低于 %d 字下限，疑似一句话空话", want, n, reportSectionMinRunes),
			})
		}
	}

	// 2) PROSE-ONLY：正文不得贴原始报文。RAW 报文与截图由导出层并入
	//    「漏洞复现流程」段末尾（AttachReproSteps），正文重复会让同一请求出现两遍。
	if strings.Contains(body, "```http") || strings.Contains(body, "```HTTP") {
		issues = append(issues, ReportIssue{
			Level:   ReportIssueError,
			Section: "漏洞复现流程",
			Message: "正文包含 ```http 原始报文代码块：复现流程只写散文叙述（做什么 / 观测到什么 / 如何推进因果链），RAW 报文由系统并入复现流程段末尾统一生成",
		})
	}
	for _, mark := range []string{"请求（RAW）", "请求(RAW)", "响应（RAW）", "响应(RAW)"} {
		if strings.Contains(body, mark) {
			issues = append(issues, ReportIssue{
				Level:   ReportIssueError,
				Section: "漏洞复现流程",
				Message: fmt.Sprintf("正文出现「%s」标记：不要在正文粘贴或标注原始报文，交给系统并入复现流程段", mark),
			})
			break
		}
	}

	// 3) PoC 脚本块：正文附可执行利用脚本属于旧版式。修复建议里的验证命令是
	//    合法的，故不阻断，只提示收敛到「修复建议 / 验证方式」。
	if lang, snippet := findPoCFence(body); lang != "" {
		issues = append(issues, ReportIssue{
			Level:   ReportIssueWarn,
			Section: "漏洞复现流程",
			Message: fmt.Sprintf("正文含 ```%s 可执行脚本块（%s）：复现流程用散文描述操作与观测，脚本请并入修复建议的验证方式", lang, snippet),
		})
	}

	// 4) 占位符：说明模型没写完就交稿。
	for _, ph := range reportPlaceholders {
		if strings.Contains(body, ph) {
			issues = append(issues, ReportIssue{
				Level:   ReportIssueWarn,
				Message: fmt.Sprintf("正文残留占位内容「%s」：必须替换为真实内容，证据不足则如实写「未验证」", ph),
			})
		}
	}

	// 5) 长度：超过上限通常意味着把报文/脚本塞进了正文。
	if n := len([]rune(body)); n > reportMaxRunes {
		issues = append(issues, ReportIssue{
			Level:   ReportIssueWarn,
			Message: fmt.Sprintf("报告 %d 字，超过 %d 字建议上限：正文应只写分析与叙述，报文与截图交系统证据块", n, reportMaxRunes),
		})
	}

	// 6) traffic: 截图引用必须指向已绑定流量，否则导出时该图无法解析。
	if len(boundTrafficIDs) > 0 {
		bound := make(map[string]bool, len(boundTrafficIDs))
		for _, id := range boundTrafficIDs {
			bound[strings.TrimSpace(id)] = true
		}
		re := reportTrafficRefPattern()
		seen := map[string]bool{}
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if len(m) != 3 {
				continue
			}
			id := strings.TrimSpace(m[2])
			if id == "" || bound[id] || seen[id] {
				continue
			}
			seen[id] = true
			issues = append(issues, ReportIssue{
				Level:   ReportIssueWarn,
				Message: fmt.Sprintf("截图引用 traffic:%s 不在该漏洞的已绑定流量中：请先绑定该流量，或删除这条引用", id),
			})
		}
	}

	// 固定输出顺序：阻断项在前。
	sort.SliceStable(issues, func(i, j int) bool {
		return issues[i].Level > issues[j].Level
	})
	_ = order
	return issues
}

// HasBlockingReportIssue 判断是否存在阻断保存的问题。
func HasBlockingReportIssue(issues []ReportIssue) bool {
	for _, it := range issues {
		if it.Level == ReportIssueError {
			return true
		}
	}
	return false
}

// FormatReportIssues 把校验结果整理成给模型看的分条清单。
func FormatReportIssues(issues []ReportIssue) string {
	var b strings.Builder
	for _, it := range issues {
		tag := "警告"
		if it.Level == ReportIssueError {
			tag = "必须修复"
		}
		if it.Section != "" {
			fmt.Fprintf(&b, "- [%s·%s] %s\n", tag, it.Section, it.Message)
		} else {
			fmt.Fprintf(&b, "- [%s] %s\n", tag, it.Message)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// splitReportSections 按二级/三级标题切段，返回「段名 → 正文」与出现顺序。
// 段名用「包含四段关键词」判定，以兼容「一、漏洞描述」「1. 漏洞描述」等编号写法。
func splitReportSections(md string) (map[string]string, []string) {
	sections := make(map[string]string, len(reportRequiredSections))
	var order []string
	cur := ""
	var buf strings.Builder
	flush := func() {
		if cur == "" {
			return
		}
		if _, ok := sections[cur]; !ok {
			sections[cur] = buf.String()
			order = append(order, cur)
		} else {
			sections[cur] += "\n" + buf.String()
		}
		buf.Reset()
	}
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			name := sectionNameFromHeading(line)
			if name != "" {
				flush()
				cur = name
				continue
			}
		}
		buf.WriteString(line)
		buf.WriteString("\n")
	}
	flush()
	return sections, order
}

// sectionNameFromHeading 从标题行里认出四段之一；不是四段标题返回空。
func sectionNameFromHeading(line string) string {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "#") {
		return ""
	}
	t = reportHeadingPrefix.ReplaceAllString(t, "")
	t = strings.TrimSpace(t)
	if t == "" {
		return ""
	}
	for _, name := range reportRequiredSections {
		if strings.HasPrefix(t, name) || strings.Contains(t, name) && len([]rune(t)) <= len([]rune(name))+8 {
			return name
		}
	}
	return ""
}

// findPoCFence 找出第一个含可执行请求的围栏代码块，返回语言与首条命中行片段。
func findPoCFence(md string) (string, string) {
	locs := reportFenceRE.FindAllStringSubmatchIndex(md, -1)
	for i := 0; i+1 < len(locs); i += 2 {
		open := locs[i]
		closeLoc := locs[i+1]
		lang := strings.ToLower(strings.TrimSpace(md[open[2]:open[3]]))
		if lang == "" || lang == "text" || lang == "md" || lang == "markdown" {
			continue
		}
		seg := md[open[1]:closeLoc[0]]
		if m := reportPoCInFence.FindString(seg); m != "" {
			snippet := strings.TrimSpace(strings.SplitN(seg, "\n", 2)[0])
			if len([]rune(snippet)) > 40 {
				snippet = string([]rune(snippet)[:40]) + "…"
			}
			return lang, snippet
		}
	}
	return "", ""
}
