package report

// 复现步骤块：三种导出（md-single / md-zip / docx）唯一的证据呈现口径。
//
// 用户口径（2026-11-26 整合）：详细报告正文里的「复现步骤」与关联流量证据
// 本质是同一件事——用真实请求证明漏洞存在。因此合并为唯一一个「复现步骤」块：
// 每条绑定一步，给出
//   1) 步骤标题（序号 + 角色 + method + url）；
//   2) 说明（note —— 该请求如何证明漏洞）；
//   3) 原始**请求**报文全文（请求头 + 请求体）；不输出响应包；
//   4) 该请求对应的截图，紧跟在请求报文下面（仅绑定级存档截图；未存档留空，
//      不再由服务端按报文渲染兜底图）。
//
// 用户口径（2026-11-28 再收一层）：交付物里只该有一个复现章节。「漏洞复现流程」
// 讲做什么、看到什么，「复现步骤」给同一条链上的原始请求——两者被两个 ## 标题
// 切开后，读者得来回对照。所以步骤块不再另立标题，而是并进「漏洞复现流程」段
// 末尾（见 AttachReproSteps）；只有报告里没有这一段时，才退回独立标题，
// 保证确定性报文不丢。
//
// 存档截图写成 traffic:<源流量ID> 伪链接：md-single/md-zip 的 inlineReportShots
// 会解析成 data URI / zip 相对路径，docx 的 docxShotForRef 会映射回真实图片。
// 于是一处生成、三种格式自动归位，无需在渲染层各写一遍。

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// trafficRoleLabel 与前端 finding-traffic-panel.tsx 的 ROLES 保持一致。
func trafficRoleLabel(role string) string {
	switch role {
	case "baseline":
		return "正常对照"
	case "proof":
		return "漏洞证明"
	case "verification":
		return "补充验证"
	case "supporting":
		// 交付报告里不出现「辅助证据」这样的独立证据分类标签：所有证据一律
		// 作为复现流程的步骤内嵌呈现。前端 UI 仍可保留自己的角色文案。
		return "证据补充"
	default:
		return role
	}
}

// savedShotForBinding 取某条绑定真实存档的截图源 ID。只有 TrafficShots 里
// PNG 非空的才是前端已存档的截图；未存档返回空，导出侧留空，不再回退到
// 快照的 SourceTrafficID 让服务端按报文渲染兜底图。
func savedShotForBinding(f *db.DBFinding, bindingID int64) string {
	for _, s := range f.TrafficShots {
		if s.BindingID == bindingID && len(s.PNG) > 0 {
			return s.SourceTrafficID
		}
	}
	return ""
}

// stepTitleForBinding 生成一步的标题：角色 + method + url。note 作为说明单独成段，
// 不塞进标题，保持「### 步骤 N：…」简洁。
func stepTitleForBinding(b db.FindingTrafficBinding) string {
	label := trafficRoleLabel(b.Role)
	method := strings.TrimSpace(b.Snapshot.Method)
	url := strings.TrimSpace(b.Snapshot.URL)
	switch {
	case label != "" && method != "" && url != "":
		return fmt.Sprintf("%s — %s %s", label, method, url)
	case label != "" && url != "":
		return fmt.Sprintf("%s — %s", label, url)
	case method != "" && url != "":
		return fmt.Sprintf("%s %s", method, url)
	case url != "":
		return url
	default:
		return fmt.Sprintf("证据 #%d", b.ID)
	}
}

// trafficPacketText 组装一侧的完整原始报文：头（首行 + 所有 header）+ 正文。
// body 来自导出时 attachTrafficShots 读入的字节（有上限保护），用与截图相同的
// printableBody 口径清洗不可打印字符，避免把二进制正文写进 Markdown / docx。
func trafficPacketText(head string, body []byte) string {
	head = strings.TrimRight(head, "\r\n")
	text := printableBody(body, 0)
	if head == "" {
		return text
	}
	if text == "" {
		return head
	}
	return head + "\n\n" + text
}

// reproSectionHeading 匹配「复现」章节的标题，容忍中文序号（## 三、漏洞复现流程）。
// 除四段式规定的「漏洞复现流程」外，也认历史报告/模型自由发挥写下的「复现步骤」
// 「复现过程」「漏洞复现」——它们承载的是同一件事，导出层应该并进去，而不是
// 在后面再挂一个同名章节。
const reproSectionHeading = `(?:漏洞复现流程|复现步骤|复现过程|漏洞复现)`

// reproHeadingPattern 定位复现章节标题行。
var reproHeadingPattern = regexp.MustCompile(`(?m)^(#{1,6})[ \t]*(?:[一二三四五六七八九十百]+[、.．][ \t]*)?` + reproSectionHeading + `[ \t]*$`)

// reportHasWrittenRepro 判定详细报告正文是否已自己写出完整复现流程（含 RAW 报文）。
// 判据两个同时成立：① 有复现章节标题；② 出现「请求（RAW）」标记。
// 任一不满足则继续并入确定性步骤块，保证原始报文不丢；两个都满足时整块跳过，
// 否则同一请求包会在交付物里出现两遍。
func reportHasWrittenRepro(report string) bool {
	return reproHeadingPattern.MatchString(report) && strings.Contains(report, "请求（RAW）")
}

// reproStepsBody 渲染步骤正文：每步一个 ### 小标题 + 说明 + 请求报文 + 截图。
// 不含「## 复现步骤」这一层标题——合并进复现流程段时它只是该段末的子块。
// 无绑定、或报告正文已自带完整 RAW 复现流程时返回空（避免同一请求出现两遍）。
func reproStepsBody(f *db.DBFinding, report string) (string, int) {
	if f == nil || len(f.TrafficBindings) == 0 {
		return "", 0
	}
	if reportHasWrittenRepro(report) {
		return "", 0
	}
	alreadyShown := map[string]bool{}
	if re := reportTrafficRefPattern(); re != nil {
		for _, m := range re.FindAllStringSubmatch(report, -1) {
			if len(m) == 3 {
				alreadyShown[strings.TrimSpace(m[2])] = true
			}
		}
	}
	var out strings.Builder
	if f.EvidenceVersion != 0 && f.ReportEvidenceVersion != 0 && f.EvidenceVersion != f.ReportEvidenceVersion {
		out.WriteString("> 证据已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "### 步骤 %d：%s\n\n", i+1, stepTitleForBinding(b))
		if note := strings.TrimSpace(b.Note); note != "" {
			fmt.Fprintf(&out, "%s\n\n", strings.ReplaceAll(note, "\n", "\n\n"))
		}
		req := trafficPacketText(b.Snapshot.ReqHead, bodyForBinding(f, b.ID, "request"))
		out.WriteString("**请求（RAW）**\n\n```http\n" + req + "\n```\n\n")
		if src := savedShotForBinding(f, b.ID); src != "" && !alreadyShown[src] && !alreadyShown[b.Snapshot.ID] {
			fmt.Fprintf(&out, "**截图**：![步骤截图 · S%d](traffic:%s)\n\n", i+1, src)
		}
	}
	body := strings.TrimRight(out.String(), "\n")
	if body == "" {
		return "", 0
	}
	return body + "\n", len(f.TrafficBindings)
}

// TrafficEvidenceBlock 渲染一个独立的「复现步骤」块（自带 ## 标题）。
// 只在报告缺少「漏洞复现流程」段时作为退路使用；正常路径走 AttachReproSteps。
func TrafficEvidenceBlock(f *db.DBFinding, report string) string {
	body, n := reproStepsBody(f, report)
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("## 复现步骤（%d）\n\n%s", n, body)
}

// AttachReproSteps 把绑定流量的「原始请求 + 截图」并进详细报告的复现流程。
//
// 优先级：按 URL 把每条绑定的证据插到复现链中「提及同一 URL 的那个步骤」的正文
// 下方（用户口径：截图要跟在对应步骤的数据包下面，不要统一堆在末尾）；匹配不到
// 的绑定保留在复现章节末尾兜底，保证确定性报文不丢。
func AttachReproSteps(f *db.DBFinding, report string) string {
	if f == nil || len(f.TrafficBindings) == 0 || reportHasWrittenRepro(report) {
		return report
	}
	// 报告没有复现章节：退回独立「## 复现步骤（N）」块，保证报文不丢。
	if !reproHeadingPattern.MatchString(report) {
		body, n := reproStepsBody(f, report)
		if n == 0 {
			return report
		}
		return fmt.Sprintf("%s\n\n## 复现步骤（%d）\n\n%s", strings.TrimRight(report, "\n"), n, body)
	}
	matched, unmatched := attachBindingsByURL(f, report)
	if len(unmatched) == 0 {
		return matched
	}
	// 未匹配的绑定：作为复现章节末尾的补充步骤内嵌（不再写「以下为上述流程…」引导句）。
	var tail strings.Builder
	for i, b := range unmatched {
		tail.WriteString("\n\n### ")
		fmt.Fprintf(&tail, "步骤 %d：%s\n\n", i+1, stepTitleForBinding(b))
		tail.WriteString(bindingSnippet(f, b, i+1))
	}
	return appendToReproSection(matched, tail.String())
}

// bindingURLPath 从绑定快照的 URL 提取可匹配的路径片段（去 scheme/host/query）。
// 例：http://127.0.0.1:13000/rest/saveLoginIp?id=1 → /rest/saveLoginIp。
func bindingURLPath(b db.FindingTrafficBinding) string {
	u := strings.TrimSpace(b.Snapshot.URL)
	if u == "" {
		return ""
	}
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			u = rest[j:]
		} else {
			return ""
		}
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return strings.TrimSpace(u)
}

// bindingSnippet 渲染一条绑定的「请求（RAW）+ 截图」片段，不含 ### 步骤标题——
// 它要插在复现链已有步骤的正文下面，所以只给一个轻量小标。
func bindingSnippet(f *db.DBFinding, b db.FindingTrafficBinding, seq int) string {
	var out strings.Builder
	req := trafficPacketText(b.Snapshot.ReqHead, bodyForBinding(f, b.ID, "request"))
	out.WriteString("**请求（RAW）**\n\n```http\n")
	out.WriteString(req)
	out.WriteString("\n```")
	if src := savedShotForBinding(f, b.ID); src != "" {
		fmt.Fprintf(&out, "\n\n**截图**：![步骤截图 · S%d](traffic:%s)", seq, src)
	}
	return out.String()
}

// attachBindingsByURL 按 URL 路径把绑定证据插到复现链对应步骤的正文下方。
// 返回插入后的报告与未能匹配的绑定（调用方兜底到末尾）。
func attachBindingsByURL(f *db.DBFinding, report string) (string, []db.FindingTrafficBinding) {
	// 按 ### 步骤（或 ### 链）标题切分复现章节内的步骤段落。
	lines := strings.Split(report, "\n")
	type stepBlock struct {
		start, end int // lines 索引区间 [start,end)
	}
	var steps []stepBlock
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "### ") {
			start := i + 1
			end := len(lines)
			for j := i + 1; j < len(lines); j++ {
				t := strings.TrimSpace(lines[j])
				if strings.HasPrefix(t, "### ") || (strings.HasPrefix(t, "## ") && !strings.HasPrefix(t, "### ")) {
					end = j
					break
				}
			}
			steps = append(steps, stepBlock{start, end})
		}
	}
	var unmatched []db.FindingTrafficBinding
	// 收集插入点：行索引 -> 要插入的片段（可能有多个绑定命中同一步）。
	inserts := map[int][]string{}
	for i, b := range f.TrafficBindings {
		path := bindingURLPath(b)
		if path == "" {
			unmatched = append(unmatched, b)
			continue
		}
		hit := -1
		for _, st := range steps {
			body := strings.Join(lines[st.start:st.end], "\n")
			if strings.Contains(body, path) {
				// 插到该步骤段落末尾（end 之前），多个绑定按原顺序。
				hit = st.end
				break
			}
		}
		if hit < 0 {
			unmatched = append(unmatched, b)
			continue
		}
		inserts[hit] = append(inserts[hit], bindingSnippet(f, b, i+1))
	}
	if len(inserts) == 0 {
		return report, unmatched
	}
	// 从后往前插，避免行索引位移。
	var out []string
	out = append(out, lines...)
	keys := make([]int, 0, len(inserts))
	for k := range inserts {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for j := len(keys) - 1; j >= 0; j-- {
		k := keys[j]
		block := []string{""}
		for _, snip := range inserts[k] {
			block = append(block, snip, "")
		}
		out = append(out[:k], append(block, out[k:]...)...)
	}
	return strings.Join(out, "\n"), unmatched
}

// appendToReproSection 把兜底片段插到复现章节末尾（下一个同级/更高级标题之前）。
func appendToReproSection(report, tail string) string {
	lines := strings.Split(report, "\n")
	// 找复现章节标题行的层级与位置。
	reproIdx, reproLevel := -1, 0
	for i, line := range lines {
		if reproHeadingPattern.MatchString(strings.TrimSpace(line)) {
			reproIdx = i
			reproLevel = leadingHeadingHashes(strings.TrimSpace(line))
			break
		}
	}
	if reproIdx < 0 {
		return strings.TrimRight(report, "\n") + tail
	}
	// 从下一行起找第一个同级或更高级标题，插到它前面；没有就插到文末。
	at := len(lines)
	for i := reproIdx + 1; i < len(lines); i++ {
		h := leadingHeadingHashes(strings.TrimSpace(lines[i]))
		if h > 0 && h <= reproLevel {
			at = i
			break
		}
	}
	// 重建：前段去尾空行 + tail + 后段。
	prefix := strings.TrimRight(strings.Join(lines[:at], "\n"), "\n")
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString(tail)
	if at < len(lines) {
		b.WriteString("\n")
		b.WriteString(strings.Join(lines[at:], "\n"))
	}
	return b.String()
}

// mergeIntoReproSection 把步骤正文插到复现章节末尾（下一个同级或更高级标题
// 之前）。找不到该段、或段标题层级异常时返回 false，由调用方退回独立块。
func mergeIntoReproSection(report, body string, n int) (string, bool) {
	loc := reproHeadingPattern.FindStringSubmatchIndex(report)
	if loc == nil {
		return "", false
	}
	level := loc[3] - loc[2]
	at := len(report)
	for pos := loc[1]; pos < len(report); {
		line := report[pos:]
		next := strings.IndexByte(line, '\n')
		if next >= 0 {
			line = line[:next]
		}
		if h := leadingHeadingHashes(strings.TrimSpace(line)); h > 0 && h <= level {
			at = pos
			break
		}
		if next < 0 {
			break
		}
		pos += next + 1
	}
	var out strings.Builder
	out.WriteString(strings.TrimRight(report[:at], "\n"))
	// 不再写「以下为上述流程的原始请求与截图」这类引导句——证据步骤直接内联。
	out.WriteString("\n\n")
	out.WriteString(strings.TrimRight(body, "\n"))
	out.WriteString("\n")
	if tail := report[at:]; strings.TrimSpace(tail) != "" {
		out.WriteString("\n")
		out.WriteString(tail)
	}
	return out.String(), true
}

// leadingHeadingHashes 返回 Markdown 标题行的 # 个数，非标题返回 0。
func leadingHeadingHashes(line string) int {
	n := 0
	for n < len(line) && line[n] == '#' {
		n++
	}
	if n == 0 || n > 6 || n >= len(line) {
		return 0
	}
	if line[n] != ' ' && line[n] != '\t' {
		return 0
	}
	return n
}

// bodyForBinding 从已装载的 TrafficShots 中取对应绑定的请求/响应正文。
func bodyForBinding(f *db.DBFinding, bindingID int64, side string) []byte {
	for _, s := range f.TrafficShots {
		if s.BindingID != bindingID {
			continue
		}
		if side == "request" {
			return s.ReqBody
		}
		return s.RespBody
	}
	return nil
}

// capturedAtLabel 保留备用（步骤块不输出时间戳，但 docx/其它调用可能引用）。
func capturedAtLabel(sec int64) string {
	if sec <= 0 {
		return "时间未知"
	}
	return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
}

const hexDigit = "0123456789abcdef"

// printableBody 清洗 RAW 报文正文：制表符展开、换行归一、不可打印字节转 \xNN。
// 用于把录制的二进制正文安全地写进 Markdown / docx 的代码块。
func printableBody(b []byte, cap int) string {
	body := b
	if cap > 0 && len(body) > cap {
		body = body[:cap]
	}
	var sb strings.Builder
	for _, c := range body {
		switch c {
		case '\t':
			sb.WriteString("    ")
		case '\n', '\r':
			sb.WriteByte('\n')
		default:
			if c >= 0x20 {
				sb.WriteByte(c)
			} else {
				sb.WriteString("\\x")
				sb.WriteByte(hexDigit[c>>4])
				sb.WriteByte(hexDigit[c&0x0F])
			}
		}
	}
	return sb.String()
}
