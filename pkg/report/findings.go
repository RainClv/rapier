package report

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。
// MarkdownShot 是一条漏洞的一张待导出截图：Name 是 zip 内文件名，PNG 是字节。
// StepIndex > 0 表示人工补到该复现步骤截图位的图；SourceTrafficID 是报文截图
// 对应的源流量 ID，用于把图插回写了对应 traffic_id 的步骤下方。
type MarkdownShot struct {
	Name            string
	Caption         string
	PNG             []byte
	StepIndex       int
	SourceTrafficID string
}

// markdownShotPlan 是「正文插入 + zip 附件」共用的唯一截图清单。
// shots 为最终实际导出的图；byStep/byTraffic 记录它们在正文中该插到哪一步。
type markdownShotPlan struct {
	finding         *db.DBFinding
	shots           []MarkdownShot
	byStep          map[int][]int
	byTraffic       map[string][]int
	byReportTraffic map[string]MarkdownShot // traffic:<id> → 报告应引用的那张图
}

// buildMarkdownShotPlan 按 docx 的「一步一图」口径整理截图：
//   - 人工补图优先占住对应复现步骤的截图位；
//   - 报文截图按 SourceTrafficID 插到引用该流量的步骤下方；
//   - 被人工图顶替且没有被别的步骤显式引用的报文图不导出，避免重复；
//   - 没有匹配步骤的图留在末尾「截图证据」段兜底。
func buildMarkdownShotPlan(f *db.DBFinding) *markdownShotPlan {
	p := &markdownShotPlan{
		finding:         f,
		byStep:          make(map[int][]int),
		byTraffic:       make(map[string][]int),
		byReportTraffic: make(map[string]MarkdownShot),
	}
	if f == nil {
		return p
	}

	stepSet := make(map[int]bool, len(f.ReproductionSteps))
	for _, st := range f.ReproductionSteps {
		stepSet[st.StepIndex] = true
	}
	manualSteps := make([]int, 0, len(f.ReproductionShots))
	extraSteps := make([]int, 0, len(f.ReproductionShots))
	for step := range f.ReproductionShots {
		if stepSet[step] {
			manualSteps = append(manualSteps, step)
		} else {
			extraSteps = append(extraSteps, step)
		}
	}
	sort.Ints(manualSteps)
	sort.Ints(extraSteps)

	addManual := func(step int) {
		s, ok := f.ReproductionShots[step]
		if !ok || len(s.PNG) == 0 || len(p.shots) >= shotMaxMarkdownShots {
			return
		}
		if stepSet[step] {
			p.byStep[step] = append(p.byStep[step], len(p.shots))
		}
		p.shots = append(p.shots, MarkdownShot{
			Name:      fmt.Sprintf("step-%d.png", step),
			Caption:   fmt.Sprintf("步骤截图 · S%d", step),
			PNG:       s.PNG,
			StepIndex: step,
		})
	}
	for _, step := range manualSteps {
		addManual(step)
	}
	// 补图存在但复现步骤里已无对应步骤时不丢弃，作为兜底图输出。
	for _, step := range extraSteps {
		addManual(step)
	}

	type trafficCandidate struct {
		shot   MarkdownShot
		source string
	}
	candidates := make([]trafficCandidate, 0, len(f.TrafficShots))
	for _, s := range f.TrafficShots {
		png := s.PNG
		if len(png) == 0 {
			var err error
			png, err = RenderTrafficShot(s)
			if err != nil || len(png) == 0 {
				continue
			}
		}
		caption := "报文截图 · #" + fmt.Sprint(s.BindingID)
		if s.Role != "" {
			caption += "(" + s.Role + ")"
		}
		source := strings.TrimSpace(s.SourceTrafficID)
		candidates = append(candidates, trafficCandidate{
			shot: MarkdownShot{
				Name:            fmt.Sprintf("traffic-%d.png", s.BindingID),
				Caption:         caption,
				PNG:             png,
				SourceTrafficID: s.SourceTrafficID,
			},
			source: source,
		})
	}

	// covered：该流量已被某一步的人工图顶替。referenced：另有步骤显式引用它，
	// 这种情况下仍要画出来（与 docx  writer 的行为一致）。
	covered, referenced := map[string]bool{}, map[string]bool{}
	for _, st := range f.ReproductionSteps {
		id := strings.TrimSpace(st.TrafficID)
		if id == "" {
			continue
		}
		if s, ok := f.ReproductionShots[st.StepIndex]; ok && len(s.PNG) > 0 {
			covered[id] = true
		} else {
			referenced[id] = true
		}
	}
	for _, c := range candidates {
		if len(p.shots) >= shotMaxMarkdownShots {
			break
		}
		if covered[c.source] && !referenced[c.source] {
			continue
		}
		p.byTraffic[c.source] = append(p.byTraffic[c.source], len(p.shots))
		p.shots = append(p.shots, c.shot)
	}

	// 详细报告里 agent 写的是 ![alt](traffic:<源流量ID>) 伪链接。导出时按
	// 「该步骤有人工补图就用人工图，否则用报文图」解析成真正可打开的截图。
	shotByStep := func(step int) (MarkdownShot, bool) {
		for _, idx := range p.byStep[step] {
			return p.shots[idx], true
		}
		return MarkdownShot{}, false
	}
	shotBySource := func(id string) (MarkdownShot, bool) {
		for _, idx := range p.byTraffic[id] {
			return p.shots[idx], true
		}
		return MarkdownShot{}, false
	}
	for _, st := range f.ReproductionSteps {
		id := strings.TrimSpace(st.TrafficID)
		if id == "" {
			continue
		}
		if shot, ok := shotByStep(st.StepIndex); ok {
			p.byReportTraffic[id] = shot
		} else if shot, ok := shotBySource(id); ok {
			p.byReportTraffic[id] = shot
		}
	}
	for id := range p.byTraffic {
		if _, ok := p.byReportTraffic[id]; ok {
			continue
		}
		if shot, ok := shotBySource(id); ok {
			p.byReportTraffic[id] = shot
		}
	}
	return p
}

// shotByName 按 zip/正文里使用的文件名找已装载的截图，供详细报告中的相对
// 图片引用在 md-single 下改写为 data URI。
func (p *markdownShotPlan) shotByName(name string) (MarkdownShot, bool) {
	for _, s := range p.shots {
		if s.Name == name {
			return s, true
		}
	}
	return MarkdownShot{}, false
}

// reportShotRefPattern 匹配详细报告里形如 `![...](evidence/<fid>/shots/step-1.png)`
// 的相对图片引用。md-single 需要把它换成内嵌 data URI。
func reportShotRefPattern(findingID int64) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`!\[([^\]]*)\]\(evidence/%d/shots/([^)]+)\)`, findingID))
}

// reportTrafficRefPattern 匹配 agent 在详细报告里写的伪链接：
// `![步骤 N 报文截图](traffic:<源流量ID>)`。导出时按一步一图口径解析成真实图片。
func reportTrafficRefPattern() *regexp.Regexp {
	return regexp.MustCompile(`!\[([^\]]*)\]\(traffic:([^)]+)\)`)
}

// stepIndexByTrafficID 返回显式引用该录制流量的复现步骤号，用于把详细报告里
// `![步骤 N 报文截图](traffic:<id>)` 这类 alt 统一成模板口径 `步骤截图 · SN`。
func stepIndexByTrafficID(f *db.DBFinding, id string) int {
	id = strings.TrimSpace(id)
	if id == "" {
		return 0
	}
	for _, st := range f.ReproductionSteps {
		if strings.TrimSpace(st.TrafficID) == id {
			return st.StepIndex
		}
	}
	return 0
}

func reportHasShotRefs(f *db.DBFinding, report string) bool {
	return reportShotRefPattern(f.ID).MatchString(report) || reportTrafficRefPattern().MatchString(report)
}

func (p *markdownShotPlan) shotByTrafficID(id string) (MarkdownShot, bool) {
	if p == nil {
		return MarkdownShot{}, false
	}
	shot, ok := p.byReportTraffic[strings.TrimSpace(id)]
	return shot, ok
}

// inlineReportShots 把详细报告里的截图引用替换成 imgURL 产出的地址：
//   - `evidence/<fid>/shots/<name>.png` 直接按文件名解析；
//   - `traffic:<源流量ID>` 走一步一图映射（人工补图优先）。
//
// md-zip 得到相对路径，md-single 得到 data URI。
func inlineReportShots(f *db.DBFinding, report string, plan *markdownShotPlan, imgURL func(*db.DBFinding, string, []byte) string) string {
	if imgURL == nil || plan == nil {
		return report
	}
	resolve := func(alt string, shot MarkdownShot, ok bool, match string) string {
		if !ok || len(shot.PNG) == 0 {
			return match
		}
		return fmt.Sprintf("![%s](%s)", alt, imgURL(f, shot.Name, shot.PNG))
	}

	shotRe := reportShotRefPattern(f.ID)
	out := shotRe.ReplaceAllStringFunc(report, func(match string) string {
		groups := shotRe.FindStringSubmatch(match)
		if len(groups) != 3 {
			return match
		}
		shot, ok := plan.shotByName(groups[2])
		return resolve(groups[1], shot, ok, match)
	})

	trafficRe := reportTrafficRefPattern()
	return trafficRe.ReplaceAllStringFunc(out, func(match string) string {
		groups := trafficRe.FindStringSubmatch(match)
		if len(groups) != 3 {
			return match
		}
		shot, ok := plan.shotByTrafficID(groups[2])
		alt := groups[1]
		if step := stepIndexByTrafficID(f, groups[2]); step > 0 {
			alt = fmt.Sprintf("步骤截图 · S%d", step)
		}
		return resolve(alt, shot, ok, match)
	})
}

// FindingMarkdownShots 收集一条漏洞实际导出的全部截图（人工补图 + 报文截图），
// 供 Markdown 正文渲染与 zip 附件写入共用同一份结果，避免两处逻辑漂移。
func FindingMarkdownShots(f *db.DBFinding) []MarkdownShot {
	return buildMarkdownShotPlan(f).shots
}

func writeMarkdownShot(b *strings.Builder, p *markdownShotPlan, idx int, imgURL func(f *db.DBFinding, name string, png []byte) string) {
	s := p.shots[idx]
	fmt.Fprintf(b, "**%s**\n\n![%s](%s)\n\n", s.Caption, s.Caption, imgURL(p.finding, s.Name, s.PNG))
}

// markdownShots 渲染正文里没有被任何复现步骤认领的兜底截图段。imgURL 为 nil
// 时不输出；md-single 用 data URI，md-zip 用 zip 内相对路径。
func markdownShots(p *markdownShotPlan, drawn map[int]bool, imgURL func(f *db.DBFinding, name string, png []byte) string) string {
	if imgURL == nil || p == nil || len(p.shots) == 0 {
		return ""
	}
	var b strings.Builder
	opened := false
	for i := range p.shots {
		if drawn[i] {
			continue
		}
		if !opened {
			b.WriteString("## 截图证据\n\n")
			opened = true
		}
		writeMarkdownShot(&b, p, i, imgURL)
	}
	return b.String()
}

// shotMaxMarkdownShots 与 docx 的 shotMaxPerExport 同量级，防止「导出全部」
// 把 Markdown 撑到数百 MB。超出部分不输出（不影响报文文字证据）。
const shotMaxMarkdownShots = 60

// inlineShotURL 把截图编码成 data URI,供 md-single 单文件内嵌。
func inlineShotURL(_ *db.DBFinding, _ string, png []byte) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

// zipShotURL 返回 zip 内的相对路径,供 md-zip 引用已写入的 PNG 文件。
func zipShotURL(f *db.DBFinding, name string, _ []byte) string {
	return fmt.Sprintf("evidence/%d/shots/%s", f.ID, name)
}

// markdownWithShots 是 FindingsMarkdown / SingleFindingMarkdown 的共用外壳，
// 只在末尾注入截图段（渲染后置，避免改动原有正文顺序影响既有断言）。
func appendMarkdownShots(body string, p *markdownShotPlan, drawn map[int]bool, imgURL func(*db.DBFinding, string, []byte) string) string {
	shots := markdownShots(p, drawn, imgURL)
	if shots == "" {
		return body
	}
	return body + "\n" + shots
}

// FindingsMarkdown 汇总渲染。imgURL 为 nil 时不输出截图（兼容旧调用）；
// 传 inlineShotURL 用于 md-single 内嵌，传 zipShotURL 用于 md-zip 相对引用。
func findingsMarkdownImpl(fs []*db.DBFinding, generatedAt time.Time, imgURL func(*db.DBFinding, string, []byte) string) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	if len(items) == 0 {
		return "_无匹配的漏洞。_\n"
	}
	// 用户口径：导出只要详细报告，不再叠加汇总抬头/摘要表/漏洞明细外壳，
	// 也不再在每条详细报告前重复渲染概述/证据/结构化复现步骤。
	var b strings.Builder
	for i, f := range items {
		if i > 0 {
			b.WriteString("---\n\n")
		}
		b.WriteString(strings.TrimSpace(singleFindingMarkdownImpl(f, generatedAt, imgURL, false)))
		b.WriteString("\n\n")
	}
	return b.String()
}

// findingReportHeading 在详细报告缺少自带 H1 时只补标题。
// 用户口径：漏洞编号/所属任务/类型/等级/证据等级/状态/CVSS/影响/修复建议/
// 发现/生成时间这些结构化元数据不再进入报告（正文里该讲的由报告自己讲）。
func findingReportHeading(f *db.DBFinding) string {
	return fmt.Sprintf("# %s\n\n", findingTitle(f))
}

// findingReportOnlyMarkdown 只输出详细报告正文（f.Report），不再重复渲染
// 概述/证据/结构化复现步骤或结构化元数据。报告里的 traffic: 伪链接在这里
// 解析成真实截图，未被引用的截图仍走末尾兜底，避免附件丢失。
func findingReportOnlyMarkdown(f *db.DBFinding, imgURL func(*db.DBFinding, string, []byte) string, report string) string {
	var plan *markdownShotPlan
	var drawn map[int]bool
	if imgURL != nil {
		plan = buildMarkdownShotPlan(f)
		drawn = make(map[int]bool)
	}
	var b strings.Builder
	if !strings.HasPrefix(report, "# ") {
		b.WriteString(findingReportHeading(f))
	}
	b.WriteString(inlineReportShots(f, report, plan, imgURL))
	b.WriteString("\n")
	if !reportHasShotRefs(f, report) {
		b.WriteString(appendMarkdownShots("", plan, drawn, imgURL))
	}
	return strings.TrimSpace(b.String())
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
// 有详细报告时只输出详细报告；没有时才回退到结构化正文，避免空文件。
//
// attachLinks 为 true 时在末尾追加「关联流量证据」区，给出 zip 内报文附件的相对
// 链接。只有 md-zip 能这么做：md-single 是单文件、没有附件目录，链接会全部失效。
func singleFindingMarkdownImpl(f *db.DBFinding, _ time.Time, imgURL func(*db.DBFinding, string, []byte) string, attachLinks bool) string {
	var body string
	if report := strings.TrimSpace(f.Report); report != "" {
		// 整合口径：正文只留分析，证据并进「漏洞复现流程」段末尾（说明 + 请求包
		// + 截图，无响应包）。合并必须在截图替换之前完成——这样步骤里的
		// traffic: 伪链接与正文引用走同一次 inlineReportShots，且 reportHasShotRefs
		// 能看到步骤的引用，不再追加「截图证据」兜底段导致同一张图画两次。
		report = AttachReproSteps(f, report)
		body = findingReportOnlyMarkdown(f, imgURL, report)
	} else {
		// 无报告才回退结构化版式（含一步一图兜底），保持既有行为。
		body = singleFindingMarkdownBody(f, imgURL)
	}
	// zip 仍附 request/response.http + manifest，给可重放的原始文件入口。
	// 与上面的全文块互补：正文可读，附件可脚本重放。
	if attachLinks {
		if appendix := findingTrafficMarkdown(f, true); appendix != "" {
			body = strings.TrimRight(body, "\n") + "\n" + appendix
		}
	}
	return body
}

func singleFindingMarkdownBody(f *db.DBFinding, imgURL func(*db.DBFinding, string, []byte) string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", findingTitle(f))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}

	// 没有 f.Report 时才走这里；详细报告路径在 singleFindingMarkdownImpl 里
	// 已处理，因此不再输出空的「## 详细报告」段，也不渲染结构化元数据抬头。
	var plan *markdownShotPlan
	var drawn map[int]bool
	if imgURL != nil {
		plan = buildMarkdownShotPlan(f)
		drawn = make(map[int]bool)
	}
	b.WriteString(reproductionStepsMarkdown(f, plan, imgURL, drawn))
	if plan != nil {
		b.WriteString(appendMarkdownShots("", plan, drawn, imgURL))
	}
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	// P5-6：按【字符(rune)】边界截断，不是按字节——按字节切会劈开多字节汉字，产生
	// 非法 UTF-8（zip 不置 UTF-8 标志位时 Windows/WinRAR 按 CP437 解码整串乱码）。
	if r := []rune(name); len(r) > 120 {
		name = string(r[:120])
	}
	return name + ".md"
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "流量证据数量", "流量证据ID"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

// reproductionStepsMarkdown renders the structured reproduction chain as a
// real, replayable test pack: each step's RAW request/response are shown
// verbatim, and the screenshot of the step's traffic_id (or an operator-filled
// step screenshot) is drawn immediately below that step — the same one-step-
// one-picture rule as the docx export. No expected result and no rationale.
func reproductionStepsMarkdown(f *db.DBFinding, plan *markdownShotPlan, imgURL func(f *db.DBFinding, name string, png []byte) string, drawn map[int]bool) string {
	steps := f.ReproductionSteps
	if len(steps) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("## 复现步骤\n\n")
	for _, st := range steps {
		fmt.Fprintf(&out, "### 步骤 %d\n\n", st.StepIndex)
		if v := strings.TrimSpace(st.Request); v != "" {
			fmt.Fprintf(&out, "**原始请求报文（RAW，可直接重放）**：\n\n```http\n%s\n```\n\n", v)
		}
		if v := strings.TrimSpace(st.Response); v != "" {
			fmt.Fprintf(&out, "**原始响应报文（RAW）**：\n\n```\n%s\n```\n\n", v)
		}
		id := strings.TrimSpace(st.TrafficID)
		if id != "" {
			fmt.Fprintf(&out, "> 对应录制流量：`%s`（报告导出时该流量截图插在本步骤下方）\n\n", id)
		}
		if plan == nil || imgURL == nil || drawn == nil {
			continue
		}
		// 人工补图先占住该步骤的截图位；同一流量被人工图顶替后不再重复输出。
		manual := false
		for _, idx := range plan.byStep[st.StepIndex] {
			if drawn[idx] {
				continue
			}
			writeMarkdownShot(&out, plan, idx, imgURL)
			drawn[idx] = true
			manual = true
		}
		if manual || id == "" {
			continue
		}
		// 报文截图按 SourceTrafficID 插到引用它的步骤下方。
		for _, idx := range plan.byTraffic[id] {
			if drawn[idx] {
				continue
			}
			writeMarkdownShot(&out, plan, idx, imgURL)
			drawn[idx] = true
		}
	}
	return out.String()
}

// findingTrafficMarkdown 渲染「关联流量证据」附录：逐条列出绑定证据及笔记。
// attachments 为 true 时补 zip 内相对链接（request.http / response.http /
// manifest.json），与 writeFindingsZipEntries 写出的附件一一对应 —— 否则那些
// 报文文件在包里没有任何入口，等于孤儿附件。
func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 关联流量证据\n\n")
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据已变更，详细报告待更新。\n\n")
	}
	if attachments {
		out.WriteString("原始报文随包导出在同证据目录下：`.http` 含完整报文头与正文（可直接重放），`.bin` 为原始正文，供脚本处理。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http) · [证据清单](evidence/%d/%d/manifest.json)\n", f.ID, b.ID, f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}

// FindingsMarkdown 无截图版（保留旧签名，供不导出截图的调用方使用）。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	return findingsMarkdownImpl(fs, generatedAt, nil)
}

// FindingsMarkdownWithShots 汇总报告 + data URI 内嵌截图（md-single）。
func FindingsMarkdownWithShots(fs []*db.DBFinding, generatedAt time.Time) string {
	return findingsMarkdownImpl(fs, generatedAt, inlineShotURL)
}

// SingleFindingMarkdown 无截图版（保留旧签名）。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	return singleFindingMarkdownImpl(f, generatedAt, nil, false)
}

// SingleFindingMarkdownWithShots 单条报告 + data URI 内嵌截图（md-single 单文件场景）。
func SingleFindingMarkdownWithShots(f *db.DBFinding, generatedAt time.Time) string {
	return singleFindingMarkdownImpl(f, generatedAt, inlineShotURL, false)
}

// SingleFindingMarkdownWithZipShots 单条报告 + zip 内相对路径引用（md-zip）。
// PNG 由导出方写入 evidence/<fid>/shots/ 目录；报文附件在 evidence/<fid>/<bid>/，
// 因此这里同时追加带链接的「关联流量证据」附录。
func SingleFindingMarkdownWithZipShots(f *db.DBFinding, generatedAt time.Time) string {
	return singleFindingMarkdownImpl(f, generatedAt, zipShotURL, true)
}
