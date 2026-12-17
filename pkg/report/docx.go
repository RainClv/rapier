package report

// P8-2: deterministic OOXML (.docx) renderer. A docx is just a ZIP of XML
// parts, so the whole renderer lives in the Go standard library — no Python
// runtime, no third-party module, single-binary deployment preserved.
//
// Layout follows the Markdown detailed report the user approved: the finding's
// f.Report is rendered as the document body (headings, paragraphs, bullets,
// code blocks, packet screenshots), using the same typography as the beautified
// Word sample. Findings without a detailed report fall back to the structured
// basic-info / proof / remediation layout. No cover page, no TOC and no tables.

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"image/png"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

const (
	wNS  = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
	rNS  = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	ctNS = "http://schemas.openxmlformats.org/package/2006/content-types"
	prNS = "http://schemas.openxmlformats.org/package/2006/relationships"
)

const xmlDecl = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

// DocxOptions bundles report metadata that is not part of a finding.
type DocxOptions struct {
	Lang        DocxLang
	Title       string
	Goal        string
	GeneratedAt time.Time
}

// FindingsDocx renders selected findings into a .docx byte stream.
func FindingsDocx(fs []*db.DBFinding, opts DocxOptions) ([]byte, error) {
	s := StringsFor(opts.Lang)
	gen := opts.GeneratedAt
	if gen.IsZero() {
		gen = time.Now()
	}

	ordered := append([]*db.DBFinding(nil), fs...)
	sort.SliceStable(ordered, func(i, j int) bool {
		ri, rj := sevRank[ordered[i].Severity], sevRank[ordered[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return ordered[i].ID < ordered[j].ID
	})

	images, shotIdx := collectShotImages(ordered, s)

	var body strings.Builder
	writeFindings(&body, s, ordered, images, shotIdx)
	body.WriteString(sectPr())

	parts := []struct{ name, data string }{
		{"[Content_Types].xml", contentTypes(len(images) > 0)},
		{"_rels/.rels", rootRels()},
		{"docProps/core.xml", coreProps(nz(opts.Title, s.ReportTitle), gen)},
		{"docProps/app.xml", appProps()},
		{"word/document.xml", xmlDecl + `<w:document xmlns:w="` + wNS + `" xmlns:r="` + rNS + `"><w:body>` + body.String() + `</w:body></w:document>`},
		{"word/styles.xml", styles()},
		{"word/_rels/document.xml.rels", documentRels(images)},
		{"word/footer1.xml", xmlDecl + `<w:ftr xmlns:w="` + wNS + `"><w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:fldSimple w:instr="PAGE"><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>`},
	}
	// P8-2 extension: packet screenshots ship as real media parts. The
	// relationship lives in word/_rels/document.xml.rels, so its Target
	// (media/imageN.png) is relative to word/ and the part must sit there too.
	for _, im := range images {
		parts = append(parts, struct{ name, data string }{"word/" + im.media, string(im.data)})
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range parts {
		h := &zip.FileHeader{Name: p.name, Method: zip.Deflate}
		// Fixed timestamp => byte-identical output for identical input.
		h.SetModTime(time.Unix(315532800, 0).UTC())
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write([]byte(p.data)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---------- document sections ----------

// writeFindings 按用户口径生成 Word：有详细报告就把它当作正文渲染成 Word，
// 没有详细报告才回退到结构化三段式。多条漏洞之间分页。
func writeFindings(b *strings.Builder, s DocxStrings, fs []*db.DBFinding, images []docxImage, shotIdx map[*db.DBFinding][]int) {
	if len(fs) == 0 {
		b.WriteString(para("", s.NoFindings))
		return
	}
	fig := 0
	for i, f := range fs {
		// 复现步骤是页面与导出共用的唯一证据口径：说明 + 请求包 + 紧跟请求的
		// 截图（无响应包）。它并进报告「漏洞复现流程」段末尾，再交给
		// markdownReportDocx 统一渲染，traffic:<id> 伪链接由 docxShotForRef
		// 映射回真实图片。
		if report := strings.TrimSpace(f.Report); report != "" {
			// 仅详细报告路径并入步骤；无报告的回退版式保留既有结构化
			// （一步一图）行为，避免同一张图在两套版式里各画一次。
			report = AttachReproSteps(f, report)
			b.WriteString(markdownReportDocx(f, report, s, images, shotIdx[f], &fig))
		} else {
			writeStructuredFinding(b, s, f, images, shotIdx[f], &fig)
		}
		if i < len(fs)-1 {
			b.WriteString(pageBreak())
		}
	}
}

// writeStructuredFinding 是没有 f.Report 时的回退版式：标题、基础信息、
// S 编号复现步骤（一步一图）、修复方案。不输出表格，也不输出复测情况。
func writeStructuredFinding(b *strings.Builder, s DocxStrings, f *db.DBFinding, images []docxImage, idxs []int, fig *int) {
	b.WriteString(para("Title", docxTitle(f)))

	b.WriteString(para("Heading2", s.SectionBasic))
	rows := [][2]string{
		{s.VulnName, docxTitle(f)},
		{s.VulnType, nz(f.VulnClass, "—")},
		{s.VulnLevel, s.SeverityLabel(f.Severity)},
		{s.VulnURL, vulnURL(f)},
		{s.HarmBrief, harmBrief(f)},
	}
	if !f.CreatedAt.IsZero() {
		rows = append(rows, [2]string{s.FoundAt, f.CreatedAt.Format("2006年1月2日")})
	}
	for _, row := range rows {
		label := strings.TrimSuffix(row[0], "：")
		b.WriteString(para("", label+"："+row[1]))
	}
	b.WriteString(para("", ""))

	b.WriteString(para("Heading2", s.SectionProof))
	drawn := make(map[int]bool)
	covered := make(map[int]bool)
	si := 0
	for _, st := range f.ReproductionSteps {
		b.WriteString(para("Heading3", "S"+strconv.Itoa(si)+"  "+stepHeadline(st)))
		si++
		if v := strings.TrimSpace(st.Request); v != "" {
			b.WriteString(para("", s.RequestPacket))
			b.WriteString(codeLines(v))
		}
		id := strings.TrimSpace(st.TrafficID)
		manual := false
		for _, idx := range idxs {
			if images[idx].stepIndex != st.StepIndex || drawn[idx] {
				continue
			}
			drawShot(b, fig, images, idx, drawn, s)
			manual = true
		}
		if manual {
			for _, idx := range idxs {
				if id != "" && images[idx].stepIndex == 0 && images[idx].sourceTrafficID == id {
					covered[idx] = true
				}
			}
			continue
		}
		for _, idx := range idxs {
			if id == "" || images[idx].sourceTrafficID != id || drawn[idx] {
				continue
			}
			drawShot(b, fig, images, idx, drawn, s)
		}
	}
	for _, idx := range idxs {
		if drawn[idx] || covered[idx] {
			continue
		}
		drawShot(b, fig, images, idx, drawn, s)
	}

	b.WriteString(para("Heading2", s.SectionFix))
	fix := strings.TrimSpace(f.Remediation)
	if fix == "" {
		fix = "—"
	}
	b.WriteString(para("", fix))
}

// markdownReportDocx 把用户确认过的 Markdown 详细报告直接渲染成 Word：
// 标题层级、正文、列表、代码块、引用行和截图都按 Markdown 原文顺序输出。
// docxMetaLine 匹配 Markdown 报告头部的元信息行：「- **严重等级**：...」。
var docxMetaLine = regexp.MustCompile(`^-\s+\*\*([^*]+)\*\*[：:]\s*(.*)$`)

// docxCvssTail 匹配严重等级行末尾的 CVSS 向量括号，导出时去掉——交付对象看等级，
// 不需要一长串向量。
var docxCvssTail = regexp.MustCompile(`\s*（CVSS[^）]*）\s*$`)

// docxIsPacketLine 判断一行是不是复现流程里的 HTTP 请求/响应报文片段，
// 用等宽 Code 样式呈现，避免和正文混在一起显得乱。
func docxIsPacketLine(t string) bool {
	if t == "---" {
		return false
	}
	// 请求行：GET /path HTTP/1.1
	if regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+(\s+HTTP/)?`).MatchString(t) {
		return true
	}
	// 状态行与常见头：→ HTTP 200 / HTTP/1.1 200 / Host: / Content-Type: / Authorization: ...
	if strings.HasPrefix(t, "→ HTTP") || strings.HasPrefix(t, "HTTP/1.") ||
		regexp.MustCompile(`^(Host|Content-Type|Authorization|True-Client-Ip|User-Agent|Cookie|Accept):`).MatchString(t) {
		return true
	}
	// JSON 响应体（以 { 或 [ 开头）。
	if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		return true
	}
	return false
}

// markdownReportDocx 把详细报告的 Markdown 编排成美观的 Word：
//   - 头部元信息收成紧凑表格，去掉 CVSS 向量与生成时间、不显示 • 前缀；
//   - 过长的标题精简；
//   - 复现流程里的 HTTP 请求/响应用等宽 Code 样式；
//   - 跳过字面 --- 分隔线，来源声明用 Caption 样式。
func markdownReportDocx(f *db.DBFinding, report string, s DocxStrings, images []docxImage, idxs []int, fig *int) string {
	var out strings.Builder
	inCode := false
	var code []string
	var meta [][2]string
	flushCode := func() {
		if len(code) > 0 {
			out.WriteString(codeLines(strings.Join(code, "\n")))
			code = nil
		}
	}
	flushMeta := func() {
		if len(meta) > 0 {
			out.WriteString(kvTable(meta))
			meta = nil
		}
	}
	lines := strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			flushMeta()
			if inCode {
				flushCode()
				inCode = false
			} else {
				inCode = true
			}
			continue
		}
		if inCode {
			code = append(code, raw)
			continue
		}
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		// 元信息行：收集进表格；生成时间与验证状态不展示。
		if m := docxMetaLine.FindStringSubmatch(t); len(m) == 3 {
			label, value := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
			if label == "生成时间" || label == "验证状态" {
				continue
			}
			value = docxCvssTail.ReplaceAllString(value, "")
			meta = append(meta, [2]string{label, value})
			continue
		}
		switch {
		case strings.HasPrefix(t, "# "):
			flushMeta()
			title := strings.TrimSpace(strings.TrimPrefix(t, "# "))
			// 标题是整句时只取到第一个冒号前，避免 Title 样式下一整段换行。
			if i := strings.IndexAny(title, "：:"); i > 12 && i < len(title)-1 {
				title = strings.TrimSpace(title[:i])
			}
			out.WriteString(para("Title", title))
		case strings.HasPrefix(t, "## "):
			flushMeta()
			out.WriteString(para("Heading2", strings.TrimSpace(strings.TrimPrefix(t, "## "))))
		case strings.HasPrefix(t, "### "):
			flushMeta()
			heading := strings.TrimSpace(strings.TrimPrefix(t, "### "))
			out.WriteString(para("Heading3", heading))
		case strings.HasPrefix(t, "> "):
			flushMeta()
			// 底部 provenance 小字（本报告由…自动编排…）不进交付物。
			if strings.Contains(t, "本报告由") && strings.Contains(t, "自动编排") {
				continue
			}
			out.WriteString(para("Caption", strings.TrimPrefix(t, "> ")))
		case strings.HasPrefix(t, "- "):
			flushMeta()
			out.WriteString(paraRich("", strings.TrimPrefix(t, "- ")))
		case t == "---":
			// 跳过字面分隔线：Word 里用样式区分，不需要手打横线。
			flushMeta()
			continue
		default:
			flushMeta()
			if alt, target, ok := markdownImageRef(t); ok {
				if id := strings.TrimSpace(strings.TrimPrefix(target, "traffic:")); id != target {
					if step := stepIndexByTrafficID(f, id); step > 0 {
						alt = fmt.Sprintf("步骤截图 · S%d", step)
					}
				}
				if idx, found := docxShotForRef(f, images, idxs, target); found {
					*fig++
					out.WriteString(drawingPara(images[idx], *fig))
					out.WriteString(para("Caption", fmt.Sprintf(s.Figure, *fig)+"  "+alt))
					continue
				}
			}
			if docxIsPacketLine(t) {
				out.WriteString(para("Code", t))
			} else {
				out.WriteString(paraRich("", t))
			}
		}
	}
	flushMeta()
	flushCode()
	return out.String()
}

var markdownImagePattern = regexp.MustCompile(`!\[([^\]]*)\]\(([^)]+)\)`)

func markdownImageRef(line string) (alt, target string, ok bool) {
	m := markdownImagePattern.FindStringSubmatch(line)
	if len(m) != 3 {
		return "", "", false
	}
	return m[1], strings.TrimSpace(m[2]), true
}

var markdownShotStepPattern = regexp.MustCompile(`step-(\d+)\.png`)

// docxShotForRef 把 Markdown 里的截图引用映射回已装载的 docx 图片：
// evidence/<fid>/shots/step-N.png → 第 N 步人工补图；traffic:<id> → 该流量
// 对应步骤的截图。口径与 Markdown 导出的 shotByTrafficID 一致：与该流量绑定
// 的复现步骤若有人工补图就用人工图，没有才回退到报文自动截图。
func docxShotForRef(f *db.DBFinding, images []docxImage, idxs []int, target string) (int, bool) {
	if m := markdownShotStepPattern.FindStringSubmatch(target); len(m) == 2 {
		step, err := strconv.Atoi(m[1])
		if err == nil {
			for _, idx := range idxs {
				if images[idx].stepIndex == step {
					return idx, true
				}
			}
		}
	}
	if id := strings.TrimSpace(strings.TrimPrefix(target, "traffic:")); id != "" {
		if step := stepIndexByTrafficID(f, id); step > 0 {
			for _, idx := range idxs {
				if images[idx].stepIndex == step {
					return idx, true
				}
			}
		}
		for _, idx := range idxs {
			if images[idx].sourceTrafficID == id {
				return idx, true
			}
		}
	}
	return 0, false
}

// drawShot appends one screenshot with a running figure caption and marks it
// drawn so a packet never appears twice.
func drawShot(b *strings.Builder, fig *int, images []docxImage, idx int, drawn map[int]bool, s DocxStrings) {
	drawn[idx] = true
	im := images[idx]
	*fig++
	b.WriteString(drawingPara(im, *fig))
	b.WriteString(para("Caption", fmt.Sprintf(s.Figure, *fig)+"  "+im.caption))
}

// harmBrief is the "漏洞危害简述" cell: the finding summary, extended with the
// structured impact when available (the template puts the mechanism here).
func harmBrief(f *db.DBFinding) string {
	parts := make([]string, 0, 2)
	if v := strings.TrimSpace(f.Summary); v != "" {
		parts = append(parts, v)
	}
	if v := strings.TrimSpace(f.Impact); v != "" {
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

// vulnURL is the "漏洞地址" cell: the first URL found in the evidence (or the
// first request line in the reproduction chain), plus the affected interface.
func vulnURL(f *db.DBFinding) string {
	text := f.Evidence
	if strings.TrimSpace(text) == "" && len(f.ReproductionSteps) > 0 {
		text = f.ReproductionSteps[0].Request
	}
	url := firstURL(text)
	iface := firstRequestLine(f)
	out := strings.TrimSpace(url)
	if iface != "" {
		if out != "" {
			out += "  "
		}
		out += "受影响接口：" + iface
	}
	return out
}

// firstURL returns the first http(s) URL in s, trimming common trailing
// punctuation. Returns "" when there is none.
func firstURL(s string) string {
	i := strings.Index(s, "http://")
	if j := strings.Index(s, "https://"); j >= 0 && (i < 0 || j < i) {
		i = j
	}
	if i < 0 {
		return ""
	}
	rest := s[i:]
	end := strings.IndexAny(rest, " \t\r\n\"'，。）")
	if end < 0 {
		end = len(rest)
	}
	return strings.TrimRight(rest[:end], ".,;)")
}

// firstRequestLine returns the request line (method + path) of the first raw
// reproduction packet, e.g. "POST /api/getSwrxx HTTP/1.1".
func firstRequestLine(f *db.DBFinding) string {
	if len(f.ReproductionSteps) == 0 {
		return ""
	}
	for _, ln := range strings.Split(f.ReproductionSteps[0].Request, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		return ln
	}
	return ""
}

// stepHeadline is a short label shown after "S{n}". Uses the first line of the
// request when available so each step is self-describing.
func stepHeadline(st db.ReproductionStep) string {
	for _, ln := range strings.Split(st.Request, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			return ln
		}
	}
	return ""
}
func writeLabeled(b *strings.Builder, label, value string) {
	if v := strings.TrimSpace(value); v != "" {
		b.WriteString(para("", label+": "+v))
	}
}

func docxTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "—"))
}

// ---------- traffic screenshots (P8-2 extension) ----------

// docxImage is one rendered packet screenshot ready to ship as a media part.
type docxImage struct {
	rid             string
	media           string
	data            []byte
	w, h            int
	caption         string
	sourceTrafficID string // 源流量 ID，供复现步骤按 traffic_id 一步一图引用
	stepIndex       int    // >0 表示人工补到该步骤截图位的图，优先级高于报文自动截图
}

// collectShotImages renders every finding's prepared traffic shots to PNG and
// returns them in document order plus a per-finding index list. Rendering is
// best-effort: a shot that fails to encode is skipped rather than failing the
// whole export.
func collectShotImages(fs []*db.DBFinding, s DocxStrings) ([]docxImage, map[*db.DBFinding][]int) {
	var images []docxImage
	byFinding := make(map[*db.DBFinding][]int)
	for _, f := range fs {
		// 人工补到步骤截图位的图先入列：它们在写报告时优先占用该步骤的位置，
		// 报文自动截图只在没有补图时兜底。
		images, byFinding = appendStepShotImages(images, byFinding, f, s)
		for _, shot := range f.TrafficShots {
			data, err := RenderTrafficShot(shot)
			if err != nil || len(data) == 0 {
				continue
			}
			cfg, err := png.DecodeConfig(bytes.NewReader(data))
			if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
				continue
			}
			n := len(images) + 1
			images = append(images, docxImage{
				rid:             "rIdImg" + strconv.Itoa(n),
				media:           "media/image" + strconv.Itoa(n) + ".png",
				data:            data,
				w:               cfg.Width,
				h:               cfg.Height,
				caption:         shotCaption(shot, s),
				sourceTrafficID: shot.SourceTrafficID,
			})
			if _, ok := byFinding[f]; !ok {
				byFinding[f] = nil
			}
			byFinding[f] = append(byFinding[f], n-1)
		}
	}
	return images, byFinding
}

// appendStepShotImages appends the human-filled screenshots of one finding, in
// step order, so the writer can claim the step's slot before drawing the
// traffic-derived packet shot.
func appendStepShotImages(images []docxImage, byFinding map[*db.DBFinding][]int, f *db.DBFinding, s DocxStrings) ([]docxImage, map[*db.DBFinding][]int) {
	for _, st := range f.ReproductionSteps {
		shot, ok := f.ReproductionShots[st.StepIndex]
		if !ok || len(shot.PNG) == 0 {
			continue
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(shot.PNG))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
			continue
		}
		n := len(images) + 1
		images = append(images, docxImage{
			rid:       "rIdImg" + strconv.Itoa(n),
			media:     "media/image" + strconv.Itoa(n) + ".png",
			data:      shot.PNG,
			w:         cfg.Width,
			h:         cfg.Height,
			caption:   stepShotCaption(st.StepIndex, s),
			stepIndex: st.StepIndex,
		})
		byFinding[f] = append(byFinding[f], n-1)
	}
	return images, byFinding
}

// stepShotCaption labels a step screenshot as operator-supplied, so a reader can
// tell it apart from the packet pane the exporter renders automatically.
func stepShotCaption(step int, s DocxStrings) string {
	return s.FigureNoteManual + " · S" + strconv.Itoa(step)
}

func shotCaption(shot db.TrafficShot, s DocxStrings) string {
	parts := []string{s.FigureNote}
	if shot.BindingID > 0 {
		parts = append(parts, "#"+strconv.FormatInt(shot.BindingID, 10))
	}
	if v := strings.TrimSpace(shot.Role); v != "" {
		parts = append(parts, "("+v+")")
	}
	if v := strings.TrimSpace(shot.Note); v != "" {
		parts = append(parts, "- "+v)
	}
	return strings.Join(parts, " ")
}

// drawingPara emits an inline picture scaled to the text column. A4 with 1in
// margins leaves 9026 twips of usable width; heights are capped to the usable
// page height so a long packet never spills past one page.
func drawingPara(im docxImage, id int) string {
	const emuPerTwip = 635
	const usableWTwips = 9026
	const usableHTwips = 13500
	cx := int64(usableWTwips) * emuPerTwip
	cy := cx * int64(im.h) / int64(im.w)
	if maxCy := int64(usableHTwips) * emuPerTwip; cy > maxCy {
		cx = cx * maxCy / cy
		cy = maxCy
	}
	dim := strconv.FormatInt(cx, 10) + `" cy="` + strconv.FormatInt(cy, 10)
	return `<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="120" w:after="40"/></w:pPr><w:r><w:drawing>` +
		`<wp:inline distT="0" distB="0" distL="0" distR="0" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">` +
		`<wp:extent cx="` + dim + `"/><wp:effectExtent l="0" t="0" r="0" b="0"/>` +
		`<wp:docPr id="` + strconv.Itoa(id) + `" name="Traffic evidence ` + strconv.Itoa(id) + `"/>` +
		`<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"/></wp:cNvGraphicFramePr>` +
		`<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">` +
		`<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
		`<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
		`<pic:nvPicPr><pic:cNvPr id="` + strconv.Itoa(id) + `" name="` + im.media + `"/><pic:cNvPicPr/></pic:nvPicPr>` +
		`<pic:blipFill><a:blip r:embed="` + im.rid + `"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
		`<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="` + dim + `"/></a:xfrm>` +
		`<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>` +
		`</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>`
}

// ---------- XML primitives ----------

// paraNoIndent 用于表格单元格等不该首行缩进的普通段落。
func paraNoIndent(text string) string {
	return `<w:p><w:pPr><w:ind w:firstLine="0" w:firstLineChars="0"/></w:pPr><w:r><w:t xml:space="preserve">` + xmlText(text) + `</w:t></w:r></w:p>`
}

func para(style, text string) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	if style != "" {
		b.WriteString(`<w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>`)
	}
	b.WriteString("<w:r><w:t xml:space=\"preserve\">")
	b.WriteString(xmlText(text))
	b.WriteString("</w:t></w:r></w:p>")
	return b.String()
}

func textRun(text string) string {
	return `<w:r><w:t xml:space="preserve">` + xmlText(text) + `</w:t></w:r>`
}

func boldRun(text string) string {
	return `<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">` + xmlText(text) + `</w:t></w:r>`
}

func codeRun(text string) string {
	return `<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="等线"/></w:rPr><w:t xml:space="preserve">` + xmlText(text) + `</w:t></w:r>`
}

var richTokenPattern = regexp.MustCompile("(\\*\\*[^*]+\\*\\*|`[^`]+`)")

// paraRich 支持 Markdown 的 **粗体** 与 `行内代码`，其余按纯文本输出。
func paraRich(style, text string) string {
	var b strings.Builder
	b.WriteString("<w:p>")
	if style != "" {
		b.WriteString(`<w:pPr><w:pStyle w:val="` + style + `"/></w:pPr>`)
	}
	last := 0
	for _, loc := range richTokenPattern.FindAllStringIndex(text, -1) {
		b.WriteString(textRun(text[last:loc[0]]))
		tok := text[loc[0]:loc[1]]
		switch {
		case strings.HasPrefix(tok, "**"):
			b.WriteString(boldRun(strings.TrimSuffix(strings.TrimPrefix(tok, "**"), "**")))
		default:
			b.WriteString(codeRun(strings.TrimSuffix(strings.TrimPrefix(tok, "`"), "`")))
		}
		last = loc[1]
	}
	b.WriteString(textRun(text[last:]))
	b.WriteString("</w:p>")
	return b.String()
}

func codeLines(text string) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		b.WriteString(para("Code", line))
	}
	return b.String()
}

func kvTable(rows [][2]string) string {
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="0" w:type="auto"/></w:tblPr>`)
	b.WriteString(`<w:tblGrid><w:gridCol w:w="3600"/><w:gridCol w:w="9200"/></w:tblGrid>`)
	for _, row := range rows {
		b.WriteString("<w:tr>")
		for _, cell := range row {
			b.WriteString(`<w:tc><w:tcPr><w:tcW w:w="6400" w:type="dxa"/></w:tcPr>`)
			b.WriteString(paraNoIndent(cell))
			b.WriteString("</w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl>")
	return b.String()
}

func pageBreak() string {
	return `<w:p><w:r><w:br w:type="page"/></w:r></w:p>`
}

func sectPr() string {
	return `<w:sectPr><w:footerReference w:type="default" r:id="rIdFooter"/>` +
		`<w:pgSz w:w="11906" w:h="16838"/>` +
		`<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720"/>` +
		`</w:sectPr>`
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// ---------- package parts ----------

func contentTypes(withImages bool) string {
	png := ""
	if withImages {
		png = `<Default Extension="png" ContentType="image/png"/>`
	}
	return xmlDecl + `<Types xmlns="` + ctNS + `">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` + png +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>` +
		`<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>` +
		`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>` +
		`<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>` +
		`</Types>`
}

func rootRels() string {
	return xmlDecl + `<Relationships xmlns="` + prNS + `">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>` +
		`<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>` +
		`</Relationships>`
}

func documentRels(images []docxImage) string {
	var b strings.Builder
	b.WriteString(xmlDecl + `<Relationships xmlns="` + prNS + `">`)
	b.WriteString(`<Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`)
	b.WriteString(`<Relationship Id="rIdFooter" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>`)
	for _, im := range images {
		b.WriteString(`<Relationship Id="` + im.rid + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="` + im.media + `"/>`)
	}
	b.WriteString(`</Relationships>`)
	return b.String()
}

func coreProps(title string, gen time.Time) string {
	stamp := gen.UTC().Format("2006-01-02T15:04:05Z")
	return xmlDecl + `<cp:coreProperties ` +
		`xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ` +
		`xmlns:dc="http://purl.org/dc/elements/1.1/" ` +
		`xmlns:dcterms="http://purl.org/dc/terms/" ` +
		`xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<dc:title>` + xmlText(title) + `</dc:title>` +
		`<dc:creator>RAPIER</dc:creator><cp:lastModifiedBy>RAPIER</cp:lastModifiedBy>` +
		`<dcterms:created xsi:type="dcterms:W3CDTF">` + stamp + `</dcterms:created>` +
		`<dcterms:modified xsi:type="dcterms:W3CDTF">` + stamp + `</dcterms:modified>` +
		`</cp:coreProperties>`
}

func appProps() string {
	return xmlDecl + `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>RAPIER</Application></Properties>`
}

func styles() string {
	borders := ""
	for _, edge := range []string{"top", "left", "bottom", "right", "insideH", "insideV"} {
		borders += `<w:` + edge + ` w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>`
	}
	// 公文风格（参照用户提供的运维日报样件）：正文仿宋三号(16pt)、两端对齐、
	// 标题方正小标宋简体二号(22pt)加粗居中、段落间距紧凑。字体同时写
	// ascii/hAnsi/eastAsia，避免中文回退。代码保留等宽浅灰底纹。
	return xmlDecl + `<w:styles xmlns:w="` + wNS + `">` +
		`<w:docDefaults><w:rPrDefault><w:rPr>` +
		`<w:rFonts w:ascii="仿宋" w:hAnsi="仿宋" w:eastAsia="仿宋" w:cs="仿宋"/>` +
		`<w:color w:val="222222"/><w:sz w:val="28"/>` +
		`</w:rPr></w:rPrDefault></w:docDefaults>` +

		`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>` +
		`<w:pPr><w:jc w:val="left"/><w:ind w:firstLineChars="200" w:firstLine="560"/><w:spacing w:after="60" w:line="312" w:lineRule="auto"/></w:pPr>` +
		`<w:rPr><w:rFonts w:ascii="仿宋" w:hAnsi="仿宋" w:eastAsia="仿宋"/>` +
		`<w:color w:val="222222"/><w:sz w:val="28"/></w:rPr></w:style>` +

		`<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>` +
		`<w:pPr><w:jc w:val="center"/><w:ind w:firstLine="0" w:firstLineChars="0"/><w:spacing w:before="0" w:after="160" w:line="312" w:lineRule="auto"/></w:pPr>` +
		`<w:rPr><w:rFonts w:ascii="方正小标宋简体" w:hAnsi="方正小标宋简体" w:eastAsia="方正小标宋简体"/><w:b/>` +
		`<w:color w:val="000000"/><w:sz w:val="44"/></w:rPr></w:style>` +

		`<w:style w:type="paragraph" w:styleId="Subtitle"><w:name w:val="Subtitle"/><w:basedOn w:val="Normal"/>` +
		`<w:pPr><w:jc w:val="center"/><w:ind w:firstLine="0" w:firstLineChars="0"/><w:spacing w:after="400"/></w:pPr>` +
		`<w:rPr><w:color w:val="666666"/><w:sz w:val="28"/></w:rPr></w:style>` +

		headingStyle(1, "32") + headingStyle(2, "30") + headingStyle(3, "28") + headingStyle(4, "28") +

		`<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/>` +
		`<w:pPr><w:shd w:val="clear" w:fill="F5F5F5"/><w:ind w:left="240" w:right="120" w:firstLine="0" w:firstLineChars="0"/>` +
		`<w:spacing w:before="0" w:after="0" w:line="260" w:lineRule="auto"/></w:pPr>` +
		`<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="仿宋" w:cs="Consolas"/>` +
		`<w:color w:val="222222"/><w:sz w:val="20"/></w:rPr></w:style>` +

		`<w:style w:type="paragraph" w:styleId="Caption"><w:name w:val="Caption"/><w:basedOn w:val="Normal"/>` +
		`<w:pPr><w:jc w:val="center"/><w:ind w:firstLine="0" w:firstLineChars="0"/><w:spacing w:before="40" w:after="80" w:line="280" w:lineRule="auto"/></w:pPr>` +
		`<w:rPr><w:rFonts w:ascii="仿宋" w:hAnsi="仿宋" w:eastAsia="仿宋"/>` +
		`<w:color w:val="666666"/><w:sz w:val="24"/></w:rPr></w:style>` +

		`<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders>` + borders + `</w:tblBorders></w:tblPr></w:style>` +
		`</w:styles>`
}

func headingStyle(level int, size string) string {
	before := "80"
	after := "40"
	if level == 1 {
		before, after = "120", "60"
	}
	if level == 2 {
		before, after = "120", "60"
	}
	return `<w:style w:type="paragraph" w:styleId="Heading` + strconv.Itoa(level) + `">` +
		`<w:name w:val="heading ` + strconv.Itoa(level) + `"/><w:basedOn w:val="Normal"/>` +
		`<w:pPr><w:keepNext/><w:ind w:firstLine="0" w:firstLineChars="0"/><w:spacing w:before="` + before + `" w:after="` + after + `" w:line="312" w:lineRule="auto"/>` +
		`<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="4" w:color="D9E2F3"/></w:pBdr></w:pPr>` +
		`<w:rPr><w:rFonts w:ascii="仿宋" w:hAnsi="仿宋" w:eastAsia="仿宋"/><w:b/>` +
		`<w:color w:val="000000"/><w:sz w:val="` + size + `"/></w:rPr></w:style>`
}
