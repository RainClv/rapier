// Package codeaudit 提供源码白盒审计的确定性底座。
//
// 边界：本包只把源码 / SAST 原始输出转成结构化候选清单，不做漏洞判定，不写库，
// 也不把候选直接升格为 finding。判定仍走既有 report_finding 闸门；verification
// 仍由 proof 流量绑定或独立复测派生（见 db/verification.go）。原文不进模型判定。
package codeaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// defaultRulesYAML 是随二进制发布的 Semgrep 规则包。
//
// 为什么不用 registry 的 p/default：容器以 --network none 启动，registry 规则
// 拉不下来，semgrep 会重试到超时被 kill（实测 120s 后 signal: killed）。规则
// 必须随二进制走，扫描才是离线可复现的——这也是"内置规则"与"semgrep"两个后端
// 唯一真正该有的差别：规则表达力，而不是能不能跑。
//
//go:embed rules/default.yml
var defaultRulesYAML []byte

// DefaultRulesYAML 返回内置规则包原文（只读，供测试与导出）。
func DefaultRulesYAML() []byte { return defaultRulesYAML }

// Finding 是一条结构化白盒候选。File/Line 是必需的可核验位置，Snippet 只作人工复核
// 上下文，绝不作为"已确认"的依据。
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"` // critical / high / medium / low / info
	File        string `json:"file"`
	Line        int    `json:"line"`
	Symbol      string `json:"symbol,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	CWE         string `json:"cwe,omitempty"`
}

// Result 是解析/扫描后的清单。Total 为原始条数，Unique 为去重后条数，
// Skipped 是坏行/不可读文件计数，Truncated 表示被 limit 截断。
type Result struct {
	Backend    string         `json:"backend"`
	Total      int            `json:"total"`
	Unique     int            `json:"unique"`
	Skipped    int            `json:"skipped"`
	Truncated  bool           `json:"truncated"`
	BySeverity map[string]int `json:"by_severity"`
	Findings   []Finding      `json:"findings"`
	Note       string         `json:"note"`
}

// Config 对应 settings 里的 codeaudit_* 项；零值表示能力关闭。
type Config struct {
	Enabled    bool     `json:"enabled"`
	Backend    string   `json:"backend"` // builtin | semgrep
	Roots      []string `json:"roots"`   // 允许扫描的源码根目录白名单
	TimeoutSec int      `json:"timeout_sec"`
	Image      string   `json:"image"`
	// Exclude 是相对源码根的排除目录（如 data、testdata、fixtures）。
	// 审计对象的仓库里往往混着运行时产物、测试夹具、依赖副本——它们不是要审计
	// 的代码，扫进来只会用无关命中淹没真正的问题。内置的 skipDirs 只覆盖
	// 通用目录（.git/node_modules 等），项目特有的目录必须由任务自己声明。
	Exclude []string `json:"exclude"`
}

// Normalize 把配置收敛到安全默认：未知后端回落 builtin，非正超时回落 120 秒。
func (c Config) Normalize() Config {
	if c.Backend != "semgrep" {
		c.Backend = "builtin"
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = 120
	}
	c.Roots = append([]string(nil), c.Roots...)
	c.Exclude = append([]string(nil), c.Exclude...)
	return c
}

// excludedPath 判断相对路径是否落在某个排除目录下。
// 排除项按路径前缀匹配（"data" 排除 data/ 整棵子树，"a/b" 只排除该子目录）。
func excludedPath(rel string, exclude []string) bool {
	if len(exclude) == 0 {
		return false
	}
	rel = filepath.ToSlash(rel)
	for _, e := range exclude {
		e = strings.Trim(filepath.ToSlash(strings.TrimSpace(e)), "/")
		if e == "" || e == "." {
			continue
		}
		if rel == e || strings.HasPrefix(rel, e+"/") {
			return true
		}
	}
	return false
}

// ValidateRoot 校验源码路径是否落在配置白名单内。拒绝对路径直给、拒 `..` 逃逸、
// 拒符号链接逃逸；allowed 为空表示任何路径都不允许（能力默认关闭的第二道闸）。
func ValidateRoot(root string, allowed []string) (string, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", fmt.Errorf("源码路径不能为空")
	}
	if len(allowed) == 0 {
		return "", fmt.Errorf("未配置源码白名单目录（codeaudit_roots），源码审计默认关闭")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("源码路径不可读或含失效符号链接: %w", err)
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("源码路径不是可读目录: %s", root)
	}
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		baseAbs, err := filepath.Abs(a)
		if err != nil {
			continue
		}
		base, err := filepath.EvalSymlinks(baseAbs)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(base, real)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return real, nil
	}
	return "", fmt.Errorf("源码路径 %q 不在白名单目录内；请由管理员在配置页登记 codeaudit_roots", root)
}

// ---- 内置确定性规则（不依赖外部二进制，离线可验证）----

type rule struct {
	ID       string
	Title    string
	Severity string
	CWE      string
	Re       *regexp.Regexp
}

// builtinRules 刻意只收"静态可见且位置明确"的模式。命中一律是候选：是否真实可利用
// 由后续 proof 流量或复测决定，本包不替模型下结论。
var builtinRules = []rule{
	{"hardcoded_secret", "疑似硬编码凭据", "high", "CWE-798",
		regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*["'][^"'\s]{8,}["']`)},
	{"sql_concat", "疑似 SQL 字符串拼接", "high", "CWE-89",
		regexp.MustCompile(`(?i)(select|insert|update|delete)\b[^\n]{0,120}(\+|fmt\.Sprintf|%s|%v|\$\{)`)},
	{"command_injection", "疑似命令拼接执行", "critical", "CWE-78",
		regexp.MustCompile(`(?i)(exec\.Command|os\.System|subprocess\.(run|call|Popen)|child_process\.(exec|spawn))\s*\([^)]*(\+|%s|%v|\$\{)`)},
	{"weak_password_hash", "疑似弱口令哈希", "medium", "CWE-916",
		regexp.MustCompile(`(?i)(md5|sha1)\s*\([^)]*(password|passwd|pwd)`)},
	{"unsafe_deserialize", "疑似不安全反序列化", "high", "CWE-502",
		regexp.MustCompile(`(?i)(pickle\.loads?|yaml\.load\s*\(|unserialize\s*\(|ObjectInputStream|JSON\.parse\s*\([^)]*eval)`)},
}

var skipDirs = map[string]bool{
	".git": true, ".svn": true, "node_modules": true, "vendor": true,
	"dist": true, "build": true, "target": true, ".next": true, "out": true,
}

const maxSourceFile = 1 << 20 // 1 MiB，避免把生成物读进内存

// codeExts 是可审计的源码扩展名白名单。空集表示不限制（测试/自定义场景）。
//
// 为什么必须限制：扫描器如果什么都读，Markdown 文档里的示例代码、CI 配置里的
// 片段、许可证文本都会变成"命中"。实测在一个真实仓库里，这类非源码文件贡献了
// 相当比例的候选，而它们既不能修也没有归属——审计的人还得自己剔除，等于把
// 噪音当成产出。只扫真正的源码文件，命中才有意义。
var codeExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".mjs": true, ".cjs": true, ".java": true, ".kt": true, ".scala": true,
	".rb": true, ".php": true, ".cs": true, ".c": true, ".h": true, ".cc": true,
	".cpp": true, ".hpp": true, ".cxx": true, ".m": true, ".mm": true, ".swift": true,
	".rs": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
	".sql": true, ".lua": true, ".pl": true, ".pm": true, ".r": true,
	".vue": true, ".svelte": true, ".html": true, ".htm": true,
	".yaml": true, ".yml": true, ".json": true, ".toml": true, ".xml": true,
}

// codeExtGlobs 把扩展名白名单转成 semgrep 的 --include 通配串。
func codeExtGlobs() []string {
	exts := make([]string, 0, len(codeExts))
	for e := range codeExts {
		exts = append(exts, "*"+e)
	}
	sort.Strings(exts)
	return exts
}

// isCodeFile 判断文件是否属于可审计源码。无扩展名的可执行脚本（有 shebang）
// 也算——运维脚本常常没有后缀。
func isCodeFile(name string, head []byte) bool {
	if codeExts[strings.ToLower(filepath.Ext(name))] {
		return true
	}
	return bytes.HasPrefix(head, []byte("#!"))
}

// ScanTree 用内置规则扫描白名单目录，产出带文件与行号的结构化清单。
func ScanTree(root string, allowed []string, limit int) (Result, error) {
	return ScanTreeExcluding(root, allowed, nil, limit)
}

// ScanTreeExcluding 同 ScanTree，额外跳过 exclude 里的相对目录。
func ScanTreeExcluding(root string, allowed, exclude []string, limit int) (Result, error) {
	return ScanTreeExcludingWithProgress(root, allowed, exclude, limit, nil)
}

// ScanProgress 是一次内置扫描的实时状态。Total 为预估的源码文件数（先枚举再扫，
// 所以一开始就能给出准确分母），Processed 为已扫完的源码文件数，Findings 为当前命中。
type ScanProgress struct {
	Total       int
	Processed   int
	Findings    int
	CurrentFile string
}

// ScanTreeExcludingWithProgress 同 ScanTreeExcluding，额外在每扫完一个源码文件后调用 onProgress。
// onProgress 传 nil 时行为与原函数完全一致。回调只读快照、不得修改，供上层做进度展示。
func ScanTreeExcludingWithProgress(root string, allowed, exclude []string, limit int, onProgress func(ScanProgress)) (Result, error) {
	real, err := ValidateRoot(root, allowed)
	if err != nil {
		return Result{}, err
	}
	// 先枚举一遍源码文件拿到准确分母，扫描循环里再按文件推进度。
	// 多一次 WalkDir 的开销换来真实的百分比，比"不确定分母的流动条"有用得多。
	total := 0
	_ = filepath.WalkDir(real, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if rel, rerr := filepath.Rel(real, p); rerr == nil && rel != "." && excludedPath(rel, exclude) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, e := d.Info()
		if e != nil || info.Size() > maxSourceFile || info.Size() == 0 {
			return nil
		}
		f, e := os.Open(p)
		if e != nil {
			return nil
		}
		head := make([]byte, 2)
		n, _ := f.Read(head)
		_ = f.Close()
		if isCodeFile(d.Name(), head[:n]) {
			total++
		}
		return nil
	})

	res := Result{Backend: "builtin", BySeverity: map[string]int{}, Note: builtinNote}
	seen := map[string]bool{}
	progress := ScanProgress{Total: total}
	report := func(file string) {
		if onProgress == nil {
			return
		}
		progress.CurrentFile = file
		progress.Findings = len(res.Findings)
		onProgress(progress)
	}
	_ = filepath.WalkDir(real, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			res.Skipped++
			return nil
		}
		if rel, rerr := filepath.Rel(real, p); rerr == nil && rel != "." && excludedPath(rel, exclude) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			res.Skipped++
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil // 符号链接不跟随，杜绝目录逃逸
		}
		info, err := d.Info()
		if err != nil || info.Size() > maxSourceFile || info.Size() == 0 {
			res.Skipped++
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			res.Skipped++
			return nil
		}
		defer f.Close()
		// 只扫源码文件。非源码（文档、二进制、数据）直接跳过，不当作"扫描过"。
		head := make([]byte, 2)
		n, _ := f.Read(head)
		if !isCodeFile(d.Name(), head[:n]) {
			res.Skipped++
			return nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			res.Skipped++
			return nil
		}
		rel, _ := filepath.Rel(real, p)
		relSlash := filepath.ToSlash(rel)
		findings, skipped := scanReader(f, relSlash, seen)
		res.Skipped += skipped
		res.Total += len(findings) + skipped
		res.Findings = append(res.Findings, findings...)
		progress.Processed++
		report(relSlash)
		return nil
	})
	return finalize(res, limit), nil
}

// ScanDiff 扫描 unified diff 的新增行（+ 行），行号按新文件坐标还原。
func ScanDiff(diff string, limit int) Result {
	res := Result{Backend: "builtin", BySeverity: map[string]int{}, Note: builtinNote}
	seen := map[string]bool{}
	file := ""
	newLine := 0
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+++ ") {
			file = strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			file = strings.TrimPrefix(file, "b/")
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			// @@ -a,b +c,d @@ —— 取新文件起始行 c
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				spec := strings.TrimPrefix(parts[2], "+")
				n, _, _ := strings.Cut(spec, ",")
				newLine, _ = strconv.Atoi(n)
			}
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			if file == "" {
				file = "(diff)"
			}
			hits, skipped := matchLine(line[1:], file, newLine, seen)
			res.Skipped += skipped
			res.Total += len(hits) + skipped
			res.Findings = append(res.Findings, hits...)
			newLine++
			continue
		}
		if !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "\\") {
			newLine++
		}
	}
	return finalize(res, limit)
}

const builtinNote = "内置规则命中仅为静态候选：须人工核对上下文，并经 proof 流量绑定或独立复测才能升格 verified；源码位置本身不升格漏洞等级。"

func scanReader(r io.Reader, rel string, seen map[string]bool) ([]Finding, int) {
	var out []Finding
	skipped := 0
	buf := make([]byte, maxSourceFile+1)
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, 1
	}
	if n > maxSourceFile {
		return nil, 1
	}
	for i, line := range strings.Split(string(buf[:n]), "\n") {
		hits, bad := matchLine(line, rel, i+1, seen)
		out = append(out, hits...)
		skipped += bad
	}
	return out, skipped
}

// suppressMarkers 是行内抑制标记。命中这些标记的行不产出候选。
//
// 为什么需要：任何静态规则都会在某些位置误报——规则定义文件里的示例、测试夹具
// 里故意写的脆弱代码、文档里贴的片段。没有抑制机制，这些误报只能靠"记住它们"
// 或加一堆排除目录来处理，而排除目录会连带漏掉同目录里的真实问题。
//
// nosemgrep 与 semgrep 的标记同名，两个后端的抑制语义因此一致：同一份源码
// 在两个后端下抑制的位置相同，不会出现"内置报、semgrep 不报"的错位。
var suppressMarkers = []string{"nosemgrep", "rapier:ignore", "rapier-ignore"}

func suppressed(line string) bool {
	for _, m := range suppressMarkers {
		if strings.Contains(line, m) {
			return true
		}
	}
	return false
}

func matchLine(line, file string, lineNo int, seen map[string]bool) ([]Finding, int) {
	if strings.TrimSpace(line) == "" {
		return nil, 0
	}
	if suppressed(line) {
		return nil, 0
	}
	var out []Finding
	for _, r := range builtinRules {
		if !r.Re.MatchString(line) {
			continue
		}
		fp := fingerprint(r.ID, file, strconv.Itoa(lineNo))
		if seen[fp] {
			continue
		}
		seen[fp] = true
		out = append(out, Finding{
			Fingerprint: fp, RuleID: r.ID, Title: r.Title, Severity: r.Severity,
			CWE: r.CWE, File: file, Line: lineNo, Snippet: shorten(line, 160),
		})
	}
	return out, 0
}

// defaultSemgrepImage 是未配置镜像时的默认值。
const defaultSemgrepImage = "semgrep/semgrep:latest"

// RunSemgrep 在一次性容器里跑 Semgrep，源码目录以只读方式挂载。容器无网络、
// 不继承宿主环境变量；stdout 只交给 ParseSemgrepJSON 做确定性解析，原文不进模型。
//
// 规则来自二进制内嵌的 rules/default.yml，写进临时目录后只读挂载。这是让这个
// 后端真正可用的关键：走 registry 的 p/default 必须联网，而容器是 --network none，
// 结果是稳定地在超时点被 kill。
func RunSemgrep(ctx context.Context, cfg Config, root string, limit int) (Result, error) {
	real, err := ValidateRoot(root, cfg.Roots)
	if err != nil {
		return Result{}, err
	}
	cfg = cfg.Normalize()
	image := strings.TrimSpace(cfg.Image)
	if image == "" {
		image = defaultSemgrepImage
	}

	rulesDir, err := os.MkdirTemp("", "rapier-semgrep-rules-")
	if err != nil {
		return Result{}, fmt.Errorf("准备规则目录失败: %w", err)
	}
	defer os.RemoveAll(rulesDir)
	rulesPath := filepath.Join(rulesDir, "default.yml")
	if err := os.WriteFile(rulesPath, defaultRulesYAML, 0o444); err != nil {
		return Result{}, fmt.Errorf("写入内置规则失败: %w", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutSec)*time.Second)
	defer cancel()
	args := []string{
		"run", "--rm", "--network", "none", "--security-opt", "no-new-privileges",
		// --disable-version-check：镜像里的 semgrep 默认会去查新版本，无网络时同样
		// 卡在重试上。--metrics off：不发遥测，扫描不出网。
		"-v", real + ":/src:ro",
		"-v", rulesPath + ":/rules/default.yml:ro",
		"-w", "/src",
		image, "semgrep", "scan",
		"--json", "--quiet", "--metrics", "off", "--disable-version-check",
		"--config", "/rules/default.yml", ".",
	}
	// 排除项转成 semgrep 的 --exclude 参数。容器里工作目录是 /src，
	// 所以相对路径直接可用；semgrep 的 --exclude 按路径前缀匹配目录。
	for _, e := range cfg.Exclude {
		if e = strings.Trim(filepath.ToSlash(strings.TrimSpace(e)), "/"); e != "" && e != "." {
			args = append(args, "--exclude", e)
		}
	}
	// 与内置后端同口径：只扫源码文件。semgrep 自己也会按语言过滤，但显式加上
	// 能让"跳过多少文件"在两边可比，也避免它去解析文档里的示例片段。
	for _, g := range codeExtGlobs() {
		args = append(args, "--include", g)
	}
	cmd := exec.CommandContext(runCtx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return Result{}, fmt.Errorf("Semgrep 容器执行失败（镜像 %s）: %w；stderr: %s",
			image, err, shorten(stderr.String(), 300))
	}
	res, err := ParseSemgrepJSON(&stdout, limit)
	if err != nil {
		return Result{}, err
	}
	res.Note += "（容器只读挂载 · 内置规则包 · 无网络 · 独立超时 " + strconv.Itoa(cfg.TimeoutSec) + "s）"
	return res, nil
}

// ---- Semgrep JSON 确定性解析 ----

type semgrepDoc struct {
	Results []semgrepResult   `json:"results"`
	Errors  []json.RawMessage `json:"errors"`
}

type semgrepResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	Extra struct {
		Message  string `json:"message"`
		Severity string `json:"severity"`
		Metadata struct {
			CWE []string `json:"cwe"`
		} `json:"metadata"`
	} `json:"extra"`
}

// ParseSemgrepJSON 解析 semgrep --json 输出。坏条目只计数不中断，
// 顺序按严重度 + 文件 + 行号稳定排序，按 (rule,file,line) 指纹去重。
func ParseSemgrepJSON(r io.Reader, limit int) (Result, error) {
	var doc semgrepDoc
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return Result{}, fmt.Errorf("semgrep JSON 解析失败: %w", err)
	}
	res := Result{Backend: "semgrep", BySeverity: map[string]int{}, Note: semgrepNote}
	seen := map[string]bool{}
	for _, raw := range doc.Results {
		res.Total++
		if raw.CheckID == "" || raw.Path == "" || raw.Start.Line <= 0 {
			res.Skipped++
			continue
		}
		fp := fingerprint(raw.CheckID, raw.Path, strconv.Itoa(raw.Start.Line))
		if seen[fp] {
			continue
		}
		seen[fp] = true
		cwe := ""
		if len(raw.Extra.Metadata.CWE) > 0 {
			cwe = strings.Join(raw.Extra.Metadata.CWE, ",")
		}
		res.Findings = append(res.Findings, Finding{
			Fingerprint: fp, RuleID: raw.CheckID, Title: shorten(raw.Extra.Message, 160),
			Severity: normalizeSeverity(raw.Extra.Severity), CWE: cwe,
			File: filepath.ToSlash(raw.Path), Line: raw.Start.Line,
			Snippet: shorten(raw.Extra.Message, 160),
		})
	}
	res.Skipped += len(doc.Errors)
	// 规则解析错误必须显性化：整包规则都解析失败时 semgrep 仍然退出 0、results
	// 为空，看上去就是"代码干净"。把错误计数写进 note，调用方与人都能分辨
	// "没有命中"和"根本没扫成"。
	if n := len(doc.Errors); n > 0 {
		res.Note += fmt.Sprintf("（注意：Semgrep 报告 %d 条规则/文件级错误，命中可能不完整）", n)
	}
	return finalize(res, limit), nil
}

const semgrepNote = "Semgrep 规则命中仅为静态候选：须人工核对上下文，并经 proof 流量绑定或独立复测才能升格 verified；源码位置本身不升格漏洞等级。"

func finalize(res Result, limit int) Result {
	if limit <= 0 {
		limit = 100
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		ri, rj := severityRank(res.Findings[i].Severity), severityRank(res.Findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if res.Findings[i].File != res.Findings[j].File {
			return res.Findings[i].File < res.Findings[j].File
		}
		return res.Findings[i].Line < res.Findings[j].Line
	})
	res.Unique = len(res.Findings)
	if res.Unique > limit {
		res.Findings = res.Findings[:limit]
		res.Truncated = true
	}
	for _, f := range res.Findings {
		res.BySeverity[f.Severity]++
	}
	return res
}

func fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])[:12]
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error", "critical":
		return "critical"
	case "warning", "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "info", "informational":
		return "low"
	default:
		return "info"
	}
}

func severityRank(s string) int {
	switch normalizeSeverity(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// shorten 截断到 n 字节并保证结果是合法 UTF-8。
//
// 两个坑都在真实源码上踩过：
//   - 按字节截断会把多字节字符切成半个，得到非法 UTF-8，写库时 PostgreSQL
//     直接拒绝（SQLSTATE 22021），一条脏注释能让整轮扫描失败；
//   - 源码本身可能就不是 UTF-8（GBK 注释、二进制残留），原样带出去同样炸。
//
// 所以先归一成合法 UTF-8，再按 rune 边界截断。
func shorten(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\t", " "))
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	// 回退到最后一个完整 rune 的边界：UTF-8 续字节形如 10xxxxxx。
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
