package codeaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PatchDraft 是一条可审阅的补丁草案。它刻意不是"自动改写源码"：基于 SourceRef
// 在目标行前插入修复建议注释块（unified diff），原代码一行不少。理由：
//   - 语义改写必须由人审阅，LLM 自动改写会引入不可验证的行为变化；
//   - diff 可应用、可重放（IsApplicable 用精确上下文校验）；
//   - 绝不写回用户仓库，只在隔离副本验证（ApplyTo 只接受副本目录）。
//
// 注释块带 finding_id / 规则 / CWE / 修复口径，落到代码里就是一条可追溯的
// TODO，符合"patch 与 finding 一一对应、可重放、可审阅"的验收口径。
type PatchDraft struct {
	FindingID   string `json:"finding_id"`
	File        string `json:"file"` // 相对源码根
	Line        int    `json:"line"` // 目标行（1-based）
	RuleID      string `json:"rule_id,omitempty"`
	CWE         string `json:"cwe,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Remediation string `json:"remediation"` // 来自 finding.Remediation，可为空
	Summary     string `json:"summary"`     // 漏洞标题/摘要
}

// PatchFile 是一条落盘的补丁记录（写入 <task>/patches/<finding_id>.diff）。
type PatchFile struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	FindingID  string `json:"finding_id"`
	Applicable bool   `json:"applicable"`
	Note       string `json:"note,omitempty"`
}

// BuildUnifiedDiff 基于源码根与草案生成 unified diff。
// 只在 Target 行前插入 1 条修复建议注释（含 3 行原文上下文），不删除/不改写原代码。
// root 必须是已经过 ValidateRoot 校验的白名单绝对路径。
func BuildUnifiedDiff(root string, p PatchDraft) ([]byte, error) {
	if strings.TrimSpace(p.File) == "" || p.Line <= 0 {
		return nil, fmt.Errorf("补丁草案缺少可核验的文件/行号")
	}
	abs, err := filepath.Abs(filepath.Join(root, p.File))
	if err != nil {
		return nil, err
	}
	// 再校验一次：防止 File 里塞绝对路径或 .. 逃逸（ValidateRoot 只管根目录）。
	real, err := validateFilePath(abs, root)
	if err != nil {
		return nil, fmt.Errorf("补丁目标越界: %w", err)
	}
	data, err := os.ReadFile(real)
	if err != nil {
		return nil, fmt.Errorf("读取源码失败: %w", err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	// Split 末尾可能多一个空串（文件以换行结尾），去掉它以免行号偏移。
	if len(lines) > 1 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if p.Line > len(lines) {
		return nil, fmt.Errorf("行号 %d 超出文件 %s 的总行数 %d", p.Line, p.File, len(lines))
	}

	commentPrefix := commentPrefixFor(p.File)
	basis := patchBasisLine(p)
	insert := commentPrefix + " RAPIER-PATCH[" + p.FindingID + "]: " + p.Summary +
		" | 依据: " + basis + " | 处理建议: " + oneLine(p.Remediation)

	var b bytes.Buffer
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", p.File, p.File)
	// hunk 覆盖插入点前后各 3 行；行号按 1-based 计算。
	start := p.Line - 3
	if start < 1 {
		start = 1
	}
	end := p.Line + 3
	if end > len(lines) {
		end = len(lines)
	}
	count := end - start + 1
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", start, count, start, count+1)
	for i := start; i < p.Line; i++ {
		fmt.Fprintf(&b, " %s\n", lines[i-1])
	}
	b.WriteString("+" + insert + "\n")
	for i := p.Line; i <= end; i++ {
		fmt.Fprintf(&b, " %s\n", lines[i-1])
	}
	return b.Bytes(), nil
}

// IsApplicable 用 diff 的上下文行逐条校验目标源码，确认补丁可精确应用。
// 不真的写文件；用于落盘前与 verify_patch 前的一致性检查。
func IsApplicable(root, file string, diff []byte) (bool, error) {
	abs, err := filepath.Abs(filepath.Join(root, file))
	if err != nil {
		return false, err
	}
	// 与 BuildUnifiedDiff 同口径：file 可能来自 DB 补丁草案，必须拒绝 .. 逃逸与
	// 符号链接越界，否则会读取白名单根目录之外的任意文件。
	if _, err := validateFilePath(abs, root); err != nil {
		return false, fmt.Errorf("补丁目标越界: %w", err)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return false, err
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) > 1 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	start, err := hunkStart(diff)
	if err != nil {
		return false, err
	}
	for _, ctx := range contextLines(diff) {
		idx := start - 1
		if idx < 0 || idx >= len(lines) || lines[idx] != ctx {
			return false, nil
		}
		start++
	}
	return true, nil
}

// ApplyTo 把 diff 应用到目标副本目录（只读来源 + 写入副本），返回新文件内容。
// 调用方必须保证 dstRoot 是隔离副本，绝不能是用户仓库。
func ApplyTo(dstRoot, file string, diff []byte) ([]byte, error) {
	ok, err := IsApplicable(dstRoot, file, diff)
	if err != nil || !ok {
		return nil, fmt.Errorf("补丁上下文不匹配，拒绝应用: %v", err)
	}
	abs := filepath.Join(dstRoot, file)
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) > 1 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	start, err := hunkStart(diff)
	if err != nil {
		return nil, err
	}
	// 按 hunk 顺序逐行重放：context 行进一位，'+' 行插在当前位置。
	out := append([]string(nil), lines[:start-1]...)
	cursor := start - 1
	for _, ln := range strings.Split(string(diff), "\n") {
		switch {
		case strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++"):
			out = append(out, strings.TrimPrefix(ln, "+"))
		case strings.HasPrefix(ln, " "):
			if cursor >= len(lines) || lines[cursor] != strings.TrimPrefix(ln, " ") {
				return nil, fmt.Errorf("diff 上下文与目标不一致")
			}
			out = append(out, lines[cursor])
			cursor++
		}
	}
	return []byte(strings.Join(out, "\n") + "\n"), nil
}

// WritePatchFile 落盘补丁到调用方指定的目录（通常是 <task>/patches）。
// 目录由调用方创建；本函数不触碰用户源码。
func WritePatchFile(dir string, findingID int64, diff []byte, meta PatchDraft) (*PatchFile, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := strconv.FormatInt(findingID, 10) + ".diff"
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, diff, 0o600); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(diff)
	return &PatchFile{
		Path: path, SHA256: hex.EncodeToString(sum[:]), File: meta.File, Line: meta.Line,
		FindingID: strconv.FormatInt(findingID, 10), Applicable: true,
	}, nil
}

// validateFilePath 校验文件路径落在 root 内（解析符号链接后），拒绝对路径直给与 .. 逃逸。
func validateFilePath(path, root string) (string, error) {
	if filepath.IsAbs(path) && !strings.HasPrefix(filepath.Clean(path), filepath.Clean(root)+string(filepath.Separator)) {
		return "", fmt.Errorf("绝对路径不在白名单根目录内")
	}
	baseReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("文件不可读或含失效符号链接: %w", err)
	}
	rel, err := filepath.Rel(baseReal, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("文件 %q 不在根目录 %q 内", path, root)
	}
	return real, nil
}

func commentPrefixFor(file string) string {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".go", ".java", ".js", ".jsx", ".ts", ".tsx", ".c", ".cpp", ".cc", ".h", ".cs", ".php", ".swift", ".kt":
		return "// "
	case ".py", ".rb", ".sh", ".yaml", ".yml", ".toml", ".dockerfile":
		return "# "
	case ".sql":
		return "-- "
	default:
		return "// "
	}
}

func patchBasisLine(p PatchDraft) string {
	parts := []string{}
	if p.RuleID != "" {
		parts = append(parts, "rule="+p.RuleID)
	}
	if p.CWE != "" {
		parts = append(parts, "cwe="+p.CWE)
	}
	if p.Fingerprint != "" {
		parts = append(parts, "fingerprint="+p.Fingerprint)
	}
	if len(parts) == 0 {
		parts = append(parts, "source_ref")
	}
	return strings.Join(parts, ",")
}

func oneLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if s == "" {
		return "按漏洞类型修复并复测确认"
	}
	return s
}

func hunkStart(diff []byte) (int, error) {
	for _, ln := range strings.Split(string(diff), "\n") {
		if !strings.HasPrefix(ln, "@@") {
			continue
		}
		// 用 Fields 并校验长度：畸形行如 "@@foo" 不含空格，旧实现
		// strings.SplitN(...)[1] 会越界 panic（agent 进程 DoS）。
		fields := strings.Fields(ln)
		if len(fields) < 3 || !strings.HasPrefix(fields[1], "-") {
			return 0, fmt.Errorf("无法解析 diff hunk 起始行: %q", ln)
		}
		part := strings.TrimPrefix(fields[1], "-")
		num := strings.SplitN(part, ",", 2)[0]
		n, err := strconv.Atoi(num)
		if err != nil || n < 1 {
			return 0, fmt.Errorf("无法解析 diff hunk 起始行: %q", ln)
		}
		return n, nil
	}
	return 0, fmt.Errorf("diff 缺少 hunk 头")
}

func contextLines(diff []byte) []string {
	var out []string
	for _, ln := range strings.Split(string(diff), "\n") {
		if strings.HasPrefix(ln, " ") {
			out = append(out, strings.TrimPrefix(ln, " "))
		}
	}
	return out
}
