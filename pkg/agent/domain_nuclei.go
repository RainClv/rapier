package agent

// P7-1：扫描器输出的确定性解析层。
//
// 缺口：scan_with_nuclei 只负责构造确定性命令，nuclei 的命中原样落在 stdout 上，
// 「扫到了什么」全靠模型自己 grep 再转述——同一份输出换个模型就给出不同的清单，
// 且容易在长输出里漏掉高等级命中。缺的不是扫描器，是扫描器→账本之间的那一层。
//
// 本文件补这层：读 nuclei 的 -jsonl 输出，按 (template-id, matched-at) 去重，
// 按severity 排序输出结构化清单（含 curl 复现命令），模型不必解析原始文本。
// 与 pentestcode「强制 parser」、NeuroSploit「工具目录 + 有界循环」的独立收敛一致：
// 扫描器输出不经解析，就不算进账本。

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// nucleiHit 是一条去重后的命中。
type nucleiHit struct {
	TemplateID  string   `json:"template_id"`
	Name        string   `json:"name,omitempty"`
	Severity    string   `json:"severity"`
	Type        string   `json:"type,omitempty"`
	Host        string   `json:"host,omitempty"`
	MatchedAt   string   `json:"matched_at"`
	MatcherName string   `json:"matcher_name,omitempty"`
	Extracted   []string `json:"extracted,omitempty"`
	CurlCommand string   `json:"curl_command,omitempty"`
	Timestamp   string   `json:"timestamp,omitempty"`
	Fingerprint string   `json:"fingerprint"`
}

// nucleiJSONLine 是 nuclei -jsonl 的单行结构。不同版本字段名有差异（v2 用
// template/matched，v3 用 template-id/matched-at），两者都收，取先非空者。
type nucleiJSONLine struct {
	TemplateID string `json:"template-id"`
	Template   string `json:"template"`
	Info       struct {
		Name     string   `json:"name"`
		Severity string   `json:"severity"`
		Tags     []string `json:"tags"`
	} `json:"info"`
	Type             string   `json:"type"`
	Host             string   `json:"host"`
	MatchedAt        string   `json:"matched-at"`
	Matched          string   `json:"matched"`
	MatcherName      string   `json:"matcher-name"`
	ExtractedResults []string `json:"extracted-results"`
	CurlCommand      string   `json:"curl-command"`
	Timestamp        string   `json:"timestamp"`
	Severity         string   `json:"severity"` // 旧版顶层字段
}

// parsedNuclei 是一次解析的汇总。
type parsedNuclei struct {
	Hits       []nucleiHit    `json:"hits"`
	Total      int            `json:"total"`       // 可解析行数（去重前）
	Skipped    int            `json:"skipped"`     // 无法解析或字段不足的行
	Unique     int            `json:"unique"`      // 去重后总数
	Truncated  bool           `json:"truncated"`   // hits 是否被 limit 截断
	BySeverity map[string]int `json:"by_severity"` // 去重后按等级计数
}

// severityRank 越小越严重，用于输出排序（高等级在前，模型最先看到）。
func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

// nucleiFingerprint 是去重指纹：(template-id, matched-at)。同一模板命中同一 URL
// 多次（参数爆破、重复扫描）只算一条；不同参数命中同一模板会因 matched-at 不同而
// 各自保留——那是不同的攻击面，不能合并。
func nucleiFingerprint(templateID, matchedAt string) string {
	sum := sha256.Sum256([]byte(templateID + "\x00" + matchedAt))
	return hex.EncodeToString(sum[:8])
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// truncateOneLine 把多行文本压成一行并截断（curl 命令里可能带换行，进 JSON 会很难看）。
func truncateOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return truncateUTF8Safe(s, max)
}

func (r nucleiJSONLine) toHit() (nucleiHit, bool) {
	tpl := firstNonEmptyStr(r.TemplateID, r.Template)
	matched := firstNonEmptyStr(r.MatchedAt, r.Matched)
	if tpl == "" && matched == "" {
		return nucleiHit{}, false
	}
	sev := strings.ToLower(firstNonEmptyStr(r.Info.Severity, r.Severity))
	if sev == "" {
		sev = "unknown"
	}
	h := nucleiHit{
		TemplateID:  tpl,
		Name:        r.Info.Name,
		Severity:    sev,
		Type:        r.Type,
		Host:        r.Host,
		MatchedAt:   matched,
		MatcherName: r.MatcherName,
		CurlCommand: truncateOneLine(r.CurlCommand, 500),
		Timestamp:   r.Timestamp,
		Fingerprint: nucleiFingerprint(tpl, matched),
	}
	if n := len(r.ExtractedResults); n > 0 {
		if n > 5 {
			n = 5
		}
		for _, e := range r.ExtractedResults[:n] {
			if e = truncateOneLine(e, 200); e != "" {
				h.Extracted = append(h.Extracted, e)
			}
		}
	}
	return h, true
}

// parseNucleiJSONL 逐行解析 nuclei jsonl。坏行只计数不中断——一次扫描里出现一行
// 非 JSON（横幅、警告）不该让整批结果丢失。limit<=0 时按 defaultNucleiHitLimit。
func parseNucleiJSONL(r io.Reader, limit int) (parsedNuclei, error) {
	res := parsedNuclei{BySeverity: map[string]int{}}
	if limit <= 0 {
		limit = defaultNucleiHitLimit
	}
	sc := bufio.NewScanner(r)
	// nuclei 单行可能很长（curl-command 带完整请求体），默认 64KB 上限会直接报错。
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	seen := make(map[string]bool)
	var all []nucleiHit
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var raw nucleiJSONLine
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			res.Skipped++
			continue
		}
		h, ok := raw.toHit()
		if !ok {
			res.Skipped++
			continue
		}
		res.Total++
		if seen[h.Fingerprint] {
			continue
		}
		seen[h.Fingerprint] = true
		all = append(all, h)
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	res.Unique = len(all)
	for _, h := range all {
		res.BySeverity[h.Severity]++
	}
	sort.SliceStable(all, func(i, j int) bool {
		ri, rj := severityRank(all[i].Severity), severityRank(all[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return all[i].MatchedAt < all[j].MatchedAt
	})
	if len(all) > limit {
		all = all[:limit]
		res.Truncated = true
	}
	res.Hits = all
	return res, nil
}

const (
	defaultNucleiHitLimit = 100
	maxNucleiHitLimit     = 500
)

// scanRoot 返回任务级扫描产物目录 <WorkDir>/tasks/<taskID>/scans。
func (t *ToolSet) scanRoot() string {
	base := t.runEnv.WorkDir
	if base == "" {
		base = "."
	}
	if t.taskID > 0 {
		return filepath.Join(base, "tasks", fmt.Sprintf("%d", t.taskID), "scans")
	}
	return filepath.Join(base, "scans")
}

// taskRoot 返回任务目录，扫描路径解析的边界。
func (t *ToolSet) taskRoot() string {
	return filepath.Dir(t.jobDir())
}

// resolveScanFiles 把用户给的 path 解析成任务目录内的实际文件列表。
// 支持通配符（nuclei -o 的文件名带时间戳，要求模型记住完整名字不现实）。
// 绝对路径与 .. 逃逸都被拒——这是读文件能力的边界，不能靠调用方自觉。
func (t *ToolSet) resolveScanFiles(p string) ([]string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil, fmt.Errorf("path 为空")
	}
	root, err := filepath.Abs(t.taskRoot())
	if err != nil {
		return nil, err
	}
	rel := p
	if filepath.IsAbs(p) {
		rel, err = filepath.Rel(root, p)
		if err != nil {
			return nil, fmt.Errorf("path 不在任务目录内")
		}
	}
	rel = filepath.Clean(rel)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("path 不在任务目录内（只允许 <任务目录> 下的相对路径）")
	}
	rootReal := root
	if normalized, nerr := filepath.EvalSymlinks(root); nerr == nil {
		rootReal = normalized
	}
	pattern := filepath.Join(root, rel)
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("通配符无效：%v", err)
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		abs, aerr := filepath.Abs(m)
		if aerr != nil {
			continue
		}
		// Glob 已限定在 root 下，这里再校一次前缀，防止 root 本身是符号链接目标外。
		if abs != root && !strings.HasPrefix(abs, root+string(filepath.Separator)) {
			continue
		}
		// 词法前缀挡不住任务目录里预置的符号链接：解析后再确认目标仍在本任务内。
		resolved, rerr := filepath.EvalSymlinks(abs)
		if rerr != nil {
			continue
		}
		within, werr := filepath.Rel(rootReal, resolved)
		if werr != nil || within == ".." || strings.HasPrefix(within, ".."+string(filepath.Separator)) {
			continue
		}
		st, serr := os.Stat(resolved)
		if serr != nil || st.IsDir() {
			continue
		}
		if st.Size() > 64<<20 {
			return nil, fmt.Errorf("文件过大（%s，上限 64MB）：%s", humanBytes(st.Size()), filepath.Base(resolved))
		}
		out = append(out, resolved)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有匹配到文件：%s（目录 %s）", rel, root)
	}
	sort.Strings(out)
	return out, nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1fGB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

// nucleiParse 工具：把 nuclei -jsonl 输出解析成结构化命中清单。
func (t *ToolSet) nucleiParse() actool.CoreTool {
	return readTool("nuclei_parse",
		"解析 nuclei 的 -jsonl 输出文件，返回去重后的结构化命中清单（template/severity/matched_at/curl 复现命令），按 severity 从高到低排序。取代「读原始输出再自己 grep」——同一份输出每次解析结果一致，不会漏掉高等级命中。scan_with_nuclei 会自动带 -jsonl 并把路径写在返回的 output_file 里。",
		obj(map[string]any{
			"path":   str("jsonl 文件路径，相对任务目录，支持通配符（如 scans/*.jsonl）"),
			"job_id": str("或指定后台作业 ID：读取该作业目录下所有 .jsonl 并结合 stdout 解析"),
			"limit":  intp("最多返回条数，默认 100，上限 500（超出只给计数）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Path  string `json:"path"`
				JobID string `json:"job_id"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			limit := req.Limit
			if limit <= 0 {
				limit = defaultNucleiHitLimit
			}
			if limit > maxNucleiHitLimit {
				limit = maxNucleiHitLimit
			}

			files, err := t.scanFilesForRequest(req.Path, strings.TrimSpace(req.JobID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			acc := parsedNuclei{BySeverity: map[string]int{}}
			seen := make(map[string]bool)
			var uniq []nucleiHit
			var readErrs []string
			for _, fp := range files {
				f, oerr := os.Open(fp)
				if oerr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+oerr.Error())
					continue
				}
				one, perr := parseNucleiJSONL(f, maxNucleiHitLimit*4)
				f.Close()
				if perr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+perr.Error())
				}
				acc.Total += one.Total
				acc.Skipped += one.Skipped
				for _, h := range one.Hits {
					if seen[h.Fingerprint] {
						continue
					}
					seen[h.Fingerprint] = true
					uniq = append(uniq, h)
				}
			}
			acc.Unique = len(uniq)
			for _, h := range uniq {
				acc.BySeverity[h.Severity]++
			}
			sort.SliceStable(uniq, func(i, j int) bool {
				ri, rj := severityRank(uniq[i].Severity), severityRank(uniq[j].Severity)
				if ri != rj {
					return ri < rj
				}
				return uniq[i].MatchedAt < uniq[j].MatchedAt
			})
			if len(uniq) > limit {
				uniq = uniq[:limit]
				acc.Truncated = true
			}
			acc.Hits = uniq

			names := make([]string, 0, len(files))
			for _, fp := range files {
				if rel, rerr := filepath.Rel(t.taskRoot(), fp); rerr == nil {
					names = append(names, rel)
				} else {
					names = append(names, filepath.Base(fp))
				}
			}
			out := map[string]any{
				"source":      names,
				"total":       acc.Total,
				"unique":      acc.Unique,
				"skipped":     acc.Skipped,
				"truncated":   acc.Truncated,
				"by_severity": acc.BySeverity,
				"hits":        acc.Hits,
			}
			if len(readErrs) > 0 {
				out["read_errors"] = readErrs
			}
			if acc.Unique == 0 {
				out["note"] = "没有解析到命中。若扫描刚结束，确认命令用了 -jsonl 且 -o 指向该文件；空结果本身也是结论（该模板集在该目标上未命中）"
			} else {
				out["note"] = "命中只是「模板匹配」，是否构成漏洞仍需人工/模型结合证据判定；确认后再 report_finding，curl 命令可直接复现"
			}
			return jsonResult(out)
		})
}

// scanFilesForRequest 决定读哪些文件：job_id 优先（读该作业目录下的 jsonl），
// 否则按 path 解析。两者都没有就报错提示。
func (t *ToolSet) scanFilesForRequest(path, jobID string) ([]string, error) {
	if jobID != "" {
		st := lookupJob(jobID, t.runEnv.WorkDir)
		if st == nil {
			return nil, fmt.Errorf("作业 %q 不存在", jobID)
		}
		files, err := filepath.Glob(filepath.Join(st.Dir, "*.jsonl"))
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("作业 %q 目录下没有 .jsonl 输出（扫描可能仍在进行，或命令未带 -jsonl -o）", jobID)
		}
		sort.Strings(files)
		return files, nil
	}
	if path == "" {
		return nil, fmt.Errorf("path 与 job_id 至少提供一个")
	}
	return t.resolveScanFiles(path)
}
