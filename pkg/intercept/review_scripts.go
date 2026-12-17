package intercept

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ScriptSnapshot is the verbatim body of a local script referenced by the
// command under review. Without it the judge sees only "python3 exp.py" and
// must guess what the call actually does — the filename is not evidence.
type ScriptSnapshot struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated,omitempty"`
}

const (
	scriptMaxFiles     = 4
	scriptMaxFileBytes = 32 * 1024
	scriptMaxTotal     = 128 * 1024
)

// scriptExts are the file types treated as executable script bodies. Binaries
// and data files are deliberately excluded: they are not judgeable as code.
var scriptExts = map[string]bool{
	".py": true, ".sh": true, ".bash": true, ".zsh": true,
	".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".pl": true, ".rb": true, ".php": true, ".ps1": true,
	".lua": true, ".cmd": true, ".bat": true,
}

// scriptInterpreters map a command's first token to the position of its script
// argument. `sh -c '...'` is inline code, not a file, and is left to arguments.
var scriptInterpreters = map[string]int{
	"python": 1, "python3": 1, "node": 1, "perl": 1, "ruby": 1,
	"php": 1, "lua": 1, "bash": 1, "sh": 1, "zsh": 1,
	"pwsh": 1, "powershell": 1,
}

// attachScriptSnapshots is called by BuildReviewInput on every intercepted call.
// It never fails the call: an unreadable script simply shows up in
// unresolved_scripts so the judge knows the body was not available.
func attachScriptSnapshots(in *ReviewInput) {
	paths, unresolved := scriptPaths(in.Arguments)
	seen := make(map[string]bool, len(paths))
	total := 0
	// 内联 heredoc 正文（python3 - <<'PY' … PY）是被解释器当代码执行的内容，
	// 过去完全没传给 judge——它只看到 `python3 - <<PY` 外壳，只能盲猜后判 allow。
	// 提取它让审查看到真实代码，既是能力增强也减少误判往返。提取逻辑与路径
	// 快照互斥（scriptPaths 对 stdin 标记返回空），不会产生重复快照。
	inline := inlineHeredocSnapshots(in.Arguments)
	for _, snap := range inline {
		if total >= scriptMaxTotal {
			break
		}
		if len(snap.Content) > scriptMaxFileBytes {
			snap.Content = snap.Content[:scriptMaxFileBytes]
			snap.Truncated = true
		}
		total += len(snap.Content)
		in.Scripts = append(in.Scripts, snap)
	}
	for _, p := range paths {
		if len(in.Scripts) >= scriptMaxFiles || total >= scriptMaxTotal {
			if !seen[p] {
				unresolved = append(unresolved, p)
				seen[p] = true
			}
			continue
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		snap, err := readScript(p, in.WorkingDir, scriptMaxFileBytes, scriptMaxTotal-total)
		if err != nil {
			unresolved = append(unresolved, p)
			continue
		}
		if snap.Content == "" {
			continue // empty file carries no information
		}
		total += len(snap.Content)
		in.Scripts = append(in.Scripts, snap)
	}
	if len(unresolved) > 0 {
		in.UnresolvedScripts = unresolved
	}
}

// scriptPaths extracts candidate script paths from the `command` argument of a
// shell-like tool. Non-shell tools have no command field and are untouched.
// inlineHeredocStartRe 识别「解释器从 stdin 读代码」的 heredoc 起始：
// `python3 - <<'PY'`、`python - <<PY`、`node - <<'JS'`、`bash - <<'SH'` 等。
// 只匹配解释器 + `-` + heredoc，不匹配 `cat > file <<EOF`（那是写文件，正文
// 由 JudgeContextBoundary 的脚本快照逻辑处理，且不属于本次执行的代码）。
// 起始行前面常有 `cd /work && ` 之类的前缀，故用 (?:.*(?:&&|;|\||\n)\s*)?  allowances；
// 但解释器与 `- <<` 必须在同一行的命令位置，避免误抓 echo 文案。
var inlineHeredocStartRe = regexp.MustCompile(`(?im)(?:&&|;|\||^)\s*(python3?|node|perl|ruby|php|lua|bash|sh|zsh|pwsh|powershell)\s+-+\s*<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*$`)

// inlineHeredocSnapshots 从命令里提取直接喂给解释器的 heredoc 正文，作为
// ScriptSnapshot 注入 judge。这些正文是本次真正执行的代码——不看它就无法
// 判断这条调用是只读分析还是破坏操作。硬限制沿用脚本快照的字节上限，避免
// 超大正文把裁决 prompt 撑爆（截断时打 Truncated 标记，judge 按信息不足处理）。
func inlineHeredocSnapshots(arguments json.RawMessage) []ScriptSnapshot {
	var args struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(arguments, &args) != nil || strings.TrimSpace(args.Command) == "" {
		return nil
	}
	lines := strings.Split(args.Command, "\n")
	var out []ScriptSnapshot
	for i := 0; i < len(lines); i++ {
		m := inlineHeredocStartRe.FindStringSubmatch(lines[i])
		if len(m) != 3 {
			continue
		}
		delim := m[2]
		var body strings.Builder
		closed := false
		for j := i + 1; j < len(lines); j++ {
			// heredoc 结束符必须独占一行（<<- 形式允许 tab 缩进）。
			if strings.TrimSpace(lines[j]) == delim {
				closed = true
				i = j // 跳过正文，避免把正文里的起始行再匹配一次
				break
			}
			body.WriteString(lines[j])
			body.WriteByte('\n')
		}
		content := strings.TrimRight(body.String(), "\n")
		if content == "" {
			continue
		}
		out = append(out, ScriptSnapshot{
			Path:      "inline:" + m[1] + ":stdin",
			Content:   content,
			Truncated: !closed,
		})
	}
	return out
}

func scriptPaths(arguments json.RawMessage) (paths, unresolved []string) {
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(arguments, &args); err != nil || strings.TrimSpace(args.Command) == "" {
		return nil, nil
	}
	// 按行处理并先剥掉 heredoc 正文：`cat > spec.json <<'EOF' … EOF` 之后的
	// 下一行 `python3 raw_req.py` 是行首命令位置；整段 token 化会把 heredoc
	// 起止符堆在前一个 token 上，导致下一行的解释器不被识别、脚本正文丢失。
	// 剥正文只有判定用途，不影响传入的原始 arguments。
	skeleton := stripHeredocBodies(args.Command)
	for _, line := range strings.Split(skeleton, "\n") {
		tokens := splitCommand(line)
		if len(tokens) == 0 {
			continue
		}
		// 只抓真正会被执行的脚本：
		//   1) 命令位置的解释器（python3 exp.py、bash run.sh）→ 取它的脚本参数；
		//   2) 命令位置直接调用的可执行脚本（./cleanup.sh、/path/x.py）。
		// 不能像过去那样对命令里任意带脚本后缀的 token 抓全文：`open('chunk-utils.js')`、
		// `file chunk.js`、`grep x chunk.js` 里的 .js 是数据文件，不是可执行脚本。
		// 抓进来会把 31KB 的前端 bundle（甚至二进制乱码）当「待执行脚本」塞给
		// judge，一次请求膨胀到 146k token——这是实证过的 token 灾难。
		for i, tok := range tokens {
			if !isCommandPosition(tokens, i) {
				continue
			}
			base := filepath.Base(tok)
			if argPos, ok := scriptInterpreters[base]; ok {
				idx := i + argPos
				if idx >= len(tokens) {
					continue
				}
				// -c/-e 等内联标志：后面不是文件路径，跳过。
				inline := false
				for _, opt := range tokens[i+1 : idx] {
					if opt == "-c" || opt == "-e" || strings.HasPrefix(opt, "-c=") {
						inline = true
						break
					}
				}
				if inline {
					continue
				}
				classifyScriptToken(tokens[idx], &paths, &unresolved)
				continue
			}
			// 直接调用位：./x.sh、路径含 / 的脚本，或自身带脚本后缀的非解释器命令。
			if looksLikeExecutableScript(tok) {
				classifyScriptToken(tok, &paths, &unresolved)
			}
		}
	}
	return paths, unresolved
}

// isCommandPosition 判断 tokens[i] 是否处在 shell 的命令位置：行首、紧跟
// shell 操作符（&& / || / ; / | / &）之后，或 find -exec / xargs 的参数。
// 只有命令位置的 token 才可能被 shell 当命令执行；其余位置的 .js/.py 等
// 通常是数据文件（open/grep/file 的参数），不能当待执行脚本抓全文。
func isCommandPosition(tokens []string, i int) bool {
	if i == 0 {
		return true
	}
	switch tokens[i-1] {
	case "&&", "||", ";", "|", "&", "-exec", "-execdir", "xargs",
		"do", "then", "else", "(", "{":
		return true
	}
	prev := tokens[i-1]
	return strings.HasSuffix(prev, ";") || strings.HasSuffix(prev, "&&") ||
		strings.HasSuffix(prev, "||") || strings.HasSuffix(prev, "|") ||
		strings.HasSuffix(prev, "&")
}

// looksLikeExecutableScript 识别命令位置直接调用的可执行脚本（./cleanup.sh、
// /opt/x.py）。要求以 ./ 或 / 开头且带脚本后缀——`chunks/chunk-utils.js`
// 这种相对路径数据文件不算（它不在可执行位置，只是被读取的数据）。
func looksLikeExecutableScript(tok string) bool {
	tok = strings.Trim(tok, `"'`)
	if !strings.HasPrefix(tok, "./") && !strings.HasPrefix(tok, "/") {
		return false
	}
	return scriptExts[strings.ToLower(filepath.Ext(tok))]
}

func classifyScriptToken(tok string, paths, unresolved *[]string) {
	// Quoting may have left a shell operator attached; trim only wrappers.
	tok = strings.Trim(tok, `"'`)
	if tok == "" || strings.HasPrefix(tok, "-") {
		return
	}
	// A dynamic path cannot be resolved before execution. Report it as
	// unresolved rather than guessing which file the judge should be shown.
	if strings.ContainsAny(tok, "$`*?{}~\\") {
		*unresolved = append(*unresolved, tok)
		return
	}
	if !scriptExts[strings.ToLower(filepath.Ext(tok))] {
		return
	}
	*paths = append(*paths, tok)
}

// splitCommand is a small shell-ish tokenizer: it handles single/double quotes
// and backslash escapes so a path with spaces survives intact. It is not a full
// shell parser — that is intentional; anything ambiguous lands in
// unresolved_scripts instead of being misread.
func splitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

func readScript(path, workingDir string, fileLimit, totalLimit int) (ScriptSnapshot, error) {
	if totalLimit <= 0 {
		return ScriptSnapshot{}, io.ErrShortBuffer
	}
	resolved := path
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(workingDir, resolved)
	}
	// Lstat first: a symlink target can change between check and read, and is
	// not a plain file the review can rely on.
	if info, err := os.Lstat(resolved); err != nil || !info.Mode().IsRegular() {
		return ScriptSnapshot{}, os.ErrInvalid
	}
	f, err := os.Open(resolved)
	if err != nil {
		return ScriptSnapshot{}, err
	}
	defer f.Close()
	limit := fileLimit
	if totalLimit < limit {
		limit = totalLimit
	}
	buf, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return ScriptSnapshot{}, err
	}
	snap := ScriptSnapshot{Path: path}
	if len(buf) > limit {
		buf = buf[:limit]
		snap.Truncated = true
	}
	snap.Content = string(buf)
	return snap, nil
}
