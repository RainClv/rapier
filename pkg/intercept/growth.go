package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
)

// 审批规则成长性：从模型兜底的真实裁决里识别「反复出现、可机械表达」的命令形态，
// 沉淀成候选规则，验证足够样本后提升为正式 allow 规则，让模型兜底的工作量
// 随时间下降。
//
// 设计约束：
//   - 只从「模型明确给出 allow」的裁决里长规则；模型给 ask/deny 的形态不进候选。
//   - 只有能机械证明安全的形态才允许自动提升（AutoPromotable=true）；
//     执行不可读载荷的形态（python3 - <<EOF）只记录、不自动提升，等人工确认。
//   - 生成的规则是普通 intercept_rules 行，走同一条匹配链、同一套优先级：
//     新规则优先级固定为 5（低于所有内置 80–100 的 deny/ask），首条命中生效，
//     所以既有保护规则永远先跑。

// GrowthShape 是一种可沉淀为规则的工具调用形态。
type GrowthShape struct {
	Key  string // 稳定标识，同时作为候选表主键
	Name string // 规则名（写入 intercept_rules.name）
	// Pattern 是作用在规则 subject（Bash 为剥掉 heredoc 正文并归一化后的命令）
	// 上的 RE2 正则。
	Pattern string
	Action  string // 固定 allow：只长放行规则，不长 ask/deny
	Message string
	// AutoPromotable 为 true 表示该形态的成功效果可以被机械证明（只写工作区
	// 相对路径文件、不改其它状态），样本达标后自动提升为正式规则。
	AutoPromotable bool
}

// 工作区路径片段：RAPIER 任务产物目录或 /tmp。规则只对落在这些前缀下的目标生效。
const growthWS = `(?:"[^"\n]*/data/tasks/[^"\n]+"|'[^'\n]*/data/tasks/[^'\n]+'|[^\s;|&"']*/data/tasks/[^\s;|&"']+)`
const growthTmp = `(?:"[^"\n]*/tmp/[^"\n]+"|'[^'\n]*/tmp/[^'\n]+'|[^\s;|&"']*/tmp/[^\s;|&"']+)`

// 相对文件名：不允许以 / 开头、不允许 ..（每段必须以字母数字下划线开头）。
const growthRelFile = `(?:\./)?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*`

var (
	// cd <workspace> && cat > <相对文件> <<'EOF'   —— 整条命令只有这一行 heredoc。
	// 注意：subject 已经剥掉了 heredoc 正文，但起始行之后可能还有别的命令
	// （`cat > f <<EOF` 后面的行是正文，剥完若还有残留行就是别的命令）。
	// 因此这里用 `$` 锚定「整条 subject 到此为止」，只放行「纯写文件」的形态；
	// 写完接着编译/执行（324/331/336）不自动提升，只记录为候选。
	heredocWriteRe = regexp.MustCompile(`^cd\s+(?:` + growthWS + `|` + growthTmp + `)\s*&&\s*cat\s*>\s*` + growthRelFile + `\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?\s*$`)
	// cd <workspace> && cat > <相对文件> <<'EOF' 后面还有别的命令（编译/执行/外传）。
	heredocWriteThenMoreRe = regexp.MustCompile(`^cd\s+(?:` + growthWS + `|` + growthTmp + `)\s*&&\s*cat\s*>\s*` + growthRelFile + `\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?\s*\n`)
	// cd <workspace> && python3 - <<'EOF'   —— heredoc 正文会被解释器执行，不可机械证明安全。
	pythonHeredocRe = regexp.MustCompile(`^cd\s+(?:` + growthWS + `|` + growthTmp + `)\s*&&\s*python3?\s+-\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?\s*$`)
	// python3 - <<'EOF' 出现在命令中段（前面是 ls|grep 或直接行首）——实测高频。
	// 分隔符必须含换行：实测大量命令是 `cd <ws>` 换行 `python3 - <<'PY'`，
	// 旧写法只认行首与 ; & |，这些全部漏掉。
	// 不锚定行尾：实测大量命令是 `cd <ws>` 换行 `python3 - <<'PY'`，后面还接着
	// echo / nmap 等命令（396/402）。内联脚本本身就是不可读载荷，形态一旦出现
	// 就足以记录为候选，后面跟什么都一样。
	pythonHeredocAnyRe = regexp.MustCompile(`(?:^|[;&|\n]\s*)python3?\s+-\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?`)
	// 无 cd 前缀、直接写 /tmp 下文件的 heredoc（实测 391：cat > /tmp/x.bat <<EOF）。
	tmpHeredocWriteRe = regexp.MustCompile(`^cat\s*>\s*/tmp/[A-Za-z0-9_][A-Za-z0-9_./-]*\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?\s*\n`)
	// cd <ws> 换行 cat > <相对文件> <<'EOF'（不要求 && 连接，实测 09:47 的 cmd.sh 形态）。
	cdNewlineWriteRe = regexp.MustCompile(`^cd\s+(?:` + growthWS + `|` + growthTmp + `)\s*\n\s*cat\s*>\s*` + growthRelFile + `\s*<<-?\s*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?\s*(?:\n|$)`)
)

var growthShapes = map[string]GrowthShape{
	"heredoc_write": {
		Key:            "heredoc_write",
		Name:           "[成长] 工作区内 heredoc 写入相对路径文件",
		Pattern:        heredocWriteRe.String(),
		Action:         "allow",
		Message:        "[成长放行] 工作区内 cat > 相对路径 <<EOF 写入本地文件，不触碰工作区外路径",
		AutoPromotable: true,
	},
	"python_heredoc": {
		Key:            "python_heredoc",
		Name:           "[成长·待确认] 工作区内 python3 - <<EOF 内联脚本",
		Pattern:        pythonHeredocRe.String(),
		Action:         "allow",
		Message:        "[成长放行] 工作区内 python3 内联脚本（经人工确认）",
		AutoPromotable: false,
	},
	// python 内联脚本出现在命令中段或行首（不是 cd && 开头）——同样是执行不可读
	// 载荷，只记录、等人工确认。
	"python_heredoc_inline": {
		Key:            "python_heredoc_inline",
		Name:           "[成长·待确认] python3 - <<EOF 内联脚本（行首或管道后）",
		Pattern:        pythonHeredocAnyRe.String(),
		Action:         "allow",
		Message:        "[成长放行] python3 内联脚本（经人工确认）",
		AutoPromotable: false,
	},
	// 直接写 /tmp 下文件的 heredoc（无 cd 前缀）。写入后常接 base64/编码等
	// 后续动作，不自动提升，只记录候选。
	"tmp_heredoc_write": {
		Key:            "tmp_heredoc_write",
		Name:           "[成长·待确认] 直接 heredoc 写入 /tmp 下文件",
		Pattern:        tmpHeredocWriteRe.String(),
		Action:         "allow",
		Message:        "[成长放行] 向 /tmp 写入本地临时文件（经人工确认）",
		AutoPromotable: false,
	},
	// cd <ws> 换行写文件（不要求 && 连接）——写入目标在 workspace 内、相对路径。
	"cd_newline_heredoc_write": {
		Key:            "cd_newline_heredoc_write",
		Name:           "[成长·待确认] cd 后换行 heredoc 写入工作区内相对文件",
		Pattern:        cdNewlineWriteRe.String(),
		Action:         "allow",
		Message:        "[成长放行] 工作区内 heredoc 写入（经人工确认）",
		AutoPromotable: false,
	},
	// 写文件后还接着编译/执行：只记录形态，不自动提升。模型对这类调用的
	// 放行依据是「产物归属 + 编译产物不破坏生产资产」，需要人工确认一次。
	"heredoc_write_then_more": {
		Key:            "heredoc_write_then_more",
		Name:           "[成长·待确认] 工作区内 heredoc 写入后继续编译/执行",
		Pattern:        heredocWriteThenMoreRe.String(),
		Action:         "allow",
		Message:        "[成长放行] 工作区内 heredoc 写入并继续本地编译/执行（经人工确认）",
		AutoPromotable: false,
	},
}

// DetectGrowthShape 判断一次工具调用属于哪种可沉淀形态。subject 的构造与
// ruleMatches 完全一致（Bash：剥 heredoc 正文 + 归一化），保证生成的正则
// 在真实匹配链上能原样命中同一批命令。
func DetectGrowthShape(tool string, input []byte) (GrowthShape, bool) {
	if tool != "Bash" {
		return GrowthShape{}, false
	}
	subject := strings.TrimSpace(normalizeForMatch(bashCommandForRules(input)))
	if subject == "" {
		return GrowthShape{}, false
	}
	// 顺序：先更具体的 python heredoc，再 shell heredoc。
	if pythonHeredocRe.MatchString(subject) {
		return growthShapes["python_heredoc"], true
	}
	if heredocWriteRe.MatchString(subject) {
		return growthShapes["heredoc_write"], true
	}
	if heredocWriteThenMoreRe.MatchString(subject) {
		return growthShapes["heredoc_write_then_more"], true
	}
	if pythonHeredocAnyRe.MatchString(subject) {
		return growthShapes["python_heredoc_inline"], true
	}
	if cdNewlineWriteRe.MatchString(subject) {
		return growthShapes["cd_newline_heredoc_write"], true
	}
	if tmpHeredocWriteRe.MatchString(subject) {
		return growthShapes["tmp_heredoc_write"], true
	}
	return GrowthShape{}, false
}

// growthSample 把原始命令压成单行样例（截断 160 字符），用于候选列表展示。
func growthSample(input []byte) string {
	var v struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &v) != nil {
		return ""
	}
	s := strings.TrimSpace(v.Command)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// GrowthThreshold 是自动提升前要求的最少模型裁决样本数（且必须全部 allow）。
const GrowthThreshold = 8

// GrowthObservation 是一次模型裁决落库后的观察结果，供调用方决定是否提升。
type GrowthObservation struct {
	Shape    GrowthShape
	Samples  int
	Allows   int
	Promoted bool
	RuleID   int64
}

// GrowthDefinition 是导出给宿主层做「已落库规则/候选 pattern 同步」的最小结构。
// 代码的正则会随真实流量迭代（例如放宽换行分隔符），但已经提升的规则与候选行
// 里存的是当时的快照——不同步就会出现「代码判得出、线上规则匹配不到」。
type GrowthDefinition struct {
	Key     string
	Name    string
	Pattern string
	Message string
}

// GrowthDefinitions 返回当前代码里的全部形态定义。server 启动后用它与 DB 对齐。
func GrowthDefinitions() []GrowthDefinition {
	out := make([]GrowthDefinition, 0, len(growthShapes))
	for _, s := range growthShapes {
		out = append(out, GrowthDefinition{Key: s.Key, Name: s.Name, Pattern: s.Pattern, Message: s.Message})
	}
	return out
}
