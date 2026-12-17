package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
)

// isReadOnlyBash 判断一条 Bash 命令是否确定只读（纯查看/列目录/解码打印），
// 可跳过模型审批直接放行——省下 judge 调用与 token。
//
// fail-closed：只有能明确判定「整条命令只做只读」才返回 true；解析不清、
// 含危险符号、非白名单动词一律 false 交回 judge。它只在所有 deny/ask 规则
// 都未命中后被调用（见 Match），因此不削弱任何拦截规则。
func isReadOnlyBash(input []byte) bool {
	var v struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &v) != nil || strings.TrimSpace(v.Command) == "" {
		return false
	}
	// 先归一化再判定：同形字/全角/零宽字符既能让危险构造（全角 ＞ 冒充重定向、
	// 西里尔字母拼 rm）绕开 shellDangerRe，也能让真正的只读命令匹配不上白名单。
	// 归一化只作用于判定副本，执行用的原始命令不变。
	// 方向上是收紧：伪装的危险构造会被正确否决；伪装的只读动词即使被判只读，
	// 实际执行时也是无效命令（shell 认不出同形字），放行无副作用。
	cmd := normalizeForMatch(stripHeredocBodies(v.Command))
	// 标准错误丢弃（2>/dev/null、&>/dev/null、2>&1）不产生写副作用，先剥掉再判定，
	// 避免被重定向否决规则误伤只读命令（ls *.out 2>/dev/null 等）。
	cmd = stderrDiscardRe.ReplaceAllString(cmd, "")
	cmd = strings.TrimSpace(cmd)
	if cmd == "" || shellDangerRe.MatchString(cmd) {
		return false
	}
	// 引号内的分隔符是字面量（grep 正则 'a|b'、echo 文案 "a; b"），不是真正的
	// 命令分隔符。直接拿原文拆段会把 `grep -oE 'a|b'` 拆成两段、匹配不上白名单
	// 而误入 judge——这是 token 浪费，不是安全收益。
	// 危险检测已在原文上完成（上面的 shellDangerRe），这里只给白名单匹配用
	// 一个掩码副本：仅遮蔽真正被拆段的 | ; & 换行，不放松任何拦截。
	// 括号/重定向/命令替换不参与拆段，且已被原文危险检测覆盖，无需遮蔽——
	// 保留它们才能让 `python3 -c "print('x')"` 的 print(...) 匹配白名单。
	matchCmd := maskQuotedSeparators(cmd)
	// 按命令分隔符拆段，每段再按管道拆；每一部分都必须是白名单只读原语。
	for _, seg := range commandSplitRe.Split(matchCmd, -1) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		for _, part := range pipeSplitRe.Split(seg, -1) {
			part = strings.TrimSpace(part)
			if part == "" || !readOnlyPrimitiveRe.MatchString(part) {
				return false
			}
		}
	}
	return true
}

// shellDangerRe 命中即否决：重定向、命令替换、后台、管道到解释器/网络、
// 改状态动词、网络外发、SQL 写。宁可多列——漏一个 = 放宽一条。
// 注意 passwd 只在「命令位置（行首/&&/;/|后）跟非-参数」才算改密，避免误伤读 /etc/passwd。
var shellDangerRe = regexp.MustCompile(`(?i)(>>?\s*[^&\n]|<\s*\(|\$\(|\x60|&\s*$|\|\s*(?:sh|bash|zsh|python3?|perl|node|php|ruby|nc|ncat|curl|wget)\b|\b(?:rm|rmdir|mv|cp|dd|mkfs|shred|wipe|chmod|chown|chattr|tee|truncate|touch)\b|\b(?:curl|wget|nc|ncat|ssh|scp|rsync|ftp)\b|(?:^|[;&|]\s*)\s*passwd\s+[^\s-]|\bchpasswd\b|\busermod\b|\buseradd\b|\buserdel\b|\b(?:shutdown|reboot|halt|poweroff|systemctl|service|killall|pkill)\b|\bkill\s+-|\b(?:DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|CREATE)\b\s|-delete\b|\beval\b|\bexec\b|\bsed\s+(-i\b|--in-place\b|--inplace\b|-[a-z]*i[a-z]*\s)|\bawk\b[^;&|\n]*(-i\s+inplace\b|--inplace\b|\binplace\b))`)

// stderrDiscardRe 匹配标准错误丢弃/合并，剥掉后不影响只读判定。
var stderrDiscardRe = regexp.MustCompile(`(?i)(2\s*>\s*/dev/null|&>\s*/dev/null|2\s*>&\s*1|1\s*>&\s*2)`)

// commandSplitRe 拆复合命令：&&、||、;、换行。
var commandSplitRe = regexp.MustCompile(`(?:&&|\|\||;|\n)+`)

var pipeSplitRe = regexp.MustCompile(`\|`)

// readOnlyPrimitiveRe 单段只读原语白名单（整段锚定）。参数内不允许再含分隔符。
// echo 与 head/tail 允许零参数：裸 `echo`（打印空行）和管道末端 `| head`
// （取默认前 10 行）都是只读，过去因要求 \s+参数 而匹配失败、误入 judge。
// 危险检测仍在原文上先行拦截，这里只修白名单漏判，不放宽任何拦截。
var readOnlyPrimitiveRe = regexp.MustCompile(`(?i)^(?:cd\s+"?[^"\s;&|]+"?|echo(?:\s+[^;&|]*)?|(?:cat|head|tail|less|more|nl)(?:\s+[^;&|]*)?|grep\b[^;&|]*|egrep\b[^;&|]*|fgrep\b[^;&|]*|(?:ls|ll)\b[^;&|]*|(?:find|wc|sort|uniq|cut|tr|file|stat|du|df)\b[^;&|]*|(?:pwd|whoami|id|uname|hostname|date|uptime|env|printenv)\b[^;&|]*|(?:ps|netstat|ss|ifconfig|ip|route|arp)\b[^;&|]*|(?:test|true|false|sleep)\b[^;&|]*|sed\b[^;&|]*|awk\b[^;&|]*|base64\s+(?:-d|--decode)\b[^;&|]*|xxd\b[^;&|]*|od\b[^;&|]*|which\b[^;&|]*|getent\b[^;&|]*|python3?\s+-c\s+['"]\s*print\s*\([^;&|]*['"])\s*$`)

// maskQuotedSeparators 把单/双引号内的 shell 元字符替换成占位符，使命令分隔符
// 拆分（commandSplitRe / pipeSplitRe / readOnlyPrimitiveRe 的参数段）只看到
// 真正起分隔作用的引号外字符。
//
// 只在 isReadOnlyBash 的危险检测之后、白名单匹配之前调用：危险检测始终吃
// 未掩码原文，因此引号里的 `curl | sh` 之类仍会被 shellDangerRe 命中；掩码
// 只是修正「引号内的 | 被当成管道」这类误判，不改变安全边界。
//
// 转义规则：反斜杠在引号内外的处理遵循 shell 语义——引号内 \' \" \\ 视作
// 被转义的字面字符，不结束引号；引号外 \X 整体保留（危险检测已放行）。
// 不闭合的引号保持"进入引号"状态到行尾，其中的分隔符同样被掩码；这偏保守
// （可能放行一个语法错误的只读命令），但执行时 shell 会直接报语法错、无副作用。
func maskQuotedSeparators(cmd string) string {
	const mask = '\x00' // NUL 不会出现在合法命令里，也不是任何白名单原语的字符
	var b strings.Builder
	b.Grow(len(cmd))
	var quote byte // 0=未进入引号，否则 ' 或 "
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote == 0 {
			if c == '\'' || c == '"' {
				quote = c
				b.WriteByte(c)
				continue
			}
			// 引号外反斜杠转义下一个字节，整体保留。
			if c == '\\' && i+1 < len(cmd) {
				b.WriteByte(c)
				i++
				b.WriteByte(cmd[i])
				continue
			}
			b.WriteByte(c)
			continue
		}
		// 引号内：反斜杠转义下一个字节（写掩码占位，保持长度）。
		if c == '\\' && i+1 < len(cmd) {
			b.WriteByte(mask)
			i++
			b.WriteByte(mask)
			continue
		}
		if c == quote {
			quote = 0
			b.WriteByte(c)
			continue
		}
		// 只遮蔽真正被拆段的字符；括号等留给白名单原语（如 print(...)）匹配，
		// 其安全性已由原文上的 shellDangerRe 保证。
		switch c {
		case '|', ';', '&', '\n':
			b.WriteByte(mask)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
