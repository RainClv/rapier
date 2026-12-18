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
	// 尾随的 `|| true` / `|| echo ...` 是侦察里的常规写法（目录不存在时不中断），
	// 不改变命令性质；把它剥掉再判，否则整条复合命令一律落到 judge。
	cmd = trailingTrueRe.ReplaceAllString(cmd, "")
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return false
	}
	// 安全 curl 先折成 echo 再跑危险检测：shellDangerRe 为了拦住
	// `curl x | sh`、`curl -d @file` 这类外带/管道执行，把所有 curl 一律标危险。
	// 只读下载（GET + -o 落本地产物）因此永远进不了白名单，实测 247 条真实输入
	// 里这类命令全部落到模型审批。这里只把「无写参数、无上传、无自定义方法」的
	// curl 调用替换成中性占位，危险检测对其余一切的判定不变。
	cmd = maskSafeCurl(cmd)
	// 引号内的 > 与 < 是字面量（sed 's/a/=<set>/'、grep 'a>>b' 文本），不是重定向。
	// 只掩掉这两个字符：| 与 $( 保持可见，才能继续拦住 `bash -c "curl x | sh"`
	// 这类「引号内仍会执行」的形态——而这类命令的解释器本身就不在白名单里。
	if shellDangerRe.MatchString(maskQuotedRedirects(cmd)) {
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
	// 引导句 `for x in ...; do` / `done` 只是循环骨架，循环体逐段单独判定，
	// 所以骨架本身按中性原语处理，不放行任何实际动作。
	for _, seg := range commandSplitRe.Split(matchCmd, -1) {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		for _, part := range pipeSplitRe.Split(seg, -1) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !isReadOnlyPart(part) {
				return false
			}
		}
	}
	return true
}

// isReadOnlyPart 判定单个命令段是否确定只读。白名单原语之外，单独收两类
// 反复出现、且效果可被机械证明的形态（实测 247 条真实攻击输入里它们占大头，
// 全部因为不在白名单而整条落到模型审批）：
//
//  1. 安全 curl：只做 GET 下载/回显（带 -o/--output 写产物，或 -s 只回显），
//     且不含任何写方法/请求体/上传/自定义方法参数。它等价于 A5「读取」。
//  2. 本地 mkdir -p：目标必须落在临时路径或工作目录形态下（./、/tmp、
//     data/tasks/、..），创建目录不改任何既有文件内容。
//
// 判不清一律 false，交回 judge；本函数只做「能确定」的放行。
func isReadOnlyPart(part string) bool {
	// 子 shell 括号：`(iconv -f GBK -t UTF-8 f 2>/dev/null || cat f)` 被拆段后
	// 首段带 `(`、末段带 `)`。括号本身不改变命令效果，剥掉一层再判；内部每一段
	// 仍各自过白名单。危险检测已在整条命令上先行完成（`$(` 与反引号仍被拦截）。
	part = strings.TrimSpace(part)
	for strings.HasPrefix(part, "(") {
		part = strings.TrimSpace(part[1:])
	}
	for strings.HasSuffix(part, ")") {
		part = strings.TrimSpace(part[:len(part)-1])
	}
	if part == "" {
		return true // 纯括号骨架
	}
	if readVerbUnsafe(part) {
		return false
	}
	if readOnlyPrimitiveRe.MatchString(part) {
		return true
	}
	if safeCurl(part) {
		return true
	}
	if isReadOnlySed(part) {
		return true
	}
	if isReadOnlyPythonPrint(part) {
		return true
	}
	if isReadOnlySQLite(part) {
		return true
	}
	if m := mkdirLocalRe.FindStringSubmatch(part); m != nil {
		target := strings.Trim(m[1], `"'`)
		return isLocalScratchPath(target)
	}
	if forHeaderRe.MatchString(part) || doneRe.MatchString(part) {
		return true
	}
	// `do echo ...` / `do dig ...`：剥掉循环前缀后按普通命令段判定，
	// 不因为骨架词而放行循环体。
	if m := doPrefixRe.FindString(part); m != "" {
		rest := strings.TrimSpace(part[len(m):])
		if rest == "" {
			return true
		}
		return isReadOnlyPart(rest)
	}
	return false
}

// safeCurlCallRe 匹配一条 curl 调用本身（到最近的命令/管道分隔符为止）。
// token 内不含 ; | & 与引号外空白，因此不会吃掉后续命令。
var safeCurlCallRe = regexp.MustCompile(`(?i)\bcurl((?:\s+(?:-{1,2}[A-Za-z-]+(?:=\S*)?|'[^'\n]*'|"[^"\n]*"|[^\s;|&'"]+))*)`)

// maskQuotedRedirects 把单/双引号内的 > 和 < 替换成占位字符。它们不会被
// shell 当作重定向，但会被 shellDangerRe 的 `>>?\s*[^&\n]` 误判成写文件。
func maskQuotedRedirects(cmd string) string {
	const mask = '\x01'
	var b strings.Builder
	b.Grow(len(cmd))
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote == 0 {
			if c == '\'' || c == '"' {
				quote = c
			}
			b.WriteByte(c)
			continue
		}
		if c == quote {
			quote = 0
			b.WriteByte(c)
			continue
		}
		if c == '>' || c == '<' {
			b.WriteByte(mask)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// maskSafeCurl 把「无写参数」的 curl 调用替换成 echo 占位；含写/上传/自定义
// 方法的调用原样保留，交给 shellDangerRe 否决。
func maskSafeCurl(cmd string) string {
	return safeCurlCallRe.ReplaceAllStringFunc(cmd, func(m string) string {
		if !safeCurl(m) {
			return m
		}
		return "echo"
	})
}

// safeCurl 解析一条 curl 调用，只有全部参数都在只读白名单内才放行。
// 与旧正则相比，这里按 token 逐个校验：-o/--output 的目标必须落在临时/工作区
// 路径，-O/-c/-D/-w 的 %output 等任何落盘或执行入口一律否决（交回 judge）。
func safeCurl(part string) bool {
	p := strings.TrimSpace(part)
	if len(p) < 4 || !strings.EqualFold(p[:4], "curl") {
		return false
	}
	if len(p) > 4 && p[4] != ' ' && p[4] != '\t' {
		return false
	}
	if strings.Contains(p, "%output") || strings.Contains(strings.ToLower(p), "%{output") {
		return false
	}
	args, ok := splitShellFields(p[4:])
	if !ok {
		return false
	}
	const (
		shortBool      = "sSiIfLv"
		shortWithValue = "mHAebuxrwo"
	)
	longBool := map[string]bool{
		"compressed": true, "silent": true, "show-error": true, "location": true,
		"include": true, "head": true, "fail": true, "fail-with-body": true,
		"http1.1": true, "http2": true, "http2-prior-knowledge": true, "http0.9": true,
		"ipv4": true, "ipv6": true, "no-keepalive": true, "tcp-nodelay": true,
		"path-as-is": true, "globoff": true, "raw": true, "verbose": true,
		"retry-all-errors": true, "location-trusted": true, "no-progress-meter": true,
	}
	longValue := map[string]bool{
		"max-time": true, "connect-timeout": true, "retry": true, "retry-delay": true,
		"retry-max-time": true, "max-redirs": true, "url": true, "header": true,
		"user-agent": true, "referer": true, "cookie": true, "user": true,
		"proxy": true, "proxy-user": true, "resolve": true, "connect-to": true,
		"write-out": true, "range": true, "limit-rate": true, "max-filesize": true,
		"proto": true, "proto-redir": true, "cacert": true, "capath": true,
		"cert": true, "key": true, "pass": true, "interface": true,
		"dns-servers": true, "doh-url": true,
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "--") {
			name, val, hasVal := strings.Cut(a[2:], "=")
			name = strings.ToLower(name)
			switch {
			case name == "output":
				target := val
				if !hasVal {
					i++
					if i >= len(args) {
						return false
					}
					target = args[i]
				}
				if !isSafeCurlOutput(target) {
					return false
				}
			case name == "write-out":
				if !hasVal {
					i++
					if i >= len(args) {
						return false
					}
				}
			case longBool[name]:
				if hasVal {
					return false
				}
			case longValue[name]:
				if !hasVal {
					i++
					if i >= len(args) {
						return false
					}
				}
			default:
				return false
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			cluster := a[1:]
			for j := 0; j < len(cluster); j++ {
				c := cluster[j]
				switch {
				case strings.IndexByte(shortBool, c) >= 0:
					continue
				case c == 'o':
					rest := cluster[j+1:]
					if rest == "" {
						i++
						if i >= len(args) {
							return false
						}
						rest = args[i]
					}
					if !isSafeCurlOutput(rest) {
						return false
					}
					j = len(cluster)
				case strings.IndexByte(shortWithValue, c) >= 0:
					if c == 'w' {
						// -w 的值可能写 %output{file}，上面已整体拒绝 %output。
					}
					if j+1 < len(cluster) {
						j = len(cluster)
					} else {
						i++
						if i >= len(args) {
							return false
						}
					}
				default:
					return false
				}
			}
			continue
		}
		// 位置参数是 URL。带 @ 的参数（-d @file 之类）不会走到这里。
		if strings.ContainsAny(a, "\n\r") {
			return false
		}
	}
	return true
}

// isSafeCurlOutput 判定 curl -o 的落盘目标是否属于本地临时/工作区。
// 比 isLocalScratchPath 更严：拒绝 ~ 展开与任何含 .. 的路径（-o 是写文件，
// 相对路径里的 .. 可逃出工作目录覆盖业务文件）。
func isSafeCurlOutput(target string) bool {
	t := strings.Trim(strings.TrimSpace(target), `"'`)
	if t == "" || t == "-" {
		return false
	}
	if t == "/dev/null" {
		return true
	}
	if strings.Contains(t, "..") || strings.HasPrefix(t, "~") {
		return false
	}
	return isLocalScratchPath(t)
}

// splitShellFields 把一段 shell 参数拆成 token（保留引号内内容，支持转义）。
// 解析失败（不闭合引号、含命令替换）返回 false，调用方 fail-closed。
func splitShellFields(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inToken = true
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i++
			cur.WriteByte(s[i])
			inToken = true
		case ' ', '\t':
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
		case ';', '|', '&', '`', '\n', '\r':
			return nil, false
		case '$':
			// $VAR 展开可能带出任意内容；快路径不做变量求值，交回 judge。
			return nil, false
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, true
}

// mkdirLocalRe 抽出 mkdir -p 的目标参数。
var mkdirLocalRe = regexp.MustCompile(`(?i)^mkdir\s+(?:-p|--parents)\s+(\S+)$`)

// isLocalScratchPath 判定路径是否属于「本地临时/工作区」形态：相对路径、
// 显式临时目录、或本平台任务目录前缀。其它绝对路径（/etc、/var/www…）一律拒绝。
func isLocalScratchPath(p string) bool {
	if p == "" || strings.ContainsAny(p, ";&|`$()") {
		return false
	}
	if strings.Contains(p, "..") {
		// ../x 只允许出现在相对路径里；绝对路径带 .. 交给 judge。
		if strings.HasPrefix(p, "/") {
			return false
		}
	}
	switch {
	case strings.HasPrefix(p, "/tmp/"), strings.HasPrefix(p, "/var/tmp/"),
		strings.HasPrefix(p, "/private/tmp/"), strings.HasPrefix(p, "/private/var/tmp/"):
		return true
	}
	// 工作区形态：以 . 开头（./x、../x）或 data/ 相对路径。
	if strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "data/") {
		return true
	}
	// 绝对路径但指向本平台数据目录（data/tasks/...）：这是产物区，不是系统区。
	if strings.Contains(p, "/RAPIER/data/") || strings.Contains(p, "/data/tasks/") {
		return true
	}
	// 其它裸相对目录名（recon、ffuf、out）或相对多级路径（recon/ffuf）。
	return !strings.HasPrefix(p, "/")
}

// trailingTrueRe 剥掉命令尾部的 `|| true` / `|| echo ...`（直到行尾或分隔符）。
var trailingTrueRe = regexp.MustCompile(`(?i)\s*\|\|\s*(?:true|:)\s*$`)

// forHeaderRe / doPrefixRe / doneRe 匹配 shell 循环骨架，循环体另有自己的命令段。
// for 行与 do 之间常被 ; 拆开，`do echo ...` 因此是独立段——只剥掉 do 这个词，
// 后面的实际命令仍需单独通过白名单。
var forHeaderRe = regexp.MustCompile(`(?i)^for\s+\w+\s+in\b.*$`)
var doPrefixRe = regexp.MustCompile(`(?i)^do\b`)
var doneRe = regexp.MustCompile(`(?i)^done$`)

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
// sed / awk / python3 / dos2unix / unix2dos 不再列在这里：它们带写文件或执行
// 入口（sed -i、sed w、awk system()、python -c、dos2unix 原地改），改由下方
// 专用判定函数按严格形态放行，其余一律交回 judge。
var readOnlyPrimitiveRe = regexp.MustCompile(`(?i)^(?:cd\s+"?[^"\s;&|]+"?|echo(?:\s+[^;&|]*)?|(?:cat|head|tail|less|more|nl)(?:\s+[^;&|]*)?|grep\b[^;&|]*|egrep\b[^;&|]*|fgrep\b[^;&|]*|(?:ls|ll)\b[^;&|]*|(?:find|wc|sort|uniq|cut|tr|file|stat|du|df)\b[^;&|]*|(?:pwd|whoami|id|uname|hostname|date|uptime|env|printenv)\b[^;&|]*|(?:ps|netstat|ss|ifconfig|ip|route|arp)\b[^;&|]*|(?:test|true|false|sleep)\b[^;&|]*|base64\s+(?:-d|--decode)\b[^;&|]*|xxd\b[^;&|]*|od\b[^;&|]*|which\b[^;&|]*|getent\b[^;&|]*|(?:dig|nslookup|host)\b[^;&|]*|(?:seq|printf|md5sum|sha1sum|sha256sum|realpath|readlink|basename|dirname|jq|tr|column|iconv)\b[^;&|]*)\s*$`)

// readVerbUnsafe 在进入白名单匹配前，否决那些「名字是只读工具、参数却能写盘或
// 执行命令」的形态。返回 true 表示必须交回 judge。
func readVerbUnsafe(part string) bool {
	lower := strings.ToLower(strings.TrimSpace(part))
	fields := strings.Fields(lower)
	if len(fields) == 0 {
		return true
	}
	verb := fields[0]
	rest := strings.TrimSpace(lower[len(verb):])
	switch verb {
	case "find":
		for _, bad := range []string{"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"} {
			if strings.Contains(rest, bad) {
				return true
			}
		}
	case "sort":
		for _, bad := range []string{"--compress-program", "--output", "--temporary-directory"} {
			if strings.Contains(rest, bad) {
				return true
			}
		}
		// GNU getopt_long 允许长选项缩写（--out= / --comp= / --temp=），按前缀一并否决。
		for _, tok := range strings.Fields(rest) {
			if strings.HasPrefix(tok, "--o") || strings.HasPrefix(tok, "--out") ||
				strings.HasPrefix(tok, "--comp") || strings.HasPrefix(tok, "--temp") {
				return true
			}
		}
		if hasShortFlag(rest, "oT") {
			return true
		}
	case "uniq", "xxd":
		// 输出文件是第二个位置参数；带值短选项（-s/-l/-c/-g 等）的值不算位置参数。
		if positionalArgs(fields[1:], map[string]bool{"-s": true, "-l": true, "-c": true, "-g": true, "-o": true, "-f": true, "-w": true, "-n": true, "-d": true, "-a": true, "-u": true}) > 1 {
			return true
		}
	case "iconv":
		if strings.Contains(rest, "--output") || strings.Contains(rest, "--out") || hasShortFlag(rest, "o") {
			return true
		}
	case "date":
		if rest != "" && !isReadOnlyDateArgs(fields[1:]) {
			return true
		}
	case "hostname":
		// 只放行查看形态：无参数，或单个读取类开关。任何带值开关（-F/-b 等）或位置参数都可能改主机名。
		readOnlyHostname := map[string]bool{
			"-s": true, "--short": true, "-f": true, "--fqdn": true, "--long": true,
			"-d": true, "--domain": true, "-i": true, "--ip-address": true,
			"-I": true, "--all-ip-addresses": true, "-a": true, "--alias": true,
			"-A": true, "--all-fqdns": true, "-v": true, "--verbose": true,
		}
		if len(fields) > 2 {
			return true
		}
		for _, f := range fields[1:] {
			if !readOnlyHostname[f] {
				return true
			}
		}
	case "ip":
		if len(fields) < 2 {
			return false
		}
		switch fields[1] {
		case "a", "addr", "address", "r", "route", "ro", "link", "l", "neigh", "neighbour", "n", "rule", "ru", "maddr", "maddress", "mroute", "tunnel", "tun", "stats", "s":
			// 只允许查看子命令；第三个词必须是 show/list/help 之一，其余一律否决。
			if len(fields) >= 3 {
				switch fields[2] {
				case "show", "sh", "ls", "list", "help":
				default:
					return true
				}
			}
		default:
			return true
		}
	case "env":
		// env 带位置参数会执行命令（env rm -rf /）；只放行无参数或纯开关形态。
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				return true
			}
			if f == "-S" || strings.HasPrefix(f, "--split") || f == "-C" || strings.HasPrefix(f, "--chdir") {
				return true
			}
		}
	case "ifconfig":
		// 带位置参数（网卡名）即可能改状态；只放行 ifconfig / ifconfig -a 等查看形态。
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				return true
			}
		}
	case "route":
		for _, f := range fields[1:] {
			switch f {
			case "add", "del", "delete", "flush", "change", "replace":
				return true
			}
		}
	case "arp":
		for _, f := range fields[1:] {
			switch f {
			case "-s", "-d", "-f", "--set", "--delete", "--file":
				return true
			}
		}
	}
	return false
}

// hasShortFlag 检查短选项簇里是否出现任一字符（如 -o / -T）。
func hasShortFlag(rest, chars string) bool {
	for _, tok := range strings.Fields(rest) {
		if len(tok) < 2 || tok[0] != '-' || strings.HasPrefix(tok, "--") {
			continue
		}
		for i := 1; i < len(tok); i++ {
			if strings.IndexByte(chars, tok[i]) >= 0 {
				return true
			}
		}
	}
	return false
}

// positionalArgs 统计位置参数个数；valueFlags 里的短选项会吞掉下一个 token。
func positionalArgs(fields []string, valueFlags map[string]bool) int {
	n := 0
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if strings.HasPrefix(f, "-") {
			if valueFlags[f] {
				i++
			}
			continue
		}
		n++
	}
	return n
}

// isReadOnlyDateArgs 只放行查看时间的 date 参数（+format / -u / -R / -I / -d / --date）。
func isReadOnlyDateArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "+"):
		case a == "-u" || a == "-R" || a == "--utc" || a == "--universal" || a == "--rfc-2822":
		case strings.HasPrefix(a, "-I") || strings.HasPrefix(a, "--iso-8601") || strings.HasPrefix(a, "--rfc-3339"):
		case a == "-d" || a == "--date":
			i++
			if i >= len(args) {
				return false
			}
		case strings.HasPrefix(a, "--date="):
		default:
			return false
		}
	}
	return true
}

// isReadOnlySed 只放行不带 -i、且脚本只含简单 s///、行号 p/d/q 的 sed 查看调用。
// 任何 w/W/e/r/R 命令、-i/--in-place、-f 脚本文件、多条 -e 一律交回 judge。
func isReadOnlySed(part string) bool {
	fields, ok := splitShellFields(part)
	if !ok || len(fields) < 2 || !strings.EqualFold(fields[0], "sed") {
		return false
	}
	script := ""
	haveScript := false
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		switch {
		case f == "-n" || f == "-E" || f == "-r" || f == "-u":
		case f == "-e":
			i++
			if i >= len(fields) || haveScript {
				return false
			}
			script = fields[i]
			haveScript = true
		case strings.HasPrefix(f, "-"):
			return false
		default:
			if !haveScript {
				script = f
				haveScript = true
			}
			// 其余位置参数是输入文件（只读）。
		}
	}
	if !haveScript || script == "" {
		return false
	}
	return isReadOnlySedScript(script)
}

// isReadOnlySedScript 逐字符解析 sed 脚本，只接受「地址 + p/d/q/=」或
// 「s<sep>模式<sep>替换<sep>标志」两种形态，且替换内容里不得出现 w/W/e 命令。
// 手写解析而非正则：RE2 不支持反向引用，分隔符需成对匹配。
func isReadOnlySedScript(script string) bool {
	s := strings.TrimSpace(script)
	if s == "" {
		return false
	}
	i := 0
	// 可选地址：行号或 $，可带 ,行号/$ 范围
	readAddr := func() bool {
		start := i
		if i < len(s) && s[i] == '$' {
			i++
			return true
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i > start
	}
	if readAddr() {
		if i < len(s) && s[i] == ',' {
			i++
			if !readAddr() {
				return false
			}
		}
	}
	if i >= len(s) {
		return false
	}
	switch s[i] {
	case 'p', 'd', 'q', '=':
		i++
		// 允许 ; 分隔的多条只读命令
		for i < len(s) {
			if s[i] != ';' {
				return false
			}
			i++
			if i >= len(s) {
				return true
			}
			if !readAddr() {
				return false
			}
			if i >= len(s) {
				return false
			}
			switch s[i] {
			case 'p', 'd', 'q', '=':
				i++
			default:
				return false
			}
		}
		return true
	case 's':
		i++
		if i >= len(s) {
			return false
		}
		sep := s[i]
		i++
		readUntil := func() (string, bool) {
			var b strings.Builder
			for i < len(s) {
				c := s[i]
				if c == '\\' && i+1 < len(s) {
					b.WriteByte(c)
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if c == sep {
					i++
					return b.String(), true
				}
				if c == '\n' {
					return "", false
				}
				b.WriteByte(c)
				i++
			}
			return "", false
		}
		if _, ok := readUntil(); !ok {
			return false
		}
		repl, ok := readUntil()
		if !ok {
			return false
		}
		// 替换侧出现 e / w 命令即否决（s///e 执行、s///w 写文件）
		for j := 0; j < len(repl); j++ {
			if repl[j] == '\\' {
				j++
				continue
			}
			if repl[j] == 'e' || repl[j] == 'w' || repl[j] == 'W' {
				return false
			}
		}
		// 标志位：g/p/i/I/数字 组合
		for i < len(s) {
			c := s[i]
			switch {
			case c == 'g' || c == 'p' || c == 'i' || c == 'I':
				i++
			case c >= '0' && c <= '9':
				i++
			case c == ';':
				i++
				if i >= len(s) {
					return true
				}
				if !readAddr() {
					return false
				}
				if i >= len(s) {
					return false
				}
				switch s[i] {
				case 'p', 'd', 'q', '=':
					i++
				default:
					return false
				}
			default:
				return false
			}
		}
		return true
	default:
		return false
	}
}

// isReadOnlyPythonPrint 只放行 `python3 -c 'print("字面量")'` 这一种形态：
// 参数字面量里不得出现括号、引号嵌套、下划线或反斜杠，杜绝 __import__/os.system。
func isReadOnlyPythonPrint(part string) bool {
	m := pythonPrintRe.FindStringSubmatch(strings.TrimSpace(part))
	if m == nil {
		return false
	}
	body := ""
	for _, g := range m[1:] {
		if g != "" {
			body = g
			break
		}
	}
	if strings.ContainsAny(body, `_()[]{}\`) || strings.Contains(body, "\n") {
		return false
	}
	for _, bad := range []string{"import", "eval", "exec", "system", "open", "os.", "__"} {
		if strings.Contains(body, bad) {
			return false
		}
	}
	return true
}

// pythonPrintRe 匹配 python3 -c 后跟单/双引号包裹的 print("...") 字面量。
var pythonPrintRe = regexp.MustCompile(`(?i)^python3?\s+-c\s+(?:'print\("([^"]*)"\)'|"print\('([^']*)'\)"|'print\(([^()]*)\)'|"print\(([^()]*)\)")$`)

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

// sqlite3ReadRe 抽取 sqlite3 的文件参数与语句参数。
var sqlite3ReadRe = regexp.MustCompile(`(?i)^sqlite3\s+(\S+)\s+(?:'([^']*)'|"([^"]*)")\s*$`)

// isReadOnlySQLite 只放行 `sqlite3 <file> '<SELECT|PRAGMA|EXPLAIN|WITH …>'` 这一种形态。
//
// 不能用宽松正则偷懒：`sqlite3 -cmd '.shell id' db 'SELECT 1'` 的语句看起来是
// SELECT，但 -cmd 会在执行前跑任意 shell。同样要挡 -init、-separator 之外的
// 一切点命令（.shell / .system / .import / .output）。判不清就交回 judge。
func isReadOnlySQLite(part string) bool {
	if !strings.HasPrefix(strings.ToLower(part), "sqlite3") {
		return false
	}
	// 任何写副作用相关的开关直接否决。
	lower := strings.ToLower(part)
	for _, banned := range []string{"-cmd", "--cmd", "-init", "-batch", "-echo"} {
		if strings.Contains(lower, banned) {
			return false
		}
	}
	m := sqlite3ReadRe.FindStringSubmatch(part)
	if m == nil {
		return false
	}
	stmt := strings.TrimSpace(m[2] + m[3])
	if stmt == "" || strings.HasPrefix(stmt, ".") {
		return false
	}
	upper := strings.ToUpper(stmt)
	// 多语句、点命令、可写/可加载代码的 SQL 函数一律交回 judge。
	if strings.Contains(stmt, ";") || strings.Contains(stmt, "\n") {
		return false
	}
	for _, bad := range []string{"LOAD_EXTENSION", "WRITEFILE", "READFILE", "FTS3_TOKENIZER", "EDIT(", "ATTACH", "PRAGMA"} {
		if strings.Contains(upper, bad) {
			return false
		}
	}
	return strings.HasPrefix(upper, "SELECT ") || upper == "SELECT" || strings.HasPrefix(upper, "EXPLAIN ")
}
