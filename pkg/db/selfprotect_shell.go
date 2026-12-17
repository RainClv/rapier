package db

// shell 侧自保护判定（从 server/selfprotect_shell.go 下沉到 db 包）。
//
// 下沉理由（体检报告 P1-2）：server 侧闸门只在 PreToolUse 钩子里按工具名 == "Bash"
// 触发，而 job_start 的 command 参数同样经 /bin/sh -c 执行，却不在判定范围里。
// 把判定收进 db 包后，agent 侧的 startJob（所有 shell 作业的唯一收口）与 server
// 侧的钩子都能直接复用同一口径，避免两处实现漂移。
//
// 静态文本检查挡不住编码/变量拼接（`p=8091; curl 127.0.0.1:$p`），这是有意取舍：
// 它是"降低误伤概率"的第二道闸，不是沙箱。真正的边界仍应由执行环境的网络策略兜底。

import (
	"context"
	"encoding/base64"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// shellDNSResolveTimeout 是"域名 + 自身端口"场景下的解析硬超时。
// 只在端口命中自身端口时才查 DNS，所以频率低；超时也不能拖住 worker。
const shellDNSResolveTimeout = time.Second

// shellMaxDecodeLayers 限制 base64 嵌套解码层数，避免恶意多层 payload 耗尽 CPU。
const shellMaxDecodeLayers = 3

// numericHostRe 匹配命令里的「数字型 host 候选」：纯十进制整数、0x 十六进制、
// 1~4 段点分（可含八进制 0 前缀）。用于发现 127.1 / 2130706433 / 0x7f000001
// 这类非标准 IPv4 写法（体检报告 P1-3）。普通域名含字母，不会被这里命中。
var numericHostRe = regexp.MustCompile(`\b(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)(?:\.(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)){0,3}\b`)

// shellHasLocalHost 判定命令文本里是否出现「本机 host」——字面量 + 非标准 IPv4
// 归一两种口径。用于 P1-2 的第二档判定。
func shellHasLocalHost(cmd string) bool {
	for _, host := range shellLocalHosts {
		if strings.Contains(cmd, host) {
			return true
		}
	}
	for _, candidate := range numericHostRe.FindAllString(cmd, -1) {
		if isLocalHost(normalizeIPv4(candidate)) {
			return true
		}
	}
	return false
}

// shellHasLocalHostPort 判定命令是否把「本机 host」与「自身端口」写成紧邻的
// host:port 形态（含非标准 IPv4）。
func shellHasLocalHostPort(cmd string, cfg SelfProtectConfig) (string, string, bool) {
	for port := range cfg.OwnPorts {
		p := strconv.Itoa(port)
		// 标准字面量 host:port。
		for _, host := range shellLocalHosts {
			if strings.Contains(cmd, host+":"+p) {
				return host, p, true
			}
		}
		// 非标准数字 host:port：逐个匹配候选 + 端口。
		for _, candidate := range numericHostRe.FindAllString(cmd, -1) {
			if strings.Contains(cmd, candidate+":"+p) && isLocalHost(normalizeIPv4(candidate)) {
				return candidate, p, true
			}
		}
	}
	return "", "", false
}

// shellLocalHosts 是"本机"在命令行里的常见字面形态。
// W1-3 起叠加非标准 IPv4 归一；IPv6 映射形态（::ffff:7f00:1 等）与指向本机的
// 域名在下面两个扩展判定里覆盖。
var shellLocalHosts = []string{
	"127.0.0.1",
	"localhost",
	"0.0.0.0",
	"[::1]",
	"::1",
}

var (
	// shellIPv6Re 抓命令里带冒号的 IPv6 字面量（含 IPv4-mapped 写法），
	// 交给 net.ParseIP + isLocalHost 做严格判定。至少两个冒号，避免把
	// "http://" 或普通 host:port 当 IPv6。
	shellIPv6Re = regexp.MustCompile(`\[?[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*\]?`)
	// shellURLHostRe 抓 URL 形态里的 host（含可选端口），用于把"域名 + 自身端口"
	// 的域名单独拿出来做即时解析。
	shellURLHostRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(\[[0-9a-fA-F:]+\]|[^/\s"'<>]+)`)
)

// shellMappedIPv6IsLocal 判定命令里的 IPv6 字面量（尤其 ::ffff:7f00:1 这类
// IPv4-mapped 简写）是否指向本机。net.ParseIP 认这种写法，To4 还原成 IPv4
// 后 isLocalHost 就能识别——这正是最初实测穿过去的那条样本。
func shellMappedIPv6IsLocal(cmd string) bool {
	for _, token := range shellIPv6Re.FindAllString(cmd, -1) {
		raw := strings.Trim(token, "[]")
		if ip := net.ParseIP(raw); ip != nil && isLocalHost(ip.String()) {
			return true
		}
	}
	return false
}

// shellResolveFunc 是域名解析钩子，签名刻意收成"host → IP 字符串列表"，
// 让测试能注入假解析结果（沙箱 DNS 常被重写到测试网段，无法用真域名验证）。
type shellResolveFunc func(host string) []string

// defaultShellResolve 是生产用的有界解析：超时即放弃，失败按无法证明有害放行。
func defaultShellResolve(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), shellDNSResolveTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP.String())
	}
	return out
}

// shellDomainResolvesLocal 即时解析域名，命中本机/链路本地则判为真。
//
// 与静态层的"刻意不解析 DNS"不冲突：静态层只判字面量（快、无副作用）；
// 这里只在【域名恰好配了平台自身端口】时才查，用一次有界解析换掉最容易被
// 绕过的写法。解析失败/超时按无法证明有害放行，与 CheckSelfTarget 同口径。
func shellDomainResolvesLocal(host string, resolve shellResolveFunc) bool {
	host = strings.Trim(host, "[]")
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	for _, ip := range resolve(host) {
		if isLocalHost(ip) {
			return true
		}
	}
	return false
}

// shellDomainOnOwnPort 判定命令里是否出现"域名 + 平台自身端口"的组合。
// 只对 URL 形态触发：普通扫段 / 参数里的裸域名不会为此付 DNS 开销，也避免
// 把 `grep -r 8091 README.md` 这类完全无关的命令误拦。
func shellDomainOnOwnPort(cmd string, cfg SelfProtectConfig, resolve shellResolveFunc) bool {
	for _, m := range shellURLHostRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) < 2 {
			continue
		}
		authority := m[1]
		host := authority
		var port int
		if h, p, err := net.SplitHostPort(authority); err == nil {
			host, port = h, 0
			port, _ = strconv.Atoi(p)
		}
		if port <= 0 || !cfg.OwnPorts[port] {
			continue
		}
		if shellDomainResolvesLocal(host, resolve) {
			return true
		}
	}
	return false
}

// shellBase64PipelineRe 匹配 `echo/printf <payload> | base64 -d | sh/bash` 形态。
// payload 只取 base64 字母表 + 填充，避免把后面的管道命令一起吞进去。
var shellBase64PipelineRe = regexp.MustCompile(`(?i)\b(?:echo|printf)\s+['"]?([A-Za-z0-9+/]{16,}={0,2})['"]?\s*\|\s*base64\s+(-d|--decode|-D)\b[^|]*\|\s*(?:sh|bash|zsh|/bin/sh|/bin/bash)\b`)

// shellDecodeBase64Pipelines 把编码管道里的 payload 解回明文，追加到判定文本末尾。
// 只解一层（实测的绕过都是单层）；解码失败就跳过——它是降误伤的第二道闸，
// 不是沙箱，不做无限递归。
func shellDecodeBase64Pipelines(cmd string) string {
	var extra []string
	for _, m := range shellBase64PipelineRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) < 2 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err == nil && len(raw) > 0 {
			extra = append(extra, string(raw))
		}
	}
	if len(extra) == 0 {
		return cmd
	}
	return cmd + "\n" + strings.Join(extra, "\n")
}

// shellVarAssignRe 匹配 shell 变量赋值（行首/分隔符后），值支持单引号/双引号/裸串。
// 只收短值，避免把整段脚本文本当变量值吞进去。
var shellVarAssignRe = regexp.MustCompile(`(?:^|[;&|\s])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']{1,128})'|"([^"]{1,128})"|([^\s;&|'"]{1,128}))`)

// shellSimpleCommandSubRe 匹配 $(printf X) / `printf X` / $(echo X) 这类纯字面命令替换。
var shellSimpleCommandSubRe = regexp.MustCompile("(?:\\$\\(\\s*|`)(?:printf|echo)\\s+['\"]?([0-9a-fA-FxX.:]{1,64})['\"]?\\s*(?:\\)|`)")

// shellVarRefRe 匹配 $VAR 与 ${VAR}。
var shellVarRefRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})`)

// shellExpandVariables 做一轮保守的 shell 展开：先把形如 $(printf 8091) 的简单命令
// 替换求成字面值，再收集 VAR=value 赋值，把 $VAR 引用回填。返回"原文 + 展开副本"，
// 原文保留以免破坏已有判定（如 base64 载荷的大小写）。
//
// 目的只有一个：让 `p='8091'; curl http://127.0.0.1:$p/` 这类把自身端口藏在变量里的
// 写法在静态层现形。它不是 shell 解释器，不做算术/转义/间接展开，真正的边界仍是
// 执行环境的网络策略。
func shellExpandVariables(cmd string) string {
	expanded := shellSimpleCommandSubRe.ReplaceAllString(cmd, "$1")
	vars := map[string]string{}
	for _, m := range shellVarAssignRe.FindAllStringSubmatch(expanded, -1) {
		for _, g := range m[2:] {
			if g != "" {
				vars[m[1]] = g
				break
			}
		}
	}
	if len(vars) == 0 && expanded == cmd {
		return cmd
	}
	for i := 0; i < 2; i++ { // 两轮覆盖一层间接引用（a=$b; b=8091）
		next := shellVarRefRe.ReplaceAllStringFunc(expanded, func(ref string) string {
			name := strings.Trim(strings.TrimPrefix(ref, "$"), "{}")
			if v, ok := vars[name]; ok {
				return v
			}
			return ref
		})
		if next == expanded {
			break
		}
		expanded = next
	}
	if expanded == cmd {
		return cmd
	}
	return cmd + "\n" + expanded
}

// CheckShellSelfTarget 判定一条 shell 命令是否试图访问平台自身服务。
// 命中返回 Blocked=true 与可直接回给模型的理由；未命中返回零值。
func CheckShellSelfTarget(command string) SelfProtectVerdict {
	return checkShellSelfTarget(command, defaultShellResolve)
}

// checkShellSelfTarget 是注入了域名解析钩子的实现，供测试喂假解析结果。
func checkShellSelfTarget(command string, resolve shellResolveFunc) SelfProtectVerdict {
	// 编码管道先在【原始大小写】上解码——base64 载荷大小写敏感，若先
	// ToLower 会把 payload 变成另一串字节、解出乱码。解码出的明文追加
	// 到判定文本末尾，再统一小写跑下面全部静态规则。
	cmd := shellDecodeBase64Pipelines(command)
	cmd = shellExpandVariables(cmd)
	cmd = strings.ToLower(strings.TrimSpace(cmd))
	if cmd == "" {
		return SelfProtectVerdict{}
	}
	cfg := LoadSelfProtectConfig()

	// 第一档：本机 host 与自身端口紧邻（http://127.0.0.1:8091/、0x7f000001:8099 等），
	// 含非标准 IPv4 写法（P1-3）。
	if host, p, ok := shellHasLocalHostPort(cmd, cfg); ok {
		return SelfProtectVerdict{Blocked: true, Reason: shellSelfBlockReason(host, p)}
	}

	// 第二档：命令里同时出现本机 host 与自身端口（`nmap -p 8091 127.0.0.1` 这种
	// 不写成 host:port 的形态）。两半都命中才拒，避免误伤普通扫段命令。
	// IPv6 映射简写（::ffff:7f00:1）不落在字面量表里，单独归一后并入这档。
	localHost := shellHasLocalHost(cmd) || shellMappedIPv6IsLocal(cmd)
	if localHost {
		for port := range cfg.OwnPorts {
			p := strconv.Itoa(port)
			if strings.Contains(cmd, ":"+p) || strings.Contains(cmd, " "+p) || strings.Contains(cmd, "="+p) {
				return SelfProtectVerdict{Blocked: true, Reason: shellSelfBlockReason("本机地址", p)}
			}
		}
	}

	// 第三档：域名本身不是本机字面量，但即时解析后指回本机（localtest.me 等），
	// 且配的是平台自身端口。放在最后，只有真正需要时才付一次有界 DNS 开销。
	if shellDomainOnOwnPort(cmd, cfg, resolve) {
		return SelfProtectVerdict{Blocked: true, Reason: shellSelfBlockReason("解析到本机的域名", "平台自身端口")}
	}
	return SelfProtectVerdict{}
}

func shellSelfBlockReason(host, port string) string {
	return "命令试图访问平台自身服务（" + host + ":" + port + "），自噬防护永不放开。"
}
