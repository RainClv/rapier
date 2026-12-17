package db

// shell 侧行为纪律判定：后台进程逃逸 + curl 跳过校验。
//
// 与 CheckShellSelfTarget 同源（都在 shell 命令文本上做静态判定，都下发可回给模型
// 的理由），但目的不同：那个是"不许打自己"，这个是"别把证据和生命周期搞丢"。
//
// 动因（task 1827 实测）：
//  1. worker 用 `nohup python3 brute.py ... &` 起爆破，进程脱离任务生命周期——
//     意图结束、甚至服务停掉之后仍在跑。09:21 停机后实测要按 PID 手工清三层子进程
//     （bash -c → python3 brute.py → 内层 probe），且结果拿不回、不进图。
//  2. worker 对 IP 目标用 `curl -k` 绕过证书校验：recorder 为 IP 目标签发的证书
//     本身正确（openssl -CAfile 严格校验 OK，SAN 含 IP Address），本机 curl 的
//     SecureTransport 后端报 `unsupported or invalid name syntax` 才是原因；加 -k
//     后校验与证据可信度一起失效。http_request 走 Go 后端，能正常校验并留痕。
//
// 与自保护同样的取舍：静态文本检查挡不住变量拼接（`c="curl -k"; $c ...`），
// 它降低误伤概率，不是沙箱；真正的边界仍靠执行环境。

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	// shellDetachRe 匹配显式的"进程脱离父会话"手段。刻意只认这三个词，不拦裸
	// `&`——`2>&1 &`、`cmd1 && cmd2`、URL 里的 & 都会误伤，而实测逃逸都是 nohup。
	// 限定"命令位置"（行首 / 分隔符后 / sudo 后），避免 `grep -v nohup file`
	// 这类把词当参数用的命令被误拦。
	shellDetachRe = regexp.MustCompile(`(?i)(^|[;&|]\s*|\bsudo\s+|\bcommand\s+)(nohup|setsid|disown)\b`)
	// shellCurlInsecureRe 限定在单条 curl 命令段内找"跳过校验/绕过代理"开关：-k 在
	// sort -k / awk 等命令里是别的意思，不做 curl 限定的全局匹配会大面积误伤；
	// 段内也不跨 ; & |，避免把管道下游的参数算进 curl。
	shellCurlInsecureRe = regexp.MustCompile(`(?i)(^|[;&|]\s*|\bsudo\s+)curl\b[^;&|\n]*?(\s-k\b|\s--insecure\b|\s--no-proxy\b|\s--noproxy\b)`)
	// shellNoProxyRe 匹配通过环境变量（含 export 与命令内联赋值）清空/放宽 no_proxy，
	// 让 curl 等工具绕开记录代理直连——这会让流量不进流量库、证据链断裂，
	// 同样也是自保护出口守卫的绕过手段。限定赋值位置，避免 grep no_proxy 误伤。
	shellNoProxyRe = regexp.MustCompile(`(?i)(^|[;&|\s]|\bsudo\s+)(?:export\s+)?no_proxy\s*=`)
)

// CheckShellHygiene 判定一条 shell 命令是否用了会丢证据/丢生命周期的写法。
// 命中返回 Blocked=true 与可直接回给模型的理由；未命中返回零值。
func CheckShellHygiene(command string) SelfProtectVerdict {
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return SelfProtectVerdict{}
	}
	if m := shellDetachRe.FindString(cmd); m != "" {
		return SelfProtectVerdict{Blocked: true, Reason: shellDetachReason(m)}
	}
	if shellCurlInsecureRe.MatchString(cmd) {
		return SelfProtectVerdict{Blocked: true, Reason: shellCurlInsecureReasonWithExample(cmd)}
	}
	if shellNoProxyRe.MatchString(cmd) {
		return SelfProtectVerdict{Blocked: true, Reason: shellNoProxyReasonWithExample(cmd)}
	}
	return SelfProtectVerdict{}
}

func shellDetachReason(word string) string {
	return "命令用 " + strings.ToLower(word) + " 让进程脱离任务生命周期（意图结束后仍在跑、结果取不回，停机后还要人工清理）。" +
		"长任务/后台/并发一律改用 job_start：作业跨意图存活，用 job_status / job_output 取结果。"
}

const shellCurlInsecureReason = "curl 跳过证书校验或绕过代理（-k / --insecure / --noproxy）会让流量不进流量库、证据不可信。" +
	"访问目标请改用 http_request（Go 后端能校验 recorder 为 IP 目标签发的证书）；确需 curl 时去掉这些开关——环境已预置代理与 CA，" +
	"若仍报证书问题那是客户端 TLS 后端的限制，换 http_request 即可，不要靠跳过校验继续。"

// shellCurlURLRe 从 curl 命令里提取第一个 http(s) URL（去掉引号），用于生成可直接复制的
// http_request 调用示例。纯文案拦截在真实任务里被反复触犯（模型仍用 curl -k），
// 给出具体调用示例比"请换通道"更能让模型一次改对。
var shellCurlURLRe = regexp.MustCompile(`(?i)https?://[^\s"'\x60]+`)

func shellCurlInsecureReasonWithExample(command string) string {
	reason := shellCurlInsecureReason
	if m := shellCurlURLRe.FindString(command); m != "" {
		url := strings.TrimRight(m, `,;)`)
		reason += fmt.Sprintf("\n可直接改用：http_request(url=%q)。本机靶场若已在任务 allow 规则里授权，http_request 会正常放行；这次调用未执行。", url)
	}
	return reason
}

const shellNoProxyReason = "命令设置 no_proxy 让流量绕过记录代理：流量不进流量库、证据不可信，也会绕开出口自保护守卫。" +
	"请去掉 no_proxy 赋值——环境已预置代理与 CA，确需访问本机服务应通过 http_request 或任务内工具，不要用 shell 直连。"

func shellNoProxyReasonWithExample(command string) string {
	reason := shellNoProxyReason
	if m := shellCurlURLRe.FindString(command); m != "" {
		url := strings.TrimRight(m, `,;)`)
		reason += fmt.Sprintf("\n可直接改用：http_request(url=%q)。本机靶场若已在任务 allow 规则里授权，http_request 会正常放行；这次调用未执行。", url)
	}
	return reason
}
