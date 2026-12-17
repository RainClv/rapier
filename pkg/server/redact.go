package server

import (
	"regexp"
	"strings"
)

// 日志的写时脱敏。
//
// 目的很窄，但很重要：**凭据不应该出现在日志里**。日志会被 `docker logs` 捞走、
// 被截图贴进工单、被 SSE 送到浏览器、被写进 server_logs 表；而"能出现凭据"的
// 路径比想象中多——LLM 报错回显请求头、MCP server 把 env 打出来、自定义工具调试
// 输出、某个库把 URL 连同密码一起 log 出来。
//
// 打码放在**唯一写入点**（logSink.Write），一次覆盖终端 / 内存环 / SSE / 落库；
// 四处各改一遍必然会漏。刻意只匹配高置信度的形态，宁可漏掉一个奇怪的凭据，
// 也不要把正常的 token/哈希/路径打成 `***`——日志是排查工具，读不动就没人看。
//
// 明确不做：**被测目标的凭据不脱敏**。那些是被测系统的证据，应该进流量库/漏洞
// 证据里；这里拦的是"本平台自身的凭据意外落进日志"。

// 高置信度凭据形态。都只保留尾部 4 位：足够认出"是哪一把"，不足以还原。
var (
	reSKKey    = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`)
	reGitKey   = regexp.MustCompile(`\b(?:ghp|gho|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}`)
	reAWSKey   = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	reSlack    = regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`)
	reJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	reKVSecret = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|token|password|passwd|pwd|authorization)\b(\s*[:=]\s*)(["']?)([A-Za-z0-9\-_.+/=@]{12,})`)
	reURLPass  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:)([^/\s@]{4,})(@)`)
)

// maskSecret keeps a short leading tag (so `sk-…` still reads as an sk key)
// plus the last 4 characters (so operators can tell which key it was). Anything
// shorter than 9 characters is hidden entirely: revealing 4 of 6 characters
// does not leave a secret.
func maskSecret(v string) string {
	keep := ""
	if i := strings.IndexAny(v, "-_"); i > 0 && i <= 12 {
		keep = v[:i+1]
	}
	r := []rune(v)
	if len(r) <= 8 {
		return keep + "***"
	}
	return keep + "***" + string(r[len(r)-4:])
}

// redactHint is the cheap pre-check: most log lines contain none of these
// substrings, and skipping the regexes on them keeps the hot path allocation-free.
var redactHint = []string{
	"sk-", "eyj", "ghp_", "gho_", "ghs_", "ghr_", "github_pat", "akia", "xox",
	"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
	"access_key", "authorization", "://",
}

func redactNeeded(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	for _, h := range redactHint {
		if strings.Contains(low, h) {
			return true
		}
	}
	return false
}

// redactSecrets masks credentials in one log line. Safe on any input; returns
// the original string untouched when nothing matches.
func redactSecrets(s string) string {
	if !redactNeeded(s) {
		return s
	}
	out := s
	out = reSKKey.ReplaceAllStringFunc(out, maskSecret)
	out = reGitKey.ReplaceAllStringFunc(out, maskSecret)
	out = reAWSKey.ReplaceAllStringFunc(out, maskSecret)
	out = reSlack.ReplaceAllStringFunc(out, maskSecret)
	out = reJWT.ReplaceAllStringFunc(out, maskSecret)
	// key=value / key: value —— 保留键名，只打码值（读日志的人需要知道是哪个字段）。
	out = reKVSecret.ReplaceAllStringFunc(out, func(m string) string {
		sub := reKVSecret.FindStringSubmatch(m)
		if len(sub) < 5 {
			return m
		}
		return sub[1] + sub[2] + sub[3] + maskSecret(sub[4])
	})
	// URL 内嵌密码：scheme://user:pass@host → 只打码密码。
	out = reURLPass.ReplaceAllStringFunc(out, func(m string) string {
		sub := reURLPass.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		return sub[1] + maskSecret(sub[2]) + sub[3]
	})
	return out
}
