package llm

import (
	"regexp"
	"strings"
)

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
//
// 判据原先只存在于 agent 包，结果只被「任务 LLM 链」那条路径使用；而全局池的
// 故障转移（llmpool）另写了一套按 HTTP 状态码的判定，把网关塞进 HTTP 200 流内
// 的欠费错误当成"成功"，导致欠费账号永远不会被摘出轮询链。两套判据各自演化是
// 那次事故的根因，所以这里把唯一一份词表下沉到 provider 层，两条路径共用。
func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"余额不足", "额度不足", "额度已用尽", "欠费",
		// 国内网关把欠费写成「积分不足，请兑换后使用」（如 ai.nccsec.cn）。
		// 不含这几条时，这类明确的欠费信号会被当成普通失败，任务链不切换、
		// 也不熔断，只能靠 worker 反复重试把额度空烧到 timeout。
		"积分不足", "积分已用尽", "积分用尽", "请兑换",
		// 网关调度容量耗尽（HTTP 200 + 流内 scheduler_no_capacity /
		// "scheduler capacity exhausted"）：该 profile 的上游此刻没有可用后端，
		// 判硬失败 → 熔断一段时间，避免每轮都选中它、降级再撞同一堵墙。
		"scheduler_no_capacity", "scheduler capacity exhausted",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// IsRateLimitedMessage reports a transient, retryable rate/session limit — as
// opposed to exhausted billing quota. Some gateways wrap a rate limit in HTTP
// 403 with type "permission_error" and text like "session request rate exceeded,
// please retry later"; the status alone must not trip a permanent circuit break.
// The vocabulary is the same transientQuotaLimit used to protect quota rotation,
// so "quota exhausted" and "rate limited" can never disagree about one message.
func IsRateLimitedMessage(message string) bool {
	return transientQuotaLimit.MatchString(strings.ToLower(message)) ||
		rateLimitRetryPhrase.MatchString(message)
}

var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

// "rate exceeded ... retry later" / "overloaded ... retry later": DevEco /
// CodeBuddy gateways phrase session-rate limiting and service overload this
// way while returning 403. "retry later" alone is NOT sufficient — permanent
// errors ("invalid api key, please retry later") use the same courtesy phrase.
// It only disambiguates a transient signal that must appear before it.
var rateLimitRetryPhrase = regexp.MustCompile(`(?i)(?:rate\s+(?:exceeded|limit)|overloaded|too\s+many\s+requests)[^\n]{0,80}retry\s+later`)
