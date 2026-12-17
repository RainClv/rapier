package llm

import "testing"

func TestIsQuotaExhaustedSchedulerNoCapacity(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{
			name: "英文调度容量耗尽",
			msg:  "openai: status 200 流内错误: scheduler capacity exhausted for model=cyber-model-1 (scheduler_no_capacity)",
			want: true,
		},
		{
			name: "流内 error code",
			msg:  `{"error":{"message":"no capacity","code":"scheduler_no_capacity"}}`,
			want: true,
		},
		{
			name: "普通流内错误仍不算",
			msg:  "openai: status 200 流内错误: upstream overloaded",
			want: false,
		},
		{
			name: "rate limit 仍算瞬时",
			msg:  "rate limit exceeded, quota metric reset in 30s",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsQuotaExhaustedMessage(tc.msg); got != tc.want {
				t.Fatalf("IsQuotaExhaustedMessage(%q) = %v, want %v", tc.msg, got, tc.want)
			}
		})
	}
}

func TestIsRateLimitedMessage(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		want bool
	}{
		{
			name: "deveco session rate limit wrapped in 403",
			msg:  `openai-responses: status 403: {"message":"DevEco Code: New session request rate exceeded. Please retry later or set up a custom model. (HTTP 403)","type":"UserSessionLimitExceeded"}`,
			want: true,
		},
		{
			name: "deveco overloaded temporary",
			msg:  `openai-responses: status 403: {"message":"DevEco Code: Built-in model service is currently overloaded. Please retry later or set up a custom model.","type":"permission_error"}`,
			want: true,
		},
		{
			name: "generic 429 rate limit",
			msg:  "status 429: too many requests, retry later",
			want: true,
		},
		{
			name: "permanent auth error with courtesy retry-later",
			msg:  "status 401: invalid api key, please retry later",
			want: false,
		},
		{
			name: "permanent permission error with courtesy retry-later",
			msg:  "status 403: permission denied, retry later or contact admin",
			want: false,
		},
		{
			name: "bare retry later is not a rate limit",
			msg:  "upstream failed, retry later",
			want: false,
		},
		{
			name: "quota exhausted stays distinct",
			msg:  "status 402: insufficient balance",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsRateLimitedMessage(tt.msg); got != tt.want {
				t.Fatalf("IsRateLimitedMessage(%q) = %v, want %v", tt.msg, got, tt.want)
			}
		})
	}
}

func TestIsQuotaExhaustedNotMaskedByRateLimit(t *testing.T) {
	// The two vocabularies share one source; a rate-limit phrase must never
	// turn an explicit balance-exhaustion signal into a retryable blip.
	msg := "status 402: insufficient balance, rate limit retry later"
	if IsQuotaExhaustedMessage(msg) {
		t.Fatalf("quota exhaustion must stay permanent even with rate-limit phrasing")
	}
	if !IsRateLimitedMessage(msg) {
		t.Fatalf("rate-limit phrase should still be recognized independently")
	}
}
