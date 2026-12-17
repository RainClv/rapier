package llmpool

import (
	"context"
	"errors"
	"testing"
)

// DevEco/CodeBuddy wrap session-rate limiting inside an HTTP 403. It must stay
// a transient failure end to end: it may fail over to the next profile, but it
// must never open the shared circuit breaker on the first hit (which froze every
// worker for 1→5→30 minutes and produced 200ms / zero-tool-call model_errors).
func TestIsHardFailureTransient403(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "deveco session rate limit wrapped in 403",
			err:  errors.New(`openai-responses: status 403: {"error":{"message":"DevEco Code: New session request rate exceeded. Please retry later or set up a custom model. (HTTP 403)","type":"UserSessionLimitExceeded","code":"403"}}`),
			want: false,
		},
		{
			name: "deveco overloaded wrapped in 403",
			err:  errors.New(`openai-responses: status 403: {"error":{"message":"DevEco Code: Built-in model service is currently overloaded. Please retry later or set up a custom model.","type":"permission_error","code":"403"}}`),
			want: false,
		},
		{
			name: "deterministic 403 forbidden stays hard",
			err:  errors.New("openai-responses: status 403: forbidden: permission denied"),
			want: true,
		},
		{
			name: "deterministic 401 auth stays hard",
			err:  errors.New("openai-responses: status 401: invalid api key"),
			want: true,
		},
		{
			name: "402 quota exhausted stays hard",
			err:  errors.New("openai-responses: status 402: insufficient balance"),
			want: true,
		},
		{
			name: "network error is transient",
			err:  errors.New("connection reset by peer"),
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isHardFailure(tt.err); got != tt.want {
				t.Fatalf("isHardFailure(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestShouldFailoverTransient403(t *testing.T) {
	err := errors.New(`openai-responses: status 403: {"error":{"message":"DevEco Code: New session request rate exceeded. Please retry later or set up a custom model. (HTTP 403)","type":"UserSessionLimitExceeded","code":"403"}}`)
	if !shouldFailover(context.Background(), err) {
		t.Fatalf("transient 403 rate limit must still be eligible for failover")
	}
}
