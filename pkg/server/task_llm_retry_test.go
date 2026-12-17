package server

import (
	"errors"
	"testing"
)

func TestIsRetryableStreamError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "transient 403 rate limit wrapped by gateway",
			err:  errors.New(`openai-responses: status 403: {"error":{"message":"DevEco Code: New session request rate exceeded. Please retry later or set up a custom model. (HTTP 403)","type":"UserSessionLimitExceeded","code":"403"}}`),
			want: true,
		},
		{
			name: "transient 403 overloaded",
			err:  errors.New(`openai-responses: status 403: {"error":{"message":"DevEco Code: Built-in model service is currently overloaded. Please retry later or set up a custom model. (overloaded)","type":"permission_error","code":"403"}}`),
			want: true,
		},
		{
			name: "deterministic 403 forbidden",
			err:  errors.New("openai-responses: status 403: forbidden: permission denied"),
			want: false,
		},
		{
			name: "deterministic 401 auth",
			err:  errors.New("openai-responses: status 401: invalid api key"),
			want: false,
		},
		{
			name: "context too long",
			err:  errors.New("status 400: maximum context length exceeded"),
			want: false,
		},
		{
			name: "network reset",
			err:  errors.New("connection reset by peer"),
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isRetryableStreamError(tt.err); got != tt.want {
				t.Fatalf("isRetryableStreamError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
