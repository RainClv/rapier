package agent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// DevEco/CodeBuddy gateways wrap their session-rate limit inside an HTTP 403.
// The transport must normalize that to 429 so norma's doStream retries it,
// while leaving deterministic 403 (permission denied) and quota errors alone.
func TestQuotaAwareTransportNormalizesTransient403(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
	}{
		{
			name:       "deveco session rate limit 403 becomes 429",
			status:     http.StatusForbidden,
			body:       `{"error":{"message":"DevEco Code: New session request rate exceeded. Please retry later or set up a custom model. (HTTP 403)","type":"UserSessionLimitExceeded","code":"403"}}`,
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name:       "deveco overloaded 403 becomes 429",
			status:     http.StatusForbidden,
			body:       `{"error":{"message":"DevEco Code: Built-in model service is currently overloaded. Please retry later or set up a custom model.","type":"permission_error","code":"403"}}`,
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name:       "deterministic 403 stays 403",
			status:     http.StatusForbidden,
			body:       `{"error":{"message":"forbidden: permission denied","type":"forbidden"}}`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "429 quota exhaustion becomes 402",
			status:     http.StatusTooManyRequests,
			body:       `{"error":{"message":"insufficient_quota","type":"quota_exceeded"}}`,
			wantStatus: http.StatusPaymentRequired,
		},
		{
			name:       "429 ordinary rate limit stays 429",
			status:     http.StatusTooManyRequests,
			body:       `{"error":{"message":"rate limit exceeded","type":"rate_limit"}}`,
			wantStatus: http.StatusTooManyRequests,
		},
		{
			name:       "200 stream untouched",
			status:     http.StatusOK,
			body:       `data: {"choices":[]}`,
			wantStatus: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := quotaAwareTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return jsonResp(tt.status, tt.body), nil
			})}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://example.test", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			// The normalized body must still be readable by the SDK classifier.
			gotBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotBody) != tt.body {
				t.Fatalf("body changed: got %q, want %q", gotBody, tt.body)
			}
		})
	}
}
