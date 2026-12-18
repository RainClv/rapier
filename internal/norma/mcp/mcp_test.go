package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer answers JSON-RPC requests from a canned response queue. A response
// is emitted only AFTER the matching request arrives: the real server behaves
// that way, and a fake that replies eagerly would race the client's request
// write (the response would be dropped before the pending map had the id).
type fakeServer struct {
	mu        sync.Mutex
	requests  []map[string]any
	responses []string
	pending   chan string
}

func newFakeServer(responses ...string) *fakeServer {
	return &fakeServer{responses: responses, pending: make(chan string, 8)}
}

func (f *fakeServer) Read(p []byte) (int, error) {
	line, ok := <-f.pending
	if !ok {
		return 0, io.EOF
	}
	return copy(p, []byte(line+"\n")), nil
}

func (f *fakeServer) Write(p []byte) (int, error) {
	var req map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(p))), &req); err != nil {
		return len(p), nil
	}
	f.mu.Lock()
	f.requests = append(f.requests, req)
	var next string
	if len(f.responses) > 0 {
		next = f.responses[0]
		f.responses = f.responses[1:]
	}
	f.mu.Unlock()
	if next != "" {
		f.pending <- next
	}
	return len(p), nil
}

func (f *fakeServer) Close() error { return nil }

func (f *fakeServer) recorded() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.requests...)
}

func TestInitializeNegotiatesNewestProtocol(t *testing.T) {
	srv := newFakeServer(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true}}}}`)
	cl, err := newClientWithConn(context.Background(), "browser", srv, srv, srv)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	_ = cl.Close()
	reqs := srv.recorded()
	if len(reqs) == 0 {
		t.Fatal("no initialize request recorded")
	}
	params, _ := reqs[0]["params"].(map[string]any)
	if params["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion=%v, want 2025-06-18", params["protocolVersion"])
	}
}

func TestInitializeFallsBackToOlderProtocol(t *testing.T) {
	srv := newFakeServer(
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unsupported protocol version: 2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}`,
	)
	cl, err := newClientWithConn(context.Background(), "legacy", srv, srv, srv)
	if err != nil {
		t.Fatalf("initialize should fall back: %v", err)
	}
	_ = cl.Close()
	reqs := srv.recorded()
	if len(reqs) < 2 {
		t.Fatalf("expected 2 initialize attempts, got %d", len(reqs))
	}
	second, _ := reqs[1]["params"].(map[string]any)
	if second["protocolVersion"] != "2024-11-05" {
		t.Fatalf("fallback protocolVersion=%v, want 2024-11-05", second["protocolVersion"])
	}
}

func TestInitializeDoesNotRetryUnrelatedErrors(t *testing.T) {
	srv := newFakeServer(`{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"internal error"}}`)
	_, err := newClientWithConn(context.Background(), "broken", srv, srv, srv)
	if err == nil {
		t.Fatal("expected initialize error")
	}
	if got := len(srv.recorded()); got != 1 {
		t.Fatalf("unrelated error must not be retried, requests=%d", got)
	}
}

func TestInitializeTimeoutIsNotRetried(t *testing.T) {
	srv := newFakeServer()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := newClientWithConn(ctx, "silent", srv, srv, srv)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if got := len(srv.recorded()); got != 1 {
		t.Fatalf("timeout must not be retried, requests=%d", got)
	}
}

func TestIsProtocolVersionError(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"mcp rpc error -32602: unsupported protocol version: 2025-06-18", true},
		{"unsupported protocolVersion", true},
		{"mcp rpc error -32603: internal error", false},
	}
	for _, tc := range cases {
		err := &rpcError{Code: -32602, Message: tc.msg}
		if got := isProtocolVersionError(err); got != tc.want {
			t.Fatalf("isProtocolVersionError(%q)=%v, want %v", tc.msg, got, tc.want)
		}
	}
	if isProtocolVersionError(nil) {
		t.Fatal("nil error must not be a protocol version error")
	}
}
