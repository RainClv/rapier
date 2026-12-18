package server

import (
	"encoding/json"
	"testing"

	pgdb "github.com/RainClv/rapier/pkg/db"
)

func TestStripManagedFlags(t *testing.T) {
	args := []string{
		"@playwright/mcp",
		"--headless",
		"--proxy-server", "http://127.0.0.1:8099",
		"--proxy-bypass=http://localhost,127.0.0.1",
		"--user-data-dir=/tmp/pw",
	}
	got := stripManagedFlags(args, browserMCPManagedArgs)
	want := []string{"@playwright/mcp", "--headless", "--user-data-dir=/tmp/pw"}
	if len(got) != len(want) {
		t.Fatalf("args=%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args=%v, want %v", got, want)
		}
	}
}

func TestStripManagedFlagsDoesNotMutateInput(t *testing.T) {
	args := []string{"@playwright/mcp", "--proxy-server", "http://127.0.0.1:8099", "--headless"}
	_ = stripManagedFlags(args, browserMCPManagedArgs)
	if args[2] != "http://127.0.0.1:8099" {
		t.Fatalf("input mutated: %v", args)
	}
}

func TestEqualRawJSON(t *testing.T) {
	a := json.RawMessage(`["@playwright/mcp","--headless"]`)
	b := json.RawMessage(`["@playwright/mcp","--headless"]`)
	c := json.RawMessage(`["@playwright/mcp","--headless","--proxy-server","x"]`)
	if !equalRawJSON(a, b) {
		t.Fatal("identical raw JSON should compare equal")
	}
	if equalRawJSON(a, c) {
		t.Fatal("different raw JSON should compare unequal")
	}
}

func TestBrowserMCPTargetStateIsIdempotent(t *testing.T) {
	args := stripManagedFlags([]string{
		"@playwright/mcp", "--headless",
		"--proxy-server", "http://127.0.0.1:8099",
		"--proxy-server=http://127.0.0.1:9999",
	}, browserMCPManagedArgs)
	args = append(args, "--proxy-server", "http://127.0.0.1:8099")
	env := map[string]string{
		"npm_config_cache":    browserNPMCacheDir(),
		"NODE_EXTRA_CA_CERTS": "/tmp/ca.pem",
	}
	wantArgs, wantEnv := encodeJSON(args), encodeJSON(env)
	if !equalRawJSON(wantArgs, encodeJSON(append([]string(nil), args...))) {
		t.Fatal("args target state should be stable")
	}
	if !equalRawJSON(wantEnv, encodeJSON(map[string]string{
		"npm_config_cache":    browserNPMCacheDir(),
		"NODE_EXTRA_CA_CERTS": "/tmp/ca.pem",
	})) {
		t.Fatal("env target state should be stable")
	}
}

func TestBrowserMCPTargetDoesNotRewritePostgresJSONBFormatting(t *testing.T) {
	srv := &pgdb.MCPServer{
		Name: "browser",
		Args: json.RawMessage(`["@playwright/mcp", "--headless", "--proxy-server", "http://127.0.0.1:8099"]`),
		Env:  json.RawMessage(`{"npm_config_cache": "/tmp/cache", "NODE_EXTRA_CA_CERTS": "/tmp/ca.pem"}`),
	}
	args, env, changed := browserMCPTarget(srv, "http://127.0.0.1:8099", "/tmp/ca.pem", "/tmp/cache")
	if changed {
		t.Fatalf("JSONB formatting-only difference must not be a change: args=%s env=%s", args, env)
	}
	if !equalRawJSON(srv.Args, args) || !equalRawJSON(srv.Env, env) {
		t.Fatalf("target must preserve semantic values: args=%s env=%s", args, env)
	}
}

func TestBrowserMCPTargetStripsProxyAndKeepsCache(t *testing.T) {
	srv := &pgdb.MCPServer{
		Name: "browser",
		Args: json.RawMessage(`["@playwright/mcp", "--headless", "--proxy-server=http://127.0.0.1:8099", "--proxy-bypass=http://localhost"]`),
		Env:  json.RawMessage(`{"npm_config_cache": "/old/cache", "NODE_EXTRA_CA_CERTS": "/old/ca.pem", "KEEP": "1"}`),
	}
	args, env, changed := browserMCPTarget(srv, "", "", "/new/cache")
	if !changed {
		t.Fatal("capture-off transition must change args/env")
	}
	wantArgs := `["@playwright/mcp","--headless"]`
	wantEnv := `{"KEEP":"1","npm_config_cache":"/new/cache"}`
	if string(args) != wantArgs || string(env) != wantEnv {
		t.Fatalf("args=%s env=%s, want args=%s env=%s", args, env, wantArgs, wantEnv)
	}
}

func TestBrowserMCPTargetAddsProxyAndCA(t *testing.T) {
	srv := &pgdb.MCPServer{Name: "browser", Args: json.RawMessage(`["@playwright/mcp","--headless"]`), Env: json.RawMessage(`{"KEEP":"1"}`)}
	args, env, changed := browserMCPTarget(srv, "http://127.0.0.1:8099", "/tmp/ca.pem", "/tmp/cache")
	if !changed {
		t.Fatal("capture-on transition must change args/env")
	}
	if string(args) != `["@playwright/mcp","--headless","--proxy-server","http://127.0.0.1:8099"]` {
		t.Fatalf("args=%s", args)
	}
	if !equalRawJSON(env, json.RawMessage(`{"KEEP":"1","npm_config_cache":"/tmp/cache","NODE_EXTRA_CA_CERTS":"/tmp/ca.pem"}`)) {
		t.Fatalf("env=%s", env)
	}
}
