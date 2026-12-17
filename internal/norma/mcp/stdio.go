package mcp

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
)

// stdioCloser shuts down a spawned MCP server process and its pipes.
type stdioCloser struct {
	cmd   *exec.Cmd
	stdin io.Closer
}

func (s *stdioCloser) Close() error {
	if s.stdin != nil {
		s.stdin.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
	return nil
}

// NewStdioClient spawns an MCP server as a subprocess, performs the handshake,
// and returns a connected Client (FR-10.1). Call Close to terminate it.
//
// env holds extra environment variables (e.g. API tokens an MCP server needs)
// applied on top of the parent process environment; pass nil for none.
func NewStdioClient(ctx context.Context, server, command string, env map[string]string, args ...string) (*Client, error) {
	return NewStdioClientWithGuard(ctx, server, command, env, nil, args...)
}

// NewStdioClientWithGuard spawns a stdio MCP server with an argument validator
// installed on every tools/call. The spawned process makes its own network
// requests, so argument validation is the only Go-side guard point — callers
// that expose network-facing tools should also constrain the process at the
// network layer (namespace / firewall). A nil validator preserves old behaviour.
func NewStdioClientWithGuard(ctx context.Context, server, command string, env map[string]string, argValidate func(json.RawMessage) error, args ...string) (*Client, error) {
	cmd := exec.Command(command, args...)
	// 不继承父进程全部环境变量：第三方 MCP server 进程可读到父进程的 API key、
	// token 等凭据。只透传运行所需的基础变量，其余凭据必须经 env 参数显式传入。
	baseKeys := map[string]bool{
		"PATH": true, "HOME": true, "LANG": true, "LC_ALL": true,
		"TMPDIR": true, "TEMP": true, "TMP": true, "SYSTEMROOT": true,
		"USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true,
	}
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq > 0 && baseKeys[kv[:eq]] {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	c := &Client{
		server:      server,
		conn:        newConn(stdout, stdin),
		closer:      &stdioCloser{cmd: cmd, stdin: stdin},
		argValidate: argValidate,
	}
	if err := c.initialize(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// newClientWithConn builds a Client over an arbitrary transport (used by tests).
func newClientWithConn(ctx context.Context, server string, r io.Reader, w io.Writer, closer io.Closer) (*Client, error) {
	c := &Client{server: server, conn: newConn(r, w), closer: closer}
	if err := c.initialize(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
