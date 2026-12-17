package tool

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	defaultOrchestrateSteps   = 8
	defaultOrchestrateTimeout = 20 * time.Second
	maxOrchestratePreview     = 512
	maxOrchestrateLine        = 1 << 20
	maxOrchestrateNotes       = 32
	maxOrchestrateVarsBytes   = 16 * 1024
)

// orchestrateReservedVars may never be supplied by the caller, because they
// would shadow the bridge primitives injected into the script namespace.
var orchestrateReservedVars = map[string]bool{
	"call": true, "ref": true, "note": true, "finish": true,
	"__name__": true, "__builtins__": true, "__doc__": true, "__loader__": true,
}

// orchestratePythonBootstrap runs the validated script with a line-delimited
// JSON bridge on stdout/stdin. The executor re-applies the AST validator before
// running, so a caller that bypasses the tool-level check cannot execute an
// unvalidated script. The script can only reach the outside world via call().
const orchestratePythonBootstrap = `
import sys, json

_req = sys.stdout
_resp = sys.stdin
_finished = [False]

def _send(obj):
    _req.write(json.dumps(obj, ensure_ascii=False) + "\n")
    _req.flush()

def _recv():
    line = _resp.readline()
    if not line:
        raise RuntimeError("bridge closed")
    return json.loads(line)

class _Handle:
    def __init__(self, resp, seq):
        self.seq = seq
        self.tool = resp.get("tool", "")
        self.tool_use_id = resp.get("tool_use_id", "")
        self.result = resp.get("result", "")

def call(name, args=None):
    seq = getattr(_Handle, "seq_counter", 0) + 1
    _Handle.seq_counter = seq
    _send({"op": "call", "seq": seq, "name": name, "args": args or {}})
    resp = _recv()
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error", "child call failed"))
    return _Handle(resp, seq)

def ref(handle):
    seq = handle.seq if isinstance(handle, _Handle) else handle
    return {"seq": seq}

def note(text):
    _send({"op": "note", "text": str(text)})

def finish(result=None, evidence=None):
    _finished[0] = True
    _send({"op": "finish", "result": result or {}, "evidence": evidence or []})
    sys.exit(0)

script_path, validator_path, names_json, vars_path = sys.argv[1:5]

with open(script_path, "r", encoding="utf-8") as fh:
    src = fh.read()
_ns = {"__name__": "validator", "__file__": validator_path}
with open(validator_path, "r", encoding="utf-8") as fh:
    exec(compile(fh.read(), validator_path, "exec"), _ns)
reasons = _ns["validate"](src, json.loads(names_json))
if reasons:
    _send({"op": "error", "error": "script re-validation failed: " + ",".join(reasons)})
    sys.exit(1)

with open(vars_path, "r", encoding="utf-8") as fh:
    ctx_vars = json.load(fh)
env = {"call": call, "ref": ref, "note": note, "finish": finish, "__name__": "__main__"}
env.update(ctx_vars)
try:
    exec(compile(src, "script.py", "exec"), env)
except SystemExit:
    raise
except Exception as exc:
    _send({"op": "error", "error": f"{type(exc).__name__}: {exc}"})
    sys.exit(1)
if not _finished[0]:
    _send({"op": "error", "error": "script ended without finish()"})
    sys.exit(1)
`

type bridgeRequest struct {
	Op    string          `json:"op"`
	Seq   int             `json:"seq"`
	Name  string          `json:"name"`
	Args  json.RawMessage `json:"args"`
	Text  string          `json:"text"`
	Error string          `json:"error"`

	Result   map[string]any `json:"result"`
	Evidence []struct {
		Seq int `json:"seq"`
	} `json:"evidence"`
}

type bridgeResponse struct {
	OK        bool   `json:"ok"`
	Tool      string `json:"tool,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Result    string `json:"result,omitempty"`
	Error     string `json:"error,omitempty"`
}

// runOrchestrateScript executes the validated script under an isolated
// interpreter. tc.CallChild must be non-nil; the bridge never runs without it.
func runOrchestrateScript(ctx context.Context, script string, vars map[string]any, maxSteps int, timeout time.Duration, tc *ToolContext) orchestrateOutput {
	out := orchestrateOutput{Status: "error", Steps: []CallHandle{}, Evidence: []EvidenceRef{}}
	if tc == nil || tc.CallChild == nil {
		out.Error = "bridge unavailable"
		return out
	}
	if maxSteps <= 0 {
		maxSteps = defaultOrchestrateSteps
	}
	if timeout <= 0 {
		timeout = defaultOrchestrateTimeout
	}
	for key := range vars {
		if orchestrateReservedVars[key] || strings.HasPrefix(key, "__") {
			out.Error = "reserved variable name: " + key
			return out
		}
	}
	interp, err := exec.LookPath("python3")
	if err != nil {
		out.Error = "python3 not found"
		return out
	}
	dir, err := os.MkdirTemp("", "rapier-orch-*")
	if err != nil {
		out.Error = "temp dir: " + err.Error()
		return out
	}
	defer os.RemoveAll(dir)

	scriptPath := filepath.Join(dir, "script.py")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		out.Error = "write script: " + err.Error()
		return out
	}
	validatorPath := filepath.Join(dir, "validator.py")
	if err := os.WriteFile(validatorPath, []byte(orchestratePythonASTValidator), 0o600); err != nil {
		out.Error = "write validator: " + err.Error()
		return out
	}
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	namesJSON, _ := json.Marshal(names)
	varsJSON, err := json.Marshal(vars)
	if err != nil || len(varsJSON) > maxOrchestrateVarsBytes {
		out.Error = "vars too large or invalid"
		return out
	}
	if string(varsJSON) == "null" {
		varsJSON = []byte("{}")
	}
	varsPath := filepath.Join(dir, "vars.json")
	if err := os.WriteFile(varsPath, varsJSON, 0o600); err != nil {
		out.Error = "write vars: " + err.Error()
		return out
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, interp, "-I", "-X", "utf8", "-c", orchestratePythonBootstrap,
		scriptPath, validatorPath, string(namesJSON), varsPath)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
	cmd.WaitDelay = 2 * time.Second
	setDetached(cmd)
	cmd.Cancel = func() error {
		treeKill(cmd.Process)
		return nil
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		out.Error = "stdin pipe: " + err.Error()
		return out
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		out.Error = "stdout pipe: " + err.Error()
		return out
	}
	stderr := &cappedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		out.Error = "start: " + err.Error()
		return out
	}

	steps := []CallHandle{}
	handles := map[int]CallHandle{}
	notes := []string{}
	noteBytes := 0
	finished := false
	stopReason := ""

	reader := bufio.NewReaderSize(stdout, 64*1024)
	enc := json.NewEncoder(stdin)
	send := func(resp bridgeResponse) {
		if err := enc.Encode(resp); err != nil {
			stopReason = "bridge write failed"
		}
	}
	for {
		line, readErr := readBoundedLine(reader, maxOrchestrateLine)
		if line != "" {
			var req bridgeRequest
			if err := json.Unmarshal([]byte(line), &req); err != nil {
				stopReason = "bridge protocol error"
				treeKill(cmd.Process)
				break
			}
			switch req.Op {
			case "call":
				if len(steps) >= maxSteps {
					send(bridgeResponse{OK: false, Error: "max_steps exceeded"})
					stopReason = "max_steps exceeded"
					treeKill(cmd.Process)
					goto done
				}
				if req.Name == "" {
					send(bridgeResponse{OK: false, Error: "tool name required"})
					continue
				}
				res, ok := tc.CallChild(runCtx, req.Name, normalizeBridgeArgs(req.Args))
				body := res.Flatten()
				handle := CallHandle{
					Seq:           req.Seq,
					Tool:          req.Name,
					Status:        "ok",
					ToolUseID:     fmt.Sprintf("%s:%d", tc.ToolUseID, req.Seq),
					ResultDigest:  digestString(body),
					ResultPreview: previewString(body),
				}
				if !ok {
					handle.Status = "error"
					send(bridgeResponse{OK: false, Tool: req.Name, ToolUseID: handle.ToolUseID, Error: body})
				} else {
					send(bridgeResponse{OK: true, Tool: req.Name, ToolUseID: handle.ToolUseID, Result: body})
				}
				steps = append(steps, handle)
				if _, dup := handles[req.Seq]; !dup {
					handles[req.Seq] = handle
				}
			case "note":
				if len(notes) < maxOrchestrateNotes {
					text := req.Text
					if len(text) > maxOrchestratePreview {
						text = text[:maxOrchestratePreview] + "...[truncated]"
					}
					notes = append(notes, text)
					noteBytes += len(text)
					if noteBytes > maxOrchestrateVarsBytes {
						stopReason = "notes too large"
						treeKill(cmd.Process)
						goto done
					}
				}
			case "finish":
				if encoded, err := json.Marshal(req.Result); err != nil || len(encoded) > maxOrchestrateVarsBytes {
					stopReason = "finish result too large"
					treeKill(cmd.Process)
					goto done
				}
				out.Finish = req.Result
				out.Status = "ok"
				seen := map[int]bool{}
				for _, ev := range req.Evidence {
					if seen[ev.Seq] {
						continue
					}
					seen[ev.Seq] = true
					h, ok := handles[ev.Seq]
					if !ok {
						out.Status = "error"
						out.Error = fmt.Sprintf("evidence seq %d was not produced by call()", ev.Seq)
						continue
					}
					if h.Status != "ok" {
						out.Status = "error"
						out.Error = fmt.Sprintf("evidence seq %d refers to a failed call", ev.Seq)
						continue
					}
					out.Evidence = append(out.Evidence, EvidenceRef{
						Seq:       h.Seq,
						Tool:      h.Tool,
						ToolUseID: h.ToolUseID,
						Digest:    h.ResultDigest,
					})
				}
				finished = true
			case "error":
				out.Error = req.Error
				out.Status = "error"
			default:
				stopReason = "unknown bridge op"
				treeKill(cmd.Process)
				goto done
			}
		}
		if finished {
			break
		}
		if stopReason != "" {
			break
		}
		if readErr != nil {
			if stopReason == "" && !finished {
				treeKill(cmd.Process)
			}
			break
		}
	}
done:
	_ = stdin.Close()
	waitErr := cmd.Wait()
	if waitErr != nil && out.Error == "" && stopReason == "" {
		out.Error = "script failed: " + waitErr.Error()
		if tail := strings.TrimSpace(stderr.buf.String()); tail != "" {
			out.Error += ": " + tail
		}
	}
	if stopReason != "" && out.Error == "" {
		out.Error = stopReason
	}
	if out.Error != "" {
		out.Status = "error"
	}
	out.Steps = steps
	if len(notes) > 0 {
		if out.Finish == nil {
			out.Finish = map[string]any{}
		}
		out.Finish["notes"] = notes
	}
	if out.Status == "" {
		out.Status = "error"
	}
	return out
}

// readBoundedLine reads one line, capping its length so a hostile child cannot
// exhaust parent memory. A too-long line returns "" plus an error.
func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	var sb strings.Builder
	for {
		chunk, err := r.ReadSlice('\n')
		if sb.Len()+len(chunk) > limit {
			return "", fmt.Errorf("line exceeds %d bytes", limit)
		}
		sb.Write(chunk)
		if err == nil {
			return strings.TrimRight(sb.String(), "\r\n"), nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && sb.Len() > 0 {
			return strings.TrimRight(sb.String(), "\r\n"), nil
		}
		return "", err
	}
}

func normalizeBridgeArgs(raw json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(raw))) == 0 || string(raw) == "null" {
		return json.RawMessage("{}")
	}
	return raw
}

func previewString(s string) string {
	if len([]rune(s)) <= maxOrchestratePreview {
		return s
	}
	return string([]rune(s)[:maxOrchestratePreview]) + "...[truncated]"
}

func digestString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
