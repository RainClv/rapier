package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/norma/permission"
)

const OrchestratePythonName = "orchestrate_python"

const maxOrchestrateScriptRunes = 8192

const orchestratePythonSchemaDescription = "Run a limited Python script that orchestrates whitelisted tools and returns a structured decision. Use call(name, args), ref(handle.seq), note(text), finish(result=..., evidence=[...]). Imports, file access, shell, and network primitives are blocked; network work must go through http_request. Caps: 16 child calls, 30s."

type CallHandle struct {
	Seq           int    `json:"seq"`
	Tool          string `json:"tool"`
	Status        string `json:"status"`
	ToolUseID     string `json:"tool_use_id"`
	ResultDigest  string `json:"result_digest"`
	ResultPreview string `json:"result_preview"`
}

// EvidenceRef points at a produced call handle. It binds evidence to the child
// call that yielded it, not to a recorded traffic id: child calls carry no
// traffic anchor, so inventing one here would be a forgery surface.
type EvidenceRef struct {
	Seq       int    `json:"seq"`
	Tool      string `json:"tool"`
	ToolUseID string `json:"tool_use_id"`
	Digest    string `json:"result_digest"`
}

type orchestrateInput struct {
	Script    string         `json:"script"`
	Vars      map[string]any `json:"vars"`
	MaxSteps  int            `json:"max_steps"`
	TimeoutMS int            `json:"timeout_ms"`
}

type orchestrateOutput struct {
	Status       string         `json:"status"`
	Finish       map[string]any `json:"finish,omitempty"`
	Steps        []CallHandle   `json:"steps"`
	Evidence     []EvidenceRef  `json:"evidence"`
	BlockedRules []string       `json:"blocked_rules,omitempty"`
	Error        string         `json:"error,omitempty"`
}

const maxValidatorOutput = 16 * 1024

type cappedBuffer struct {
	buf bytes.Buffer
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	space := maxValidatorOutput - c.buf.Len()
	if space <= 0 {
		return original, nil
	}
	if len(p) > space {
		p = p[:space]
	}
	_, _ = c.buf.Write(p)
	return original, nil
}

// validateScript applies the Python AST whitelist in an isolated interpreter.
// It is a shape check, not an isolated sandbox. The executing interpreter must
// re-apply it before any child tool call runs.
func validateScript(ctx context.Context, script string, vars map[string]any) []string {
	reasons := []string{}
	if strings.TrimSpace(script) == "" {
		return []string{"script:empty"}
	}
	if len([]rune(script)) > maxOrchestrateScriptRunes {
		return []string{"script:too_long"}
	}
	interp, err := exec.LookPath("python3")
	if err != nil {
		return []string{"script:no_interpreter"}
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	names := make([]string, 0, len(vars))
	for k := range vars {
		names = append(names, k)
	}
	sort.Strings(names)
	nameJSON, _ := json.Marshal(names)
	cmd := exec.CommandContext(runCtx, interp, "-I", "-c", orchestratePythonASTValidator, string(nameJSON))
	cmd.Stdin = strings.NewReader(script)
	stdout := &cappedBuffer{}
	stderr := &cappedBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return []string{"script:validator_error:" + err.Error()}
	}
	var result []string
	if err := json.Unmarshal(stdout.buf.Bytes(), &result); err != nil {
		return []string{"script:validator_output_invalid"}
	}
	return append(reasons, result...)
}

// orchestratePythonTool declares the child-tool capability the executor needs.
type orchestratePythonTool struct {
	CoreTool
}

func (orchestratePythonTool) NeedsChildTools() bool { return true }

func NewOrchestratePython() CoreTool {
	return orchestratePythonTool{CoreTool: buildOrchestratePython()}
}

func marshalOrchestrate(out orchestrateOutput) Result {
	b, err := json.Marshal(out)
	if err != nil {
		return Errorf("Error: encode orchestrate result: " + err.Error())
	}
	return Text(string(b))
}

func buildOrchestratePython() CoreTool {
	return Build(Spec{
		Name:        OrchestratePythonName,
		Description: orchestratePythonSchemaDescription,
		Prompt:      "Write a short script using call/ref/note/finish. Use ref(handle.seq) for handles returned by call(). Imports, file access, loops, and network access are blocked.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"script":     map[string]any{"type": "string", "description": "Python subset script."},
				"vars":       map[string]any{"type": "object", "description": "Read-only variables exposed to the script by name."},
				"max_steps":  map[string]any{"type": "integer", "description": "Maximum child tool calls, 1..16.", "default": 8},
				"timeout_ms": map[string]any{"type": "integer", "description": "Timeout in ms, 1000..30000.", "default": 20000},
			},
			"required": []any{"script"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("run orchestrated Python script")
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
			var in orchestrateInput
			if err := json.Unmarshal(input, &in); err != nil {
				return Result{}, err
			}
			reasons := validateScript(ctx, in.Script, in.Vars)
			if in.MaxSteps != 0 && (in.MaxSteps < 1 || in.MaxSteps > 16) {
				reasons = append(reasons, "input:max_steps_out_of_range")
			}
			if in.TimeoutMS != 0 && (in.TimeoutMS < 1000 || in.TimeoutMS > 30000) {
				reasons = append(reasons, "input:timeout_ms_out_of_range")
			}
			if len(reasons) > 0 {
				return marshalOrchestrate(orchestrateOutput{Status: "blocked", Steps: []CallHandle{}, Evidence: []EvidenceRef{}, BlockedRules: reasons}), nil
			}
			maxSteps := in.MaxSteps
			if maxSteps == 0 {
				maxSteps = defaultOrchestrateSteps
			}
			timeout := time.Duration(in.TimeoutMS) * time.Millisecond
			if in.TimeoutMS == 0 {
				timeout = defaultOrchestrateTimeout
			}
			return marshalOrchestrate(runOrchestrateScript(ctx, in.Script, in.Vars, maxSteps, timeout, tc)), nil
		},
	})
}
