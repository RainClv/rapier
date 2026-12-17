package harness

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/RainClv/rapier/internal/norma/permission"
	"github.com/RainClv/rapier/internal/norma/tool"
)

// childCaller builds the CallChild callback for a parent tool. Child calls reuse
// the same deny rules, schema, hooks, and wall-clock budget as top-level calls,
// but never prompt and never receive their own CallChild. Deferred tools are
// refused so the bridge cannot reach a tool the model has not unlocked.
func (l *loop) childCaller(parent string, runCtx context.Context) func(context.Context, string, json.RawMessage) (tool.Result, bool) {
	deferred := make(map[string]bool, len(l.in.DeferredTools))
	for _, name := range l.in.DeferredTools {
		deferred[name] = true
	}
	return func(ctx context.Context, name string, input json.RawMessage) (res tool.Result, ok bool) {
		defer func() {
			if r := recover(); r != nil {
				res, ok = tool.Errorf(fmt.Sprintf("Error: child tool %q panicked: %v", name, r)), false
			}
		}()
		if name == parent {
			return tool.Errorf("Error: tool \"" + name + "\" cannot call itself"), false
		}
		if name == tool.ExecuteExtraToolName || name == tool.SearchExtraToolsName {
			return tool.Errorf("Error: child tool \"" + name + "\" is not allowed through the bridge; call the target tool directly"), false
		}
		if deferred[name] {
			return tool.Errorf("Error: child tool \"" + name + "\" is deferred and not directly callable through the bridge"), false
		}
		t, exists := l.in.Tools.Get(name)
		if !exists {
			return tool.Errorf("Error: unknown child tool \"" + name + "\""), false
		}
		if !acceptsRawInput(t) {
			input = tool.NormalizeInput(t.InputSchema(), input)
			if err := tool.ValidateInput(t.InputSchema(), input); err != nil {
				return tool.Errorf("Error: invalid child tool input: " + err.Error()), false
			}
		}
		mode := l.in.PermissionMode
		if l.in.PermissionModeFunc != nil {
			mode = l.in.PermissionModeFunc()
		}
		pc := permission.Context{
			Mode:       mode,
			WorkingDir: l.in.WorkingDir,
			Allowed:    l.in.Allowed,
			Disallowed: l.in.Disallowed,
		}
		dec := permission.Evaluate(ctx, permission.Request{
			ToolName:     name,
			Input:        input,
			IsReadOnly:   t.IsReadOnly(input),
			ToolDecision: t.CheckPermissions(ctx, input, pc),
			Ctx:          pc,
		})
		if dec.Behavior != permission.Allow {
			msg := dec.Message
			if msg == "" {
				msg = "denied"
			}
			return tool.Errorf("Error: child tool " + name + " not permitted: " + msg), false
		}
		if len(dec.UpdatedInput) > 0 {
			input = dec.UpdatedInput
		}
		if l.in.Hooks != nil {
			if block, msg, updated := l.in.Hooks.PreToolUse(ctx, name, input); block {
				return tool.Errorf("Error: child tool " + name + " blocked by hook: " + msg), false
			} else if len(updated) > 0 {
				input = updated
			}
		}
		ctc := &tool.ToolContext{
			WorkingDir:     l.in.WorkingDir,
			AgentID:        l.in.AgentID,
			OutputDir:      l.in.ToolOutputDir,
			MaxOutputChars: l.in.MaxToolOutputChars,
			Tasks:          l.in.Tasks,
			Env:            l.in.BashEnv,
		}
		res, err := t.Call(runCtx, input, ctc)
		if err != nil {
			return tool.Errorf("Error: " + err.Error()), false
		}
		res = capOutput(ctc, res)
		if l.in.Hooks != nil {
			raw, _ := json.Marshal(res.Flatten())
			l.in.Hooks.PostToolUse(ctx, name, input, raw, res.IsError)
		}
		// A tool that reports a business failure via Result.IsError must not be
		// reported as a successful child call, or the orchestrator could bind it
		// as evidence.
		return res, !res.IsError
	}
}
