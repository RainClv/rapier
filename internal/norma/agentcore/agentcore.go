// Package agentcore is the public entry point of the SDK. It aggregates the
// provider, tools, permission policy, and hooks into a stateful Session whose
// Prompt method streams the agent loop as a range-over-func iterator. The SDK
// injects no preset system prompt: the host controls it entirely via
// Options.SystemPrompt (design decision 1).
package agentcore

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"syscall"
	"time"

	"github.com/RainClv/rapier/internal/norma/compaction"
	"github.com/RainClv/rapier/internal/norma/harness"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/memory"
	"github.com/RainClv/rapier/internal/norma/permission"
	"github.com/RainClv/rapier/internal/norma/plan"
	"github.com/RainClv/rapier/internal/norma/skill"
	"github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/internal/norma/transcript"
)

// Options configures a Session (FR-07).
type Options struct {
	// Provider is the LLM backend (any Anthropic- or OpenAI-format endpoint, or
	// a custom implementation).
	Provider llm.Provider

	// SystemPrompt is the host-controlled system prompt, in segments. The SDK
	// injects nothing of its own. AppendSystemPrompt is added after it (e.g. for
	// SDK-managed dynamic context). DynamicBoundary marks the cacheable prefix.
	SystemPrompt       []string
	AppendSystemPrompt []string
	DynamicBoundary    int

	// Tools the agent may call. Defaults to tool.DefaultTools().
	Tools []tool.CoreTool

	// DeferredTools names tools whose schemas are withheld from the model (only
	// their names surface, e.g. via tool.RenderDeferredToolsBlock placed in the
	// system prompt). They stay callable through the auto-added ExecuteExtraTool
	// after discovery via SearchExtraTools. When non-empty the SDK auto-adds those
	// two access tools. Empty = classic behavior (all tool schemas sent).
	DeferredTools []string
	// UnlockSet gates which deferred tools are currently callable via
	// ExecuteExtraTool. Nil + non-empty DeferredTools → the SDK seeds one with all
	// DeferredTools unlocked. Hosts doing skill-gated disclosure pass their own set
	// (seeded with the globally-available subset) and Add() to it when a skill loads.
	UnlockSet *tool.UnlockSet

	// Permission policy.
	CanUseTool      permission.CanUseTool
	AllowedTools    []string
	DisallowedTools []string
	PermissionMode  permission.Mode

	// Hooks is optional lifecycle instrumentation (Phase 3).
	Hooks harness.HookRunner

	// Compaction, when non-nil, enables automatic context-window management,
	// summarizing with the same Provider. Ignored when Compactor is set.
	Compaction *compaction.Config

	// Compactor lets the host take over context management entirely. Setting it
	// means "I manage the context myself": the built-in Compaction is IGNORED.
	// The two are mutually exclusive — the session holds a single compactor, so
	// they can never both run.
	//
	// A Compactor that also implements harness.ContextView builds the request
	// message array itself, replacing llm.MessagesForAPI.
	Compactor harness.Compactor

	// OnWarn, when set, receives configuration warnings raised while building the
	// session — misconfigurations the SDK works around rather than rejecting. The
	// SDK writes nothing to stdout/stderr on its own, so a host that wants to see
	// these must wire them somewhere (log.Printf, a structured logger, a test
	// buffer). Called synchronously during NewSession.
	OnWarn func(string)

	// Plan, when non-nil, enables plan mode (read-only exploration → approval →
	// implementation) with EnterPlanMode/ExitPlanMode tools.
	Plan *PlanOptions

	// Memory, when non-nil, enables persistent long-term memory with
	// RecallMemory/RecordMemory tools and optional auto-injection.
	Memory *MemoryOptions

	// Skills, when non-nil, exposes a Skill tool for invoking named procedures.
	Skills *skill.Registry

	// EnableWebFetch adds the network-facing WebFetch tool (permission-gated).
	EnableWebFetch bool
	// WebFetchProxy, when set, routes WebFetch requests through this http(s) proxy
	// URL (e.g. a recording/intercepting proxy). Empty = direct connection.
	WebFetchProxy string
	// WebFetchCACert is a path to a PEM CA cert WebFetch adds to the system trust
	// pool — verifies HTTPS through a MITM proxy without disabling TLS (preferred
	// over WebFetchInsecureTLS).
	WebFetchCACert string
	// WebFetchInsecureTLS skips TLS verification for WebFetch (curl -k). Blunt
	// fallback when no CA cert is available; prefer WebFetchCACert.
	WebFetchInsecureTLS bool
	// WebFetchGuardValidateURL / WebFetchGuardDialControl let the host enforce
	// its own target policy on WebFetch targets and redirect hops. The SDK has no
	// knowledge of host-specific rules (e.g. "never target the platform itself"),
	// so it installs these hooks verbatim; nil keeps the SDK default.
	WebFetchGuardValidateURL func(rawURL string) error
	WebFetchGuardDialControl func(network, address string, c syscall.RawConn) error
	// Todos, when non-nil, adds the TodoWrite tool backed by this store, letting
	// the host observe the agent's plan/progress via Todos.List().
	Todos *tool.TodoStore
	// AskUser, when non-nil, adds the AskUserQuestion tool so the agent can pause
	// a long task to ask the user a structured multiple-choice question.
	AskUser tool.AskUserFunc

	// SystemReminderFunc, when set, is called before each Prompt and its return
	// value is included in the <system-reminder> prepended to the conversation.
	// The SDK always injects today's date into the reminder regardless of whether
	// this is set. Return "" to include only the date.
	SystemReminderFunc func() string

	MaxTurns int
	// MaxDuration bounds wall-clock run time, checked at the turn boundary (never
	// mid-stream), so a run ends cleanly rather than being aborted in flight (0 = off).
	MaxDuration time.Duration
	// Settlement, when set with a Prompt, runs a bounded wrap-up phase when a budget
	// (MaxTurns/MaxDuration) is hit — injecting the prompt and hiding DisabledTools —
	// so a budget-terminated run checkpoints its findings. See harness.Settlement.
	Settlement     *harness.Settlement
	MaxTokens      int
	Temperature    *float64
	MaxConcurrency int
	WorkingDir     string

	// ToolOutputDir, when set, makes oversized tool output spill to a file there
	// (full content preserved) and the tool return a head + pointer instead of
	// discarding the overflow (tool.Capture). MaxToolOutputChars caps the head
	// size fed to the model (0 = default 30000).
	ToolOutputDir      string
	MaxToolOutputChars int

	// BashEnv holds extra "KEY=VALUE" entries injected into the environment of
	// Bash subprocesses (foreground + background), overriding inherited values.
	// The agent's own process env is untouched. Empty = inherit unchanged. Used
	// e.g. to route child-command HTTP through a proxy and trust its CA.
	BashEnv []string

	// Transcript, when non-nil, persists the conversation to an append-only
	// JSONL log so the session can be resumed (see Session.Resume). Subagents
	// write their own sidechain files under the same store.
	Transcript *transcript.Store
	// SessionID names the transcript file. Empty generates a fresh id (read it
	// back via Session.SessionID).
	SessionID string

	// TokenBudget, when > 0, lets the agent keep working (with budget nudges)
	// after it would otherwise stop, until ~90% of the output-token budget or
	// diminishing returns.
	TokenBudget int
	// EscalateMaxTokens retries a max_tokens truncation with a raised output cap
	// before falling back to resume-recovery.
	EscalateMaxTokens bool

	// DisableBackgroundTasks, when true, prevents the SDK from injecting the
	// background-task management tools (TaskOutput, TaskStop, TaskList, Monitor)
	// into this session's registry. Use for focused single-purpose agents (e.g.
	// goal decomposers, structured-output callers) that should only see the tools
	// explicitly provided in Options.Tools. The global AGENT_CORE_DISABLE_BACKGROUND_TASKS
	// env var disables them for every session; this field is the per-session equivalent.
	DisableBackgroundTasks bool

	// NonStreaming runs every model call as a single non-streaming request
	// (Provider.Complete) instead of a token stream. The host still receives the
	// same event sequence (text/thinking/tool_use/usage), just delivered when the
	// full response arrives rather than incrementally. Zero value = streaming.
	NonStreaming bool

	// Deps optionally overrides side-effect boundaries (testing/advanced use).
	Deps harness.QueryDeps
}

// PlanOptions configures plan mode.
type PlanOptions struct {
	// Approver decides whether a presented plan is accepted. Nil auto-approves.
	Approver plan.Approver
	// StartInPlanMode begins the session read-only (the agent must ExitPlanMode
	// to implement). If false, the agent enters plan mode itself via EnterPlanMode.
	StartInPlanMode bool
	// TargetMode is the permission mode after approval (default acceptEdits).
	TargetMode permission.Mode
}

// MemoryOptions configures long-term memory.
type MemoryOptions struct {
	Store *memory.Store
	// AutoInject prepends memories relevant to each prompt into the conversation.
	AutoInject bool
	// MaxInject caps auto-injected memories (default 3).
	MaxInject int
	// IncludeIndexInPrompt adds the memory index to the system prompt.
	IncludeIndexInPrompt bool
}

// Session is a long-lived conversation. Call Prompt repeatedly; state
// (messages, usage) persists across calls (FR-07.1/2). Not safe for concurrent
// Prompt calls on the same Session.
type Session struct {
	opts      Options
	registry  *tool.Registry
	compactor harness.Compactor
	planCtrl  *plan.Controller
	messages  []llm.Message
	usage     llm.Usage

	sessionID string
	store     *transcript.Store
	writer    *transcript.Writer
	tasks     *tool.Manager
	unlock    *tool.UnlockSet // deferred-tool call gate (nil when no deferred tools)
}

// NewSession builds a Session, applying defaults.
func NewSession(opts Options) *Session {
	// Copy before appending: the appended tools (plan/memory/skills/web/...) must
	// never write into the caller's backing array, which may be shared by other
	// sessions or by the tool registry that built opts.Tools.
	tools := append([]tool.CoreTool(nil), opts.Tools...)
	if tools == nil {
		tools = tool.DefaultTools()
	}
	if opts.PermissionMode == "" {
		opts.PermissionMode = permission.ModeDefault
	}
	s := &Session{opts: opts}
	// Exactly one context manager. Compactor (host-supplied) wins over the
	// built-in Compaction: a session holds a single compactor, so the two can
	// never both run — which matters because they have incompatible contracts
	// (Compaction rewrites l.messages in place; a ContextView must not).
	if opts.Compactor != nil {
		if opts.Compaction != nil {
			s.warn("both Compactor and Compaction are set — Compaction is IGNORED. " +
				"They are mutually exclusive context managers; set only one.")
		}
		s.compactor = opts.Compactor
	} else if opts.Compaction != nil {
		s.compactor = compaction.New(*opts.Compaction, compaction.ProviderSummarizer(opts.Provider, opts.MaxTokens, opts.NonStreaming))
	}
	if opts.Plan != nil {
		start := opts.PermissionMode
		if opts.Plan.StartInPlanMode {
			start = permission.ModePlan
		}
		s.planCtrl = plan.NewController(start, opts.Plan.TargetMode)
		tools = append(tools, plan.Tools(s.planCtrl, opts.Plan.Approver)...)
	}
	if opts.Memory != nil && opts.Memory.Store != nil {
		tools = append(tools, memory.Tools(opts.Memory.Store)...)
	}
	if opts.Skills != nil {
		tools = append(tools, opts.Skills.Tool())
	}
	if opts.EnableWebFetch {
		tools = append(tools, tool.NewWebFetch(tool.WebFetchConfig{
			Proxy:            opts.WebFetchProxy,
			CACert:           opts.WebFetchCACert,
			InsecureTLS:      opts.WebFetchInsecureTLS,
			GuardValidateURL: opts.WebFetchGuardValidateURL,
			GuardDialControl: opts.WebFetchGuardDialControl,
		}))
	}
	if opts.Todos != nil {
		tools = append(tools, opts.Todos.Tool())
	}
	if opts.AskUser != nil {
		tools = append(tools, tool.NewAskUserQuestion(opts.AskUser))
	}
	// A session id is always needed (it names the background-task temp dir, and
	// the transcript file when persistence is on).
	s.sessionID = opts.SessionID
	if s.sessionID == "" {
		s.sessionID = transcript.NewSessionID()
	}
	// Background task execution: a per-session manager plus the tools that read and
	// control it. Disabled by the global AGENT_CORE_DISABLE_BACKGROUND_TASKS env var
	// or by setting Options.DisableBackgroundTasks for this session only.
	if !tool.BackgroundTasksDisabled() && !opts.DisableBackgroundTasks {
		if mgr, err := tool.NewManager(s.sessionID); err == nil {
			s.tasks = mgr
			tools = append(tools, tool.NewTaskOutput(), tool.NewTaskStop(), tool.NewTaskList(), tool.NewMonitor())
		}
	}
	s.registry = tool.NewRegistry(tools...)
	// Deferred tools: withhold their schemas (harness filters by opts.DeferredTools)
	// but keep them callable via the two always-loaded access tools. Both close over
	// the registry (which already holds the deferred tools) and are added to it.
	if len(opts.DeferredTools) > 0 {
		s.unlock = opts.UnlockSet
		if s.unlock == nil {
			s.unlock = tool.NewUnlockSet(opts.DeferredTools...)
		}
		s.registry.Add(tool.NewSearchExtraTools(s.registry, opts.DeferredTools))
		s.registry.Add(tool.NewExecuteExtraTool(s.registry, s.unlock))
	}
	if opts.Transcript != nil {
		s.store = opts.Transcript
		s.writer = s.store.NewWriter(s.sessionID, "")
	}
	return s
}

// Close releases session resources, killing any background tasks and removing
// their temporary output directory. Safe to call multiple times. Hosts running a
// long-lived Session should defer Close; Run does so automatically.
func (s *Session) Close() error {
	if s.tasks != nil {
		s.tasks.Cleanup()
		s.tasks = nil
	}
	return nil
}

// Messages returns the conversation history.
func (s *Session) Messages() []llm.Message { return s.messages }

// Usage returns cumulative token usage.
func (s *Session) Usage() llm.Usage { return s.usage }

// Reset clears the conversation.
func (s *Session) Reset() { s.messages = nil; s.usage = llm.Usage{} }

// SessionID returns the transcript session id (empty if persistence is off).
func (s *Session) SessionID() string { return s.sessionID }

// UnlockSet returns the session's deferred-tool call gate (nil when no deferred
// tools). Hosts Add() to it to unlock skill-gated tools at runtime.
func (s *Session) UnlockSet() *tool.UnlockSet { return s.unlock }

// Resume reloads a prior conversation from the transcript store, rebuilding the
// message history and cumulative usage so the next Prompt continues it. Requires
// Options.Transcript to be set. Subsequent messages append to the same file.
func (s *Session) Resume(sessionID string) error {
	if s.store == nil {
		return errors.New("agentcore: Resume requires Options.Transcript")
	}
	recs, err := s.store.Load(s.store.MainPath(sessionID))
	if err != nil {
		return err
	}
	// Drop dangling trailing assistant tool_calls together with THEIR usage.
	// Using transcript.Messages on the full recs and then cleanResumed on only
	// the messages left usage inflated by the dropped turns, which polluted
	// TokenBudget decisions after a crash mid-tool.
	msgs, usage := messagesAndUsageForResume(recs)

	// The task Manager is bound to the session id that created it: NewManager
	// keys its output directory and task ids by sessionID, and Cleanup removes
	// exactly <base>/<sessionID>. Keeping it across a cross-id Resume would put
	// new background tasks in the old session's directory and surface the old
	// session's notifications as this one's. Build the replacement FIRST so a
	// failure leaves the current session untouched, then tear down the old
	// manager and commit the new identity together.
	idChanged := s.sessionID != sessionID
	var newTasks *tool.Manager
	if idChanged && !tool.BackgroundTasksDisabled() && !s.opts.DisableBackgroundTasks {
		newTasks, err = tool.NewManager(sessionID)
		if err != nil {
			return fmt.Errorf("agentcore: Resume: rebuild task manager for %q: %w", sessionID, err)
		}
	}
	if idChanged {
		if s.tasks != nil {
			s.tasks.Cleanup()
		}
		s.tasks = newTasks // nil when background tasks are disabled
	}
	s.messages = msgs
	s.usage = usage
	s.sessionID = sessionID
	s.writer = s.store.ResumeWriter(sessionID, transcript.LastUUID(recs))
	return nil
}

// messagesAndUsageForResume rebuilds the resumable message history AND its
// cumulative usage from transcript records. Trailing assistant messages carrying
// tool_use whose results were never persisted are dropped (a crash mid-tool would
// otherwise leave a dangling tool_use the API rejects) — and crucially their
// usage is dropped too, so s.usage stays consistent with s.messages.
func messagesAndUsageForResume(recs []transcript.Record) ([]llm.Message, llm.Usage) {
	// Trim the trailing run of assistant-with-tool_use records.
	end := len(recs)
	for end > 0 {
		r := recs[end-1]
		if r.Type == "boundary" || r.Message == nil {
			break
		}
		m := *r.Message
		if m.Role == llm.RoleAssistant && len(m.ToolUses()) > 0 {
			end--
			continue
		}
		break
	}
	var msgs []llm.Message
	var total llm.Usage
	for _, r := range recs[:end] {
		if r.Type == "boundary" || r.Message == nil {
			continue
		}
		msgs = append(msgs, *r.Message)
		if r.Usage != nil {
			total.Add(*r.Usage)
		}
	}
	return msgs, total
}

// buildSystemReminder assembles the <system-reminder> content. Today's date is
// always included; extra is appended when non-empty.
func buildSystemReminder(extra string) string {
	date := time.Now().Format("2006-01-02")
	var b strings.Builder
	b.WriteString("<system-reminder>\n# currentDate\nToday's date is ")
	b.WriteString(date)
	b.WriteString(".")
	if extra != "" {
		b.WriteString("\n")
		b.WriteString(extra)
	}
	b.WriteString("\n</system-reminder>")
	return b.String()
}

// warn reports a configuration warning to the host, if it asked for them.
func (s *Session) warn(msg string) {
	if s.opts.OnWarn != nil {
		s.opts.OnWarn("agentcore: " + msg)
	}
}

func (s *Session) system() []string {
	out := append([]string(nil), s.opts.SystemPrompt...)
	out = append(out, s.opts.AppendSystemPrompt...)
	if s.opts.Memory != nil && s.opts.Memory.Store != nil && s.opts.Memory.IncludeIndexInPrompt {
		out = append(out, s.opts.Memory.Store.SystemSegment())
	}
	return out
}

// hookFirer is the optional host-fired subset of the hook system.
type hookFirer interface {
	FireSessionStart(context.Context)
	FireUserPromptSubmit(context.Context, string) string
}

// yieldAbort emits the single aborted-stream result. messages is copied so a
// caller that keeps mutating its slice cannot change the event after the fact.
func yieldAbort(yield func(harness.Event, error) bool, messages []llm.Message, err error) {
	yield(harness.Event{Kind: harness.KindResult, Terminal: &harness.Terminal{
		Reason:   harness.ReasonAbortedStreaming,
		Err:      err,
		Messages: append([]llm.Message(nil), messages...),
	}}, nil)
}

func abortedPrompt(messages []llm.Message, err error) iter.Seq2[harness.Event, error] {
	return func(yield func(harness.Event, error) bool) {
		yieldAbort(yield, messages, err)
	}
}

// Prompt appends a user message and streams the agent loop to completion. The
// final event is KindResult; Session state is committed when the consumer
// reaches it (FR-07.3).
//
// All side effects live in the returned iterator's first execution, not in
// Prompt itself. Calling Prompt without iterating fires no hooks, drains no task
// notifications, and appends/records nothing. Breaking before KindResult rolls
// the in-memory messages and usage back to the entry snapshot, so a consumer
// that stops early never leaves an orphan user turn or a consumed notification
// with no model reaction.
func (s *Session) Prompt(ctx context.Context, input string) iter.Seq2[harness.Event, error] {
	// A cancelled request must not fire hooks, drain task notifications, or
	// append/record a user message. Those side effects used to happen eagerly
	// here even when ctx was already cancelled, leaving an orphan user turn in
	// the transcript and consumed notifications before the abort event.
	if err := ctx.Err(); err != nil {
		return abortedPrompt(s.messages, err)
	}
	return func(yield func(harness.Event, error) bool) {
		// Re-check at iteration time: a ctx cancelled between Prompt() and the
		// first yield must be just as inert as one cancelled before Prompt().
		if err := ctx.Err(); err != nil {
			yieldAbort(yield, s.messages, err)
			return
		}
		entryMessages := append([]llm.Message(nil), s.messages...)
		entryUsage := s.usage
		committed := false
		var transcriptSnap transcript.WriterSnapshot
		hasSnap := false
		if s.writer != nil {
			transcriptSnap = s.writer.Snapshot()
			hasSnap = true
		}
		if s.tasks != nil {
			s.tasks.BeginDrainScope()
		}
		defer func() {
			if !committed {
				s.messages = entryMessages
				s.usage = entryUsage
				if hasSnap {
					s.writer.Rollback(transcriptSnap)
				}
				if s.tasks != nil {
					s.tasks.RollbackDrains()
				}
			}
		}()

		// Auto-inject memories relevant to this prompt (Phase 4).
		if s.opts.Memory != nil && s.opts.Memory.AutoInject && s.opts.Memory.Store != nil {
			max := s.opts.Memory.MaxInject
			if max <= 0 {
				max = 3
			}
			if mems := s.opts.Memory.Store.Relevant(input, max); len(mems) > 0 {
				input = input + "\n\n" + memory.RenderForInjection(mems, time.Now())
			}
		}

		// UserPromptSubmit hooks may inject additional context (FR-08.2).
		if hf, ok := s.opts.Hooks.(hookFirer); ok {
			if len(s.messages) == 0 {
				hf.FireSessionStart(ctx)
			}
			if extra := hf.FireUserPromptSubmit(ctx, input); extra != "" {
				input = input + "\n\n" + extra
			}
		}
		// Surface any background-task completions that landed since the previous turn
		// returned, before the new user message.
		if s.tasks != nil {
			if notes := s.tasks.DrainNotifications(); len(notes) > 0 {
				var b strings.Builder
				for i, n := range notes {
					if i > 0 {
						b.WriteString("\n")
					}
					b.WriteString(n.String())
				}
				nm := llm.UserText(b.String())
				s.messages = append(s.messages, nm)
				if s.writer != nil {
					s.writer.RecordMessage(nm, llm.Usage{})
				}
			}
		}
		userMsg := llm.UserText(input)
		s.messages = append(s.messages, userMsg)
		if s.writer != nil {
			s.writer.RecordMessage(userMsg, llm.Usage{})
			ctx = transcript.WithSessionID(ctx, s.sessionID)
		}
		var reminderExtra string
		if s.opts.SystemReminderFunc != nil {
			reminderExtra = s.opts.SystemReminderFunc()
		}
		in := harness.QueryInput{
			Provider:           s.opts.Provider,
			System:             s.system(),
			DynamicBoundary:    s.opts.DynamicBoundary,
			Messages:           s.messages,
			SystemReminder:     buildSystemReminder(reminderExtra),
			Tools:              s.registry,
			DeferredTools:      s.opts.DeferredTools,
			MaxTokens:          s.opts.MaxTokens,
			Temperature:        s.opts.Temperature,
			MaxTurns:           s.opts.MaxTurns,
			MaxDuration:        s.opts.MaxDuration,
			Settlement:         s.opts.Settlement,
			MaxConcurrency:     s.opts.MaxConcurrency,
			WorkingDir:         s.opts.WorkingDir,
			Todos:              s.opts.Todos,
			ToolOutputDir:      s.opts.ToolOutputDir,
			MaxToolOutputChars: s.opts.MaxToolOutputChars,
			Tasks:              s.tasks,
			BashEnv:            s.opts.BashEnv,
			PermissionMode:     s.opts.PermissionMode,
			Allowed:            s.opts.AllowedTools,
			Disallowed:         s.opts.DisallowedTools,
			CanUseTool:         s.opts.CanUseTool,
			Hooks:              s.opts.Hooks,
			Compactor:          s.compactor,
			TokenBudget:        s.opts.TokenBudget,
			EscalateMaxTokens:  s.opts.EscalateMaxTokens,
			NonStreaming:       s.opts.NonStreaming,
		}
		if s.writer != nil {
			in.Recorder = s.writer
		}
		if s.planCtrl != nil {
			in.PermissionModeFunc = s.planCtrl.Mode
		}
		inner := harness.Query(ctx, in, s.opts.Deps)
		for ev, err := range inner {
			if ev.Kind == harness.KindResult && ev.Terminal != nil {
				s.messages = ev.Terminal.Messages
				s.usage = ev.Terminal.Usage
				committed = true
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

// Run is a one-shot convenience: it creates a Session, runs a single prompt to
// completion, and returns the assistant's final text (FR-07.4).
func Run(ctx context.Context, opts Options, input string) (string, error) {
	s := NewSession(opts)
	defer s.Close()
	var text string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			return "", err
		}
		if ev.Kind == harness.KindResult && ev.Terminal != nil {
			text = ev.Terminal.Text
			if ev.Terminal.Err != nil {
				rerr = ev.Terminal.Err
			}
		}
	}
	return text, rerr
}
