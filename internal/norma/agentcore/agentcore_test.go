package agentcore

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RainClv/rapier/internal/norma/harness"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/internal/norma/transcript"
)

// TestNewSessionDoesNotMutateCallerTools is the regression for NewSession's
// append writing into the caller's backing array. When the caller passes a
// slice with spare capacity (common when tools are built by successive
// appends), appending plan/memory/skills/webfetch tools must not overwrite the
// caller's spare slots — another holder of the same array would see corrupt
// tool entries.
func TestNewSessionDoesNotMutateCallerTools(t *testing.T) {
	first := tool.NewSleep()
	// len=1, cap=4: three spare slots that the old code would append into.
	caller := make([]tool.CoreTool, 1, 4)
	caller[0] = first
	sentinel := tool.NewRead()
	callerBacking := caller[:cap(caller)]
	callerBacking[1] = sentinel // a value the caller holds in the spare slot

	_ = NewSession(Options{Tools: caller, EnableWebFetch: true})

	if callerBacking[1] == nil || callerBacking[1].Name() != sentinel.Name() {
		t.Fatalf("NewSession mutated the caller's tool backing array: slot 1 is %q, want %q",
			func() string {
				if callerBacking[1] == nil {
					return "<nil>"
				}
				return callerBacking[1].Name()
			}(), sentinel.Name())
	}
	if len(caller) != 1 {
		t.Fatalf("caller slice length changed: %d", len(caller))
	}
}

// TestMessagesAndUsageForResumeDropsDanglingToolTurn verifies that a trailing
// assistant tool_use (crash mid-tool) is dropped together with its usage, so the
// resumed session's usage stays consistent with its message history.
func TestMessagesAndUsageForResumeDropsDanglingToolTurn(t *testing.T) {
	toolUse := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockToolUse, ID: "call-1", Name: "Bash"},
	}}
	u100 := llm.Usage{InputTokens: 100, OutputTokens: 20}
	u50 := llm.Usage{InputTokens: 50, OutputTokens: 10}
	recs := []transcript.Record{
		{Type: "message", Message: &[]llm.Message{llm.UserText("hi")}[0]},
		{Type: "message", Message: &toolUse, Usage: &u100}, // dangling tool call
		{Type: "message", Message: &[]llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}}[0], Usage: &u50},
		// trailing dangling tool_use with its own usage — must be dropped entirely
		{Type: "message", Message: &[]llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-2"}}}}[0], Usage: &u100},
	}
	msgs, usage := messagesAndUsageForResume(recs)
	if len(msgs) != 3 {
		t.Fatalf("got %d messages, want 3 (trailing tool_use dropped)", len(msgs))
	}
	// u100 for the middle dangling tool call is NOT dropped (it's not trailing;
	// its result may have followed) — only the final trailing one is.
	// Total = u100 (middle assistant) + u50 (done) = 150 input.
	if usage.InputTokens != 150 || usage.OutputTokens != 30 {
		t.Fatalf("usage = %+v, want input=150 output=30 (trailing turn's usage removed)", usage)
	}
}

// TestPromptCancelledContextHasNoSideEffects verifies that calling Prompt with
// an already-cancelled context fires no hooks and emits a single abort result,
// instead of eagerly recording an orphan user message.
type countingHooks struct {
	sessionStart int
	userSubmit   int
}

func (h *countingHooks) FireSessionStart(context.Context) { h.sessionStart++ }
func (h *countingHooks) FireUserPromptSubmit(context.Context, string) string {
	h.userSubmit++
	return ""
}

// HookRunner methods — no-op, only here so countingHooks satisfies Options.Hooks.
func (h *countingHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (h *countingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (h *countingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func assistantTextStream(text string) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func noID() string { return "test-id" }

// TestPromptSideEffectsHappenOnFirstIteration is the regression for the lazy
// iterator: Prompt must not fire hooks, drain notifications, persist, or append
// the user message until the returned iterator is first advanced.
func TestPromptSideEffectsHappenOnFirstIteration(t *testing.T) {
	h := &countingHooks{}
	s := NewSession(Options{
		Hooks: h,
		Deps: harness.QueryDeps{
			CallModel: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return assistantTextStream("ok")
			},
			NewID: noID,
		},
	})

	seq := s.Prompt(context.Background(), "first")
	if h.userSubmit != 0 || len(s.messages) != 0 {
		t.Fatalf("Prompt() itself had side effects: submits=%d msgs=%d", h.userSubmit, len(s.messages))
	}
	for range seq {
	}
	if h.sessionStart != 1 || h.userSubmit != 1 {
		t.Fatalf("hooks not fired on iteration: start=%d submit=%d", h.sessionStart, h.userSubmit)
	}
	if len(s.messages) != 2 {
		t.Fatalf("messages after full iter = %d, want user+assistant (2)", len(s.messages))
	}
}

// TestPromptEarlyBreakRollsBackState verifies the checkpoint fix: a consumer
// that stops before KindResult must not leave the drained user turn or its
// usage in session state.
func TestPromptEarlyBreakRollsBackState(t *testing.T) {
	s := NewSession(Options{
		Deps: harness.QueryDeps{
			CallModel: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return assistantTextStream("this assistant reply will be dropped by an early break")
			},
			NewID: noID,
		},
	})
	s.messages = []llm.Message{llm.UserText("prior")}
	before := append([]llm.Message(nil), s.messages...)

	for ev := range s.Prompt(context.Background(), "dropped") {
		if ev.Kind == harness.KindText {
			break // stop before the terminal result
		}
	}
	if len(s.messages) != len(before) || s.messages[0].Text() != "prior" {
		t.Fatalf("early break leaked messages: %+v", s.messages)
	}
}

// TestPromptEarlyBreakRestoresTaskNotifications verifies that notifications
// drained at the start of a Prompt are put back into the pending queue when
// the consumer stops before KindResult, so the next turn still sees them.
func TestPromptEarlyBreakRestoresTaskNotifications(t *testing.T) {
	s := NewSession(Options{
		Deps: harness.QueryDeps{
			CallModel: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return assistantTextStream("dropped")
			},
			NewID: noID,
		},
	})
	if s.tasks == nil {
		t.Fatal("background tasks unexpectedly disabled")
	}
	defer s.Close()

	task, err := s.tasks.Spawn(tool.SpawnSpec{Command: "echo notify-rollback", Description: "notify test"})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if _, ok := s.tasks.Wait(context.Background(), task.ID, 10*time.Second); !ok {
		t.Fatal("background task did not finish")
	}
	s.tasks.Background(task.ID)

	for ev := range s.Prompt(context.Background(), "drain then break") {
		if ev.Kind == harness.KindText {
			break
		}
	}
	got := s.tasks.DrainNotifications()
	if len(got) != 1 || got[0].TaskID != task.ID {
		t.Fatalf("notification not restored after early break: %+v", got)
	}
}

// TestPromptEarlyBreakTruncatesTranscript verifies that the user message and
// any partial records written during an aborted turn are removed from the
// transcript file, and that the next full turn chains after the prior record.
func TestPromptEarlyBreakTruncatesTranscript(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	path := store.MainPath("transcript-rollback")
	prior := transcript.Record{Type: "message", Message: &[]llm.Message{llm.UserText("prior")}[0]}
	prior.UUID = "prior-uuid"
	if err := store.Append(path, prior); err != nil {
		t.Fatalf("seed transcript: %v", err)
	}
	s := NewSession(Options{
		Transcript: store,
		SessionID:  "transcript-rollback",
		Deps: harness.QueryDeps{
			CallModel: func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				return assistantTextStream("partial answer")
			},
			NewID: noID,
		},
	})
	defer s.Close()
	if err := s.Resume("transcript-rollback"); err != nil {
		t.Fatalf("resume: %v", err)
	}

	for ev := range s.Prompt(context.Background(), "aborted") {
		if ev.Kind == harness.KindText {
			break
		}
	}
	recs, err := store.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(recs) != 1 || recs[0].UUID != "prior-uuid" {
		t.Fatalf("aborted turn left records on disk: %+v", recs)
	}
	if len(s.messages) != 1 || s.messages[0].Text() != "prior" {
		t.Fatalf("aborted turn left messages in memory: %+v", s.messages)
	}

	// A subsequent full turn must chain after the prior record, not the rolled-back tail.
	for range s.Prompt(context.Background(), "kept") {
	}
	recs, err = store.Load(path)
	if err != nil {
		t.Fatalf("load after full turn: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records after full turn, want 3 (prior + user + assistant)", len(recs))
	}
	if recs[1].ParentUUID != "prior-uuid" {
		t.Fatalf("first record of next turn parent = %q, want prior-uuid", recs[1].ParentUUID)
	}
}

// TestPromptCancelledBeforeIterationIsInert verifies that cancelling the
// context after Prompt returns but before the consumer ranges fires nothing.
func TestPromptCancelledBeforeIterationIsInert(t *testing.T) {
	h := &countingHooks{}
	s := NewSession(Options{Hooks: h})
	ctx, cancel := context.WithCancel(context.Background())
	seq := s.Prompt(ctx, "cancelled before range")
	cancel()

	events := 0
	for ev := range seq {
		events++
		if ev.Kind != harness.KindResult || ev.Terminal == nil || ev.Terminal.Err == nil {
			t.Fatalf("want single abort result, got kind=%v terminal=%+v", ev.Kind, ev.Terminal)
		}
	}
	if events != 1 {
		t.Fatalf("got %d events, want 1", events)
	}
	if h.sessionStart != 0 || h.userSubmit != 0 || len(s.messages) != 0 {
		t.Fatalf("cancelled iterator had side effects: start=%d submit=%d msgs=%d", h.sessionStart, h.userSubmit, len(s.messages))
	}
}

// TestResumeCrossSessionIDRebuildsTaskManager verifies that resuming into a
// different session id swaps the task manager to that id's directory instead of
// keeping the old session's manager (which would misfile task output and notices).
func TestResumeCrossSessionIDRebuildsTaskManager(t *testing.T) {
	base := t.TempDir()
	store := transcript.NewStore(base)
	oldID, newIDVal := "old-session", "new-session"
	if err := os.MkdirAll(filepath.Join(os.TempDir(), "norma", oldID, "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(filepath.Join(os.TempDir(), "norma", oldID))
	defer os.RemoveAll(filepath.Join(os.TempDir(), "norma", newIDVal))

	s := NewSession(Options{
		Transcript: store,
		SessionID:  oldID,
	})
	if s.tasks == nil {
		t.Fatal("background tasks unexpectedly disabled; set AGENT_CORE_DISABLE_BACKGROUND_TASKS=0")
	}
	oldManager := s.tasks
	oldDir := oldManager.Dir()
	if !strings.Contains(oldDir, oldID) {
		t.Fatalf("old manager dir %q does not contain old id", oldDir)
	}

	if err := s.Resume(newIDVal); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if s.tasks == nil || s.tasks == oldManager {
		t.Fatalf("task manager was not rebuilt across session id change")
	}
	if got := s.tasks.Dir(); !strings.Contains(got, newIDVal) || strings.Contains(got, oldID) {
		t.Fatalf("new manager dir %q does not belong to new session", got)
	}
	if s.SessionID() != newIDVal {
		t.Fatalf("SessionID = %q, want %q", s.SessionID(), newIDVal)
	}
}

func TestPromptCancelledContextHasNoSideEffects(t *testing.T) {
	h := &countingHooks{}
	s := NewSession(Options{Hooks: h})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	events := 0
	for ev, err := range s.Prompt(ctx, "should not be recorded") {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		events++
		if ev.Kind != harness.KindResult || ev.Terminal == nil {
			t.Fatalf("want a single abort result, got kind=%v", ev.Kind)
		}
		if ev.Terminal.Err == nil {
			t.Fatal("abort terminal must carry the context error")
		}
	}
	if events != 1 {
		t.Fatalf("got %d events, want 1", events)
	}
	if h.sessionStart != 0 || h.userSubmit != 0 {
		t.Fatalf("hooks fired on cancelled ctx: start=%d submit=%d", h.sessionStart, h.userSubmit)
	}
	if len(s.messages) != 0 {
		t.Fatalf("cancelled prompt appended %d messages, want 0", len(s.messages))
	}
}
