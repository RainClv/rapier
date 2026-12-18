package compaction

import (
	"context"
	"errors"
	"testing"

	"github.com/RainClv/rapier/internal/norma/llm"
)

func testMessages(n int) []llm.Message {
	msgs := make([]llm.Message, n)
	for i := range msgs {
		msgs[i] = llm.UserText("message " + string(rune('a'+i)))
	}
	return msgs
}

// TestCancelledSummarizeDoesNotTripCompactor is the regression for cancelled
// requests permanently short-circuiting AutoCompact: three ctx-cancelled
// summarize calls used to count as three real failures and set c.tripped=true,
// so a later, healthy prompt could never compact again.
func TestCancelledSummarizeDoesNotTripCompactor(t *testing.T) {
	c := New(Config{KeepRecent: 2}, func(ctx context.Context, msgs []llm.Message) (string, error) {
		return "", context.Canceled
	})
	msgs := testMessages(4)
	for i := 0; i < maxAutoCompactFails+2; i++ {
		c.autoCompact(context.Background(), msgs, 0, "test", false)
	}
	if c.tripped {
		t.Fatal("compactor tripped after cancelled summarize calls")
	}
	if c.failures != 0 {
		t.Fatalf("failures = %d, want 0 (cancellation must not count)", c.failures)
	}

	// A healthy summarizer on a fresh ctx still works after cancellations.
	c.summarize = func(ctx context.Context, msgs []llm.Message) (string, error) {
		return "a compact summary", nil
	}
	_, ok := c.autoCompact(context.Background(), msgs, 0, "test", false)
	if !ok {
		t.Fatal("AutoCompact did not recover after cancelled attempts")
	}
}

func TestRealSummarizeErrorsStillTripCompactor(t *testing.T) {
	c := New(Config{KeepRecent: 2}, func(ctx context.Context, msgs []llm.Message) (string, error) {
		return "", errors.New("summarizer backend down")
	})
	msgs := testMessages(4)
	for i := 0; i < maxAutoCompactFails; i++ {
		c.autoCompact(context.Background(), msgs, 0, "test", false)
	}
	if !c.tripped {
		t.Fatal("compactor should trip after repeated genuine summarizer errors")
	}
}

func TestAutoCompactSkipsOnCancelledContext(t *testing.T) {
	called := false
	c := New(Config{KeepRecent: 2}, func(ctx context.Context, msgs []llm.Message) (string, error) {
		called = true
		return "summary", nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.autoCompact(ctx, testMessages(4), 0, "test", false)
	if called {
		t.Fatal("summarizer must not run on an already-cancelled context")
	}
	if c.failures != 0 {
		t.Fatalf("failures = %d, want 0", c.failures)
	}
}
