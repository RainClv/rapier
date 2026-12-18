package intercept

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// 模型超时是最高频的失败（实测 78/247 = 32%），旧实现一次超时即终局并落到
// fail_action。这里锁住重试的全部语义：次数上限、每次独立预算、父 ctx 取消
// 后不再白打外部请求。
func TestReviewWithRetry(t *testing.T) {
	t.Run("first attempt errors, second succeeds", func(t *testing.T) {
		var calls atomic.Int32
		rv := func(ctx context.Context, _ int64, _, _ string, _ ReviewInput) (Decision, error) {
			if calls.Add(1) == 1 {
				return Decision{}, errors.New("boom")
			}
			return Decision{Action: "allow", Message: "ok"}, nil
		}
		i := &Interceptor{}
		dec, err := i.reviewWithRetry(context.Background(), rv, JudgeConfig{TimeoutSeconds: 5}, ReviewInput{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec.Action != "allow" {
			t.Fatalf("Action = %q, want allow", dec.Action)
		}
		if n := calls.Load(); n != 2 {
			t.Fatalf("calls = %d, want 2", n)
		}
	})

	t.Run("both attempts fail returns last error", func(t *testing.T) {
		var calls atomic.Int32
		rv := func(context.Context, int64, string, string, ReviewInput) (Decision, error) {
			calls.Add(1)
			return Decision{}, errors.New("still broken")
		}
		i := &Interceptor{}
		if _, err := i.reviewWithRetry(context.Background(), rv, JudgeConfig{TimeoutSeconds: 5}, ReviewInput{}); err == nil {
			t.Fatal("expected error")
		}
		if n := calls.Load(); n != judgeAttempts {
			t.Fatalf("calls = %d, want %d", n, judgeAttempts)
		}
	})

	t.Run("parent cancelled does not retry", func(t *testing.T) {
		var calls atomic.Int32
		rv := func(context.Context, int64, string, string, ReviewInput) (Decision, error) {
			calls.Add(1)
			return Decision{}, context.Canceled
		}
		i := &Interceptor{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := i.reviewWithRetry(ctx, rv, JudgeConfig{TimeoutSeconds: 5}, ReviewInput{}); err == nil {
			t.Fatal("expected error")
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("calls = %d, want 0 (already cancelled)", n)
		}
	})

	t.Run("each attempt gets its own timeout budget", func(t *testing.T) {
		// 第一次故意拖过 1s 预算（模拟网关抖动），第二次立刻返回裁决。
		// 共用同一个 deadline 的实现会在这里第二次也叫不出来。
		var calls atomic.Int32
		rv := func(ctx context.Context, _ int64, _, _ string, _ ReviewInput) (Decision, error) {
			if calls.Add(1) == 1 {
				select {
				case <-time.After(1500 * time.Millisecond):
				case <-ctx.Done():
				}
				return Decision{}, ctx.Err()
			}
			return Decision{Action: "ask", Message: "second"}, nil
		}
		i := &Interceptor{}
		start := time.Now()
		dec, err := i.reviewWithRetry(context.Background(), rv, JudgeConfig{TimeoutSeconds: 1}, ReviewInput{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec.Action != "ask" {
			t.Fatalf("Action = %q, want ask (retry should have succeeded)", dec.Action)
		}
		if n := calls.Load(); n != 2 {
			t.Fatalf("calls = %d, want 2", n)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("took %v, retry budget looks shared", elapsed)
		}
	})

	t.Run("zero timeout means no deadline", func(t *testing.T) {
		rv := func(ctx context.Context, _ int64, _, _ string, _ ReviewInput) (Decision, error) {
			if _, ok := ctx.Deadline(); ok {
				t.Error("ctx has a deadline although TimeoutSeconds=0")
			}
			return Decision{Action: "deny"}, nil
		}
		i := &Interceptor{}
		if _, err := i.reviewWithRetry(context.Background(), rv, JudgeConfig{}, ReviewInput{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
