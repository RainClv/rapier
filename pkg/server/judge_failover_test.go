package server

import (
	"errors"
	"testing"
	"time"
)

// 6004 额度/频率用尽必须被识别为 quota 类错误（否则会走普通重试白打两次）。
func TestJudgeQuotaExhausted(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{`anthropic: {"code":6004,"msg":"您的使用量已超出频率限制，将在 2026-12-18 14:05:22 UTC+8 重置"}`, true},
		{"anthropic: this model is rate limited on every account; wait for cooldown", true},
		{"quota exceeded for this key", true},
		{"anthropic: overloaded: retry later", true},
		{"context deadline exceeded", false},
		{"connection reset by peer", false},
		{"", false},
	}
	for _, c := range cases {
		var err error
		if c.msg != "" {
			err = errors.New(c.msg)
		}
		if got := judgeQuotaExhausted(err); got != c.want {
			t.Errorf("judgeQuotaExhausted(%q)=%v want %v", c.msg, got, c.want)
		}
	}
	if judgeQuotaExhausted(nil) {
		t.Error("nil error must not be quota-exhausted")
	}
}

// resetAt 在 4 小时内 → 冷却到 resetAt+1min；不在 → 默认 10 分钟。
func TestJudgeCooldownDuration(t *testing.T) {
	soon := time.Now().Add(20 * time.Minute).Unix()
	msg := `anthropic: {"code":6004,"resetAt":` + itoa64(soon) + `}`
	if d := judgeCooldownDuration(errors.New(msg)); d < 15*time.Minute || d > 25*time.Minute {
		t.Errorf("resetAt+20min → cooldown %v want ~21min", d)
	}
	// resetAt 已过期或超过 4 小时 → 默认 10 分钟
	old := time.Now().Add(-time.Hour).Unix()
	if d := judgeCooldownDuration(errors.New(`{"resetAt":` + itoa64(old) + `}`)); d != 10*time.Minute {
		t.Errorf("past resetAt → %v want 10m", d)
	}
	far := time.Now().Add(10 * time.Hour).Unix()
	if d := judgeCooldownDuration(errors.New(`{"resetAt":` + itoa64(far) + `}`)); d != 10*time.Minute {
		t.Errorf("far resetAt → %v want 10m (cap 4h → fallback default)", d)
	}
	if d := judgeCooldownDuration(errors.New("plain timeout")); d != 10*time.Minute {
		t.Errorf("plain error → %v want 10m", d)
	}
	if d := judgeCooldownDuration(nil); d != 10*time.Minute {
		t.Errorf("nil → %v want 10m", d)
	}
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// 冷却表：记一次后 judgeCooldownRemaining > 0；到期后归零并自清理。
func TestJudgeCooldownRemaining(t *testing.T) {
	const id int64 = 99001
	if d := judgeCooldownRemaining(id); d != 0 {
		t.Fatalf("fresh id should have no cooldown, got %v", d)
	}
	judgeCooldown.Store(id, time.Now().Add(2*time.Second))
	if d := judgeCooldownRemaining(id); d <= 0 || d > 3*time.Second {
		t.Fatalf("after store: remaining=%v want ~2s", d)
	}
	judgeCooldown.Store(id, time.Now().Add(-time.Second))
	if d := judgeCooldownRemaining(id); d != 0 {
		t.Fatalf("expired cooldown should read 0, got %v", d)
	}
	if _, ok := judgeCooldown.Load(id); ok {
		t.Fatal("expired entry should be deleted on read")
	}
}
