package llm

import (
	"strings"
	"testing"
)

// TestAnthropicMessageDeltaCarriesFinalUsage 锁住 Anthropic 流式 usage 的两种网关行为：
//   - deveco：message_start 给 input_tokens、cache_read=0；message_delta 才给 cache_read=3693
//   - hy4flash-free：message_start 全 0；message_delta 才给 input_tokens=3620、output_tokens=1571
//
// 旧实现 message_delta 只取 OutputTokens，导致 hy4flash 输入恒 0、deveco 缓存命中恒 0。
func TestAnthropicMessageDeltaCarriesFinalUsage(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want Usage
	}{
		{
			name: "deveco cache_read only in delta",
			raw: `{"type":"message_start","message":{"usage":{"input_tokens":3694,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}`,
			want: Usage{InputTokens: 3694, OutputTokens: 0, CacheReadTokens: 0, CacheWriteTokens: 0},
		},
		{
			name: "hy4flash input only in delta",
			raw: `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":3620,"output_tokens":1571,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}`,
			want: Usage{InputTokens: 3620, OutputTokens: 1571},
		},
	}
	for _, c := range cases {
		ev, ok, err := parseAnthropicFrame(c.raw)
		if err != nil || !ok {
			t.Fatalf("%s: parse err=%v ok=%v", c.name, err, ok)
		}
		if ev.Usage != c.want {
			t.Errorf("%s: usage=%+v want %+v", c.name, ev.Usage, c.want)
		}
	}
}

// TestAnthropicStreamFoldsDeltaWithoutDoubleCount 模拟完整 SSE 流：
// message_start 已报输入，message_delta 再报同一总量（含缓存）——累加后必须是单份。
func TestAnthropicStreamFoldsDeltaWithoutDoubleCount(t *testing.T) {
	// deveco 实际序列：start 报 input=3694/out=0/cache=0；delta 报 input=3694/out=62/cache=3693
	start := `{"type":"message_start","message":{"usage":{"input_tokens":3694,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}`
	delta := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":3694,"output_tokens":62,"cache_read_input_tokens":3693,"cache_creation_input_tokens":0}}`
	acc := NewAccumulator()
	var startInput Usage
	for _, raw := range []string{start, delta} {
		ev, ok, err := parseAnthropicFrame(raw)
		if err != nil || !ok {
			t.Fatalf("parse: %v %v", err, ok)
		}
		switch ev.Type {
		case SEMessageStart:
			startInput = ev.Usage
		case SEMessageDelta:
			snap := ev.Usage
			ev.Usage = Usage{
				InputTokens:      maxInt(0, snap.InputTokens-startInput.InputTokens),
				OutputTokens:     snap.OutputTokens,
				CacheReadTokens:  maxInt(0, snap.CacheReadTokens-startInput.CacheReadTokens),
				CacheWriteTokens: maxInt(0, snap.CacheWriteTokens-startInput.CacheWriteTokens),
			}
		}
		acc.Add(ev)
	}
	// 输入侧：start 3694 + delta 补差 0 = 3694（不是 7388）
	if acc.Usage.InputTokens != 3694 {
		t.Errorf("input=%d want 3694 (no double count)", acc.Usage.InputTokens)
	}
	if acc.Usage.OutputTokens != 62 {
		t.Errorf("output=%d want 62", acc.Usage.OutputTokens)
	}
	if acc.Usage.CacheReadTokens != 3693 {
		t.Errorf("cache_read=%d want 3693 (delta snapshot fills the gap)", acc.Usage.CacheReadTokens)
	}
}

// TestAnthropicStreamHy4FlashStartZero 验证 message_start 全 0 时 delta 输入被完整记账。
func TestAnthropicStreamHy4FlashStartZero(t *testing.T) {
	start := `{"type":"message_start","message":{"usage":{"input_tokens":0,"output_tokens":0}}}`
	delta := `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":3620,"output_tokens":1571,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}`
	acc := NewAccumulator()
	var startInput Usage
	for _, raw := range []string{start, delta} {
		ev, ok, err := parseAnthropicFrame(raw)
		if err != nil || !ok {
			t.Fatalf("parse: %v %v", err, ok)
		}
		switch ev.Type {
		case SEMessageStart:
			startInput = ev.Usage
		case SEMessageDelta:
			snap := ev.Usage
			ev.Usage = Usage{
				InputTokens:      maxInt(0, snap.InputTokens-startInput.InputTokens),
				OutputTokens:     snap.OutputTokens,
				CacheReadTokens:  maxInt(0, snap.CacheReadTokens-startInput.CacheReadTokens),
				CacheWriteTokens: maxInt(0, snap.CacheWriteTokens-startInput.CacheWriteTokens),
			}
		}
		acc.Add(ev)
	}
	if acc.Usage.InputTokens != 3620 {
		t.Errorf("input=%d want 3620 (delta fills zero start)", acc.Usage.InputTokens)
	}
	if acc.Usage.OutputTokens != 1571 {
		t.Errorf("output=%d want 1571", acc.Usage.OutputTokens)
	}
}

var _ = strings.TrimSpace
