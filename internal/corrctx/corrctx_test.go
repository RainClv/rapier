package corrctx

import (
	"context"
	"testing"
)

func TestForIntent(t *testing.T) {
	cases := []struct {
		name     string
		taskID   string
		intentID int64
		want     string
	}{
		{"空任务", "", 7, ""},
		{"无意图", "42", 0, "task:42"},
		{"负意图", "42", -1, "task:42"},
		{"有意图", "42", 7, "task:42/intent:7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ForIntent(c.taskID, c.intentID); got != c.want {
				t.Fatalf("ForIntent(%q,%d)=%q, want %q", c.taskID, c.intentID, got, c.want)
			}
		})
	}
}

func TestTaskIDFromCorrelation(t *testing.T) {
	cases := []struct {
		corr string
		want int64
	}{
		{"task:42", 42},
		{"task:42/intent:7", 42},
		{"task:1/intent:999", 1},
		{"", 0},
		{"42", 0},
		{"intent:7", 0},
		{"task:", 0},
		{"task:abc", 0},
		{"task:-3", 0},
		{"task:0", 0},
		{"task:42/intent:", 42},
	}
	for _, c := range cases {
		t.Run(c.corr, func(t *testing.T) {
			if got := TaskIDFromCorrelation(c.corr); got != c.want {
				t.Fatalf("TaskIDFromCorrelation(%q)=%d, want %d", c.corr, got, c.want)
			}
		})
	}
}

func TestCorrelationContext(t *testing.T) {
	if got := CorrelationFrom(context.Background()); got != "" {
		t.Fatalf("空 ctx 应返回空串，得到 %q", got)
	}
	if got := CorrelationFrom(nil); got != "" {
		t.Fatalf("nil ctx 应返回空串，得到 %q", got)
	}
	ctx := WithCorrelation(context.Background(), "task:42/intent:7")
	if got := CorrelationFrom(ctx); got != "task:42/intent:7" {
		t.Fatalf("取回 %q", got)
	}
	if got := WithCorrelation(ctx, ""); got != ctx {
		t.Fatalf("空 id 的 WithCorrelation 应是 no-op")
	}
}

func TestHeaderValue(t *testing.T) {
	head := "GET / HTTP/1.1\r\nHost: example.com\r\n" +
		"x-rapier-correlation : task:42/intent:7 \r\n" +
		"X-Other: keep\r\n"
	if got := HeaderValue(head); got != "task:42/intent:7" {
		t.Fatalf("HeaderValue=%q", got)
	}
	if got := HeaderValue("Host: example.com\n"); got != "" {
		t.Fatalf("无关联头应返回空串，得到 %q", got)
	}
}

func TestHeadHasCorrelation(t *testing.T) {
	head := "GET / HTTP/1.1\nX-Rapier-Correlation: task:42/intent:7\n"
	if !HeadHasCorrelation(head, "task:42/intent:7") {
		t.Fatal("应匹配")
	}
	if HeadHasCorrelation(head, "task:42/intent:8") {
		t.Fatal("不同意图不应匹配")
	}
	if HeadHasCorrelation(head, "") {
		t.Fatal("空 want 不应匹配非空头")
	}
}

// ForIntent 的输出必须能被 TaskIDFromCorrelation 无损反解——这是证据绑定
// 防跨任务乱绑的基础。
func TestRoundTrip(t *testing.T) {
	for _, intentID := range []int64{0, 1, 7, 9999} {
		corr := ForIntent("12345", intentID)
		if got := TaskIDFromCorrelation(corr); got != 12345 {
			t.Fatalf("round trip %q 反解为 %d", corr, got)
		}
	}
}
