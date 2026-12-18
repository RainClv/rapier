package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RainClv/rapier/internal/norma/llm"
)

// 裁判请求体的三个不变量，随每次工具调用发送，全部直接影响成本与时延：
//  1. system 首块必须带 cache_control（否则 5KB 静态提示词每调全量重发，
//     实测 cache_read 恒为 0）；
//  2. output_config.effort 必须是本次请求下发的值（judge 默认 low，避免跟着
//     profile 的 max 付满额推理延迟）；
//  3. thinking 必须是 disabled（强制推理的模型会把 JSON 挤到截断）。
//
// 用 httptest 拦截真实出站请求体来断言，而不是测 buildBody 这类内部函数——
// 这些不变量是「发到网关上」的契约，在最后一步验证才不会被中间的拷贝改回去。
func TestJudgeRequestBodyContract(t *testing.T) {
	cases := []struct {
		name       string
		effort     string
		wantEffort string // "" = 不应出现 output_config
	}{
		{"judge default low", "low", "low"},
		{"inherit disabled", "off", ""},
		{"explicit high", "high", "high"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(body, &got)
				w.Header().Set("content-type", "text/event-stream")
				// 最小合法 SSE：一段 text_delta + message_stop。
				_, _ = io.WriteString(w, "event: content_block_delta\n"+
					"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"{\\\"decision\\\":\\\"allow\\\",\\\"comment\\\":\\\"x\\\"}\"}}\n\n")
				_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			}))
			defer srv.Close()

			prov, err := llm.NewProvider(llm.Config{
				Format:          llm.FormatAnthropic,
				BaseURL:         srv.URL,
				APIKey:          "test",
				Model:           "judge-model",
				ReasoningEffort: "max", // profile 配的是 max：正好验证覆盖是否生效
			})
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}

			text, _, err := streamCollectText(context.Background(), prov, "STATIC SYSTEM PROMPT", "USER", 64, c.effort)
			if err != nil {
				t.Fatalf("streamCollectText: %v", err)
			}
			if text == "" {
				t.Fatal("empty completion text")
			}

			// ① system 缓存断点
			sys, _ := got["system"].([]any)
			if len(sys) == 0 {
				t.Fatal("system prompt missing")
			}
			first, _ := sys[0].(map[string]any)
			if _, ok := first["cache_control"]; !ok {
				t.Errorf("system[0] has no cache_control; body=%v", got["system"])
			}

			// ② effort 覆盖
			oc, hasOC := got["output_config"].(map[string]any)
			if c.wantEffort == "" {
				if hasOC {
					t.Errorf("output_config must be absent when effort=off, got %v", oc)
				}
			} else {
				if !hasOC {
					t.Fatalf("output_config missing, want effort=%s", c.wantEffort)
				}
				if gotEffort, _ := oc["effort"].(string); gotEffort != c.wantEffort {
					t.Errorf("output_config.effort = %q, want %q", gotEffort, c.wantEffort)
				}
			}

			// ③ thinking disabled
			th, ok := got["thinking"].(map[string]any)
			if !ok || th["type"] != "disabled" {
				t.Errorf("thinking = %v, want {type:disabled}", got["thinking"])
			}
		})
	}
}
