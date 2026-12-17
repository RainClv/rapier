package llm

// geminiProvider speaks Google's native Gemini API (generativelanguage.googleapis.com),
// not an OpenAI-compatible gateway. Its wire shape differs from the other three
// adapters in four ways that matter to the harness:
//
//   - system prompt is a top-level `systemInstruction` object (not a message,
//     not a `system` array);
//   - history is `contents[]` with roles "user"/"model", and each turn's `parts[]`
//     is a union of text / thought / functionCall / functionResponse;
//   - a functionCall carries NO id — only a name. The neutral model needs an ID
//     to pair tool_use with tool_result, so we mint a deterministic one and
//     recover the name from the earlier tool_use block when replaying results;
//   - a functionResponse must be emitted under role "user" and its `response`
//     must be an object (Gemini rejects a bare string), so tool output text is
//     wrapped as {"result": "..."}.
//
// Streaming is `streamGenerateContent?alt=sse`: every SSE data frame is a whole
// GenerateContentResponse with partial `candidates[].content.parts[]`, not a
// named event stream. Everything is translated to the same neutral events, so
// the agent loop is unchanged.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strconv"
	"strings"
)

const geminiDefaultBaseURL = "https://generativelanguage.googleapis.com/v1beta"

type geminiProvider struct{ cfg Config }

// ---- request ----

type geminiReq struct {
	SystemInstruction *geminiContent  `json:"systemInstruction,omitempty"`
	Contents          []geminiContent `json:"contents"`
	Tools             []geminiTool    `json:"tools,omitempty"`
	GenerationConfig  geminiGenConfig `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string          `json:"text,omitempty"`
	Thought          bool            `json:"thought,omitempty"`
	FunctionCall     *geminiFuncCall `json:"functionCall,omitempty"`
	FunctionResponse *geminiFuncResp `json:"functionResponse,omitempty"`
}

type geminiFuncCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

type geminiFuncResp struct {
	Name     string         `json:"name"`
	Response map[string]any `json:"response"`
}

type geminiTool struct {
	FunctionDeclarations []geminiFuncDecl `json:"functionDeclarations,omitempty"`
}

type geminiFuncDecl struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type geminiGenConfig struct {
	MaxOutputTokens int      `json:"maxOutputTokens,omitempty"`
	Temperature     *float64 `json:"temperature,omitempty"`
	StopSequences   []string `json:"stopSequences,omitempty"`
}

func (p *geminiProvider) endpoint(stream bool) string {
	base := strings.TrimRight(p.cfg.BaseURL, "/")
	if base == "" {
		base = geminiDefaultBaseURL
	}
	suffix := ":generateContent"
	if stream {
		suffix = ":streamGenerateContent?alt=sse"
	}
	return base + "/models/" + p.cfg.Model + suffix
}

func (p *geminiProvider) setHeaders(r *http.Request) {
	r.Header.Set("content-type", "application/json")
	// Gemini 原生鉴权用 x-goog-api-key；不要伪装成 Bearer——那只在 OpenAI
	// 兼容网关上成立，原生端点会直接 401。
	r.Header.Set("x-goog-api-key", p.cfg.APIKey)
}

func (p *geminiProvider) buildBody(req CompletionRequest) ([]byte, error) {
	body := geminiReq{
		Contents: toGeminiContents(req.Messages),
		GenerationConfig: geminiGenConfig{
			MaxOutputTokens: req.MaxTokens,
			Temperature:     req.Temperature,
			StopSequences:   req.Stop,
		},
	}
	if sys := joinSystem(req.System); sys != "" {
		body.SystemInstruction = &geminiContent{Parts: []geminiPart{{Text: sys}}}
	}
	for _, t := range req.Tools {
		body.Tools = append(body.Tools, geminiTool{FunctionDeclarations: []geminiFuncDecl{{
			Name: t.Name, Description: t.Description, Parameters: t.InputSchema,
		}}})
	}
	return json.Marshal(body)
}

// toGeminiContents flattens neutral messages into Gemini contents[]. Each
// tool_use becomes a "model" turn with a functionCall part; each tool_result
// becomes a "user" turn with a functionResponse part (Gemini's hard rule).
// Thinking blocks are dropped on replay, matching the other adapters'
// behaviour and avoiding echoing provider-specific reasoning state.
func toGeminiContents(msgs []Message) []geminiContent {
	// Gemini functionCall has no id, so a neutral tool_result only carries the
	// minted id. Recover the function name from the earlier tool_use block.
	names := map[string]string{}
	for _, m := range msgs {
		for _, b := range m.Content {
			if b.Type == BlockToolUse && b.Name != "" {
				names[b.ID] = b.Name
			}
		}
	}
	var out []geminiContent
	appendText := func(role, text string) {
		if text == "" {
			return
		}
		out = append(out, geminiContent{Role: role, Parts: []geminiPart{{Text: text}}})
	}
	for _, m := range msgs {
		role := "user"
		if m.Role == RoleAssistant {
			role = "model"
		}
		var text strings.Builder
		flush := func() {
			if s := text.String(); s != "" {
				appendText(role, s)
				text.Reset()
			}
		}
		for _, b := range m.Content {
			switch b.Type {
			case BlockText:
				text.WriteString(b.Text)
			case BlockThinking:
				// deliberately not replayed
			case BlockToolUse:
				flush()
				args := map[string]any{}
				if s := strings.TrimSpace(string(b.Input)); s != "" && s != "{}" {
					_ = json.Unmarshal([]byte(s), &args)
				}
				out = append(out, geminiContent{Role: "model", Parts: []geminiPart{{
					FunctionCall: &geminiFuncCall{Name: b.Name, Args: args},
				}}})
			case BlockToolResult:
				flush()
				name := names[b.ToolUseID]
				if name == "" {
					name = b.ToolUseID
				}
				out = append(out, geminiContent{Role: "user", Parts: []geminiPart{{
					FunctionResponse: &geminiFuncResp{
						Name:     name,
						Response: map[string]any{"result": flattenText(b.Content)},
					},
				}}})
			}
		}
		flush()
	}
	return out
}

// ---- response (shared by stream and non-stream) ----

type geminiResp struct {
	Candidates []struct {
		Content struct {
			Role  string `json:"role"`
			Parts []struct {
				Text         string `json:"text"`
				Thought      bool   `json:"thought"`
				FunctionCall *struct {
					Name string         `json:"name"`
					Args map[string]any `json:"args"`
				} `json:"functionCall"`
			} `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	UsageMetadata *struct {
		PromptTokenCount        int `json:"promptTokenCount"`
		CandidatesTokenCount    int `json:"candidatesTokenCount"`
		CachedContentTokenCount int `json:"cachedContentTokenCount"`
		ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
	Error *struct {
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

func (r geminiResp) checkError() error {
	if r.Error == nil {
		return nil
	}
	msg := r.Error.Message
	if r.Error.Status != "" {
		msg = r.Error.Status + ": " + msg
	}
	return fmt.Errorf("gemini: %s", msg)
}

func (r geminiResp) usage() Usage {
	var u Usage
	if r.UsageMetadata == nil {
		return u
	}
	u.InputTokens = r.UsageMetadata.PromptTokenCount
	u.OutputTokens = r.UsageMetadata.CandidatesTokenCount
	u.CacheReadTokens = r.UsageMetadata.CachedContentTokenCount
	u.ReasoningTokens = r.UsageMetadata.ThoughtsTokenCount
	return u
}

// mapGeminiFinish maps Gemini's finishReason to the harness' stop vocabulary.
func mapGeminiFinish(reason string, hasToolCall bool) string {
	if hasToolCall {
		return "tool_use"
	}
	switch strings.ToUpper(reason) {
	case "MAX_TOKENS":
		return "max_tokens"
	case "SAFETY", "RECITATION":
		return "safety"
	case "STOP":
		return "end_turn"
	case "":
		return ""
	default:
		return "stop"
	}
}

func mintGeminiToolID(name string, seq int) string {
	return "gemini-" + name + "-" + strconv.Itoa(seq)
}

// ---- streaming ----

func (p *geminiProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		body, err := p.buildBody(req)
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		resp, err := doStream(ctx, p.cfg, p.endpoint(true), body, func(r *http.Request) {
			p.setHeaders(r)
			r.Header.Set("accept", "text/event-stream")
		}, "gemini")
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		defer resp.Body.Close()

		scan := newSSEScanner(resp.Body)
		seq := 0
		started := false
		var stop string
		var usage Usage
		for {
			_, data, serr := scan.next()
			if serr == io.EOF {
				break
			}
			if serr != nil {
				yield(StreamEvent{}, serr)
				return
			}
			if strings.TrimSpace(data) == "" {
				continue
			}
			var frame geminiResp
			if err := json.Unmarshal([]byte(data), &frame); err != nil {
				continue // tolerate keepalives / non-JSON frames
			}
			if err := frame.checkError(); err != nil {
				yield(StreamEvent{}, err)
				return
			}
			if !started {
				started = true
				if !yield(StreamEvent{Type: SEMessageStart, Usage: frame.usage()}, nil) {
					return
				}
			}
			usage.Add(frame.usage())
			for _, cand := range frame.Candidates {
				hasCall := false
				for _, part := range cand.Content.Parts {
					switch {
					case part.FunctionCall != nil:
						hasCall = true
						seq++
						id := mintGeminiToolID(part.FunctionCall.Name, seq)
						if !yield(StreamEvent{Type: SEToolUseStart, ToolID: id, ToolName: part.FunctionCall.Name}, nil) {
							return
						}
						args, _ := json.Marshal(part.FunctionCall.Args)
						if string(args) == "null" || string(args) == "" {
							args = []byte("{}")
						}
						if !yield(StreamEvent{Type: SEToolInputJSON, Text: string(args)}, nil) {
							return
						}
					case part.Thought:
						if part.Text != "" {
							if !yield(StreamEvent{Type: SEThinkingDelta, Text: part.Text}, nil) {
								return
							}
						}
					case part.Text != "":
						if !yield(StreamEvent{Type: SETextDelta, Text: part.Text}, nil) {
							return
						}
					}
				}
				if r := mapGeminiFinish(cand.FinishReason, hasCall); r != "" {
					stop = r
				}
			}
		}
		if !yield(StreamEvent{Type: SEMessageDelta, StopReason: stop, Usage: usage}, nil) {
			return
		}
		yield(StreamEvent{Type: SEMessageStop}, nil)
	}
}

// ---- non-streaming ----

func (p *geminiProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	body, err := p.buildBody(req)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	resp, err := doStream(ctx, p.cfg, p.endpoint(false), body, func(r *http.Request) {
		p.setHeaders(r)
		r.Header.Set("accept", "application/json")
	}, "gemini")
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	return parseGeminiResponse(raw)
}

func parseGeminiResponse(raw []byte) (Message, string, Usage, error) {
	var r geminiResp
	if err := json.Unmarshal(raw, &r); err != nil {
		return Message{}, "", Usage{}, fmt.Errorf("gemini: decode response: %w (body: %s)", err, truncate(string(raw), 500))
	}
	if err := r.checkError(); err != nil {
		return Message{}, "", Usage{}, err
	}
	usage := r.usage()
	if len(r.Candidates) == 0 {
		return Message{}, "", usage, fmt.Errorf("gemini: empty response (no candidates; body: %s)", truncate(string(raw), 500))
	}
	cand := r.Candidates[0]
	var blocks []ContentBlock
	hasCall := false
	for i, part := range cand.Content.Parts {
		switch {
		case part.FunctionCall != nil:
			hasCall = true
			args, _ := json.Marshal(part.FunctionCall.Args)
			if string(args) == "null" || string(args) == "" {
				args = []byte("{}")
			}
			blocks = append(blocks, ContentBlock{
				Type: BlockToolUse, ID: mintGeminiToolID(part.FunctionCall.Name, i+1),
				Name: part.FunctionCall.Name, Input: args,
			})
		case part.Thought:
			if part.Text != "" {
				blocks = append(blocks, ContentBlock{Type: BlockThinking, Thinking: part.Text})
			}
		case part.Text != "":
			blocks = append(blocks, TextBlock(part.Text))
		}
	}
	return Message{Role: RoleAssistant, Content: blocks}, mapGeminiFinish(cand.FinishReason, hasCall), usage, nil
}
