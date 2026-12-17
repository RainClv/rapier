package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/RainClv/rapier/internal/norma/permission"
)

// Deferred tools: a mechanism to keep a tool callable while withholding its schema
// from the model's tool list (saving context tokens). Only the tool NAME surfaces
// (via RenderDeferredToolsBlock, placed by the host in the cached system prompt).
// The model discovers a deferred tool's schema with SearchExtraTools, then invokes
// it with ExecuteExtraTool. Both access tools stay in the model's list (never
// deferred).

// Fixed names of the two always-loaded access tools.
const (
	SearchExtraToolsName = "SearchExtraTools"
	ExecuteExtraToolName = "ExecuteExtraTool"
	// searchExtraTopN：BM25 召回上限。工具面本来就小（延迟工具十余条），
	// 取 8 足以覆盖，再多会重新撑大选择空间。
	searchExtraTopN = 8
)

// UnlockSet is a session-scoped, concurrency-safe set of deferred-tool names that
// are currently callable via ExecuteExtraTool. Globally-available deferred tools
// are seeded at construction; skill-gated ones are added at runtime when their
// skill loads. Withholding the schema (deferred) is separate from gating the call
// (unlock): a name may be listed yet locked until its skill is invoked.
type UnlockSet struct {
	mu    sync.RWMutex
	names map[string]bool
}

// NewUnlockSet builds an unlock set seeded with the given tool names.
func NewUnlockSet(initial ...string) *UnlockSet {
	s := &UnlockSet{names: make(map[string]bool, len(initial))}
	for _, n := range initial {
		s.names[n] = true
	}
	return s
}

// Add unlocks the given tool names (idempotent).
func (s *UnlockSet) Add(names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		s.names[n] = true
	}
}

// Has reports whether name is currently unlocked (callable).
func (s *UnlockSet) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}

// List returns the unlocked names, sorted.
func (s *UnlockSet) List() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.names))
	for n := range s.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// RenderDeferredToolsBlock renders the <available-deferred-tools> block: the given
// tool names (one per line, sorted) plus the fixed usage instruction. Returns "" if
// names is empty. Hosts place this in the CACHED system-prompt prefix (a SystemPrompt
// segment before DynamicBoundary) — see design doc §2.1 / C1.
func RenderDeferredToolsBlock(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString("<available-deferred-tools>\n")
	for _, n := range sorted {
		b.WriteString(n)
		b.WriteByte('\n')
	}
	b.WriteString("</available-deferred-tools>\n")
	b.WriteString("IMPORTANT: The tools listed above are deferred — they are NOT in your tool list. ")
	b.WriteString("To use one you MUST first discover it via " + SearchExtraToolsName +
		" (returns its schema), then invoke it via " + ExecuteExtraToolName + ".\n")
	b.WriteString("Tool priority: use core tools for core tasks (e.g. bash/curl for HTTP); " +
		"only use " + ExecuteExtraToolName + " for a deferred tool when the task truly needs it.")
	return b.String()
}

// bm25Tokens 把工具名/描述切成检索词。ASCII 按非字母数字切（waf_probe → waf/probe），
// 中文按单字 + 相邻二字词切——这样"子域枚举"既能命中"子域"也能命中"枚举"，
// 不需要 embedding，也不依赖任何外部分词库。
func bm25Tokens(s string) []string {
	s = strings.ToLower(strings.ReplaceAll(s, "__", " "))
	var out []string
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		runes := []rune(field)
		ascii := true
		for _, r := range runes {
			if r > unicode.MaxASCII {
				ascii = false
				break
			}
		}
		if ascii {
			out = append(out, string(runes))
			continue
		}
		for i, r := range runes {
			out = append(out, string(r))
			if i+1 < len(runes) {
				out = append(out, string(runes[i:i+2]))
			}
		}
	}
	return out
}

// bm25Rank 对候选工具按 BM25 相关度排序（k1=1.5, b=0.75），只返回至少命中一个
// 查询词的项。排序完全由语料与查询决定：分数降序、同分按工具名字典序，可复算。
// 这是 P2-6 的无 embedding 解法：BM25 负责"相关度"，不引入向量库。
func bm25Rank(query string, candidates []CoreTool, limit int) []CoreTool {
	q := bm25Tokens(query)
	if len(q) == 0 || len(candidates) == 0 {
		return nil
	}
	docs := make([][]string, len(candidates))
	df := map[string]int{}
	for i, t := range candidates {
		docs[i] = bm25Tokens(t.Name() + " " + t.Description())
		seen := map[string]bool{}
		for _, tok := range docs[i] {
			if !seen[tok] {
				seen[tok] = true
				df[tok]++
			}
		}
	}
	n := float64(len(candidates))
	avgdl := 0.0
	for _, d := range docs {
		avgdl += float64(len(d))
	}
	avgdl /= n
	const k1, b = 1.5, 0.75
	type scored struct {
		tool  CoreTool
		score float64
	}
	ranked := make([]scored, 0, len(candidates))
	for i, t := range candidates {
		tf := map[string]int{}
		for _, tok := range docs[i] {
			tf[tok]++
		}
		score := 0.0
		for _, tok := range q {
			f := float64(tf[tok])
			if f == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[tok])+0.5)/(float64(df[tok])+0.5))
			dl := float64(len(docs[i]))
			score += idf * (f * (k1 + 1)) / (f + k1*(1-b+b*dl/avgdl))
		}
		if score > 0 {
			ranked = append(ranked, scored{t, score})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score == ranked[j].score {
			return ranked[i].tool.Name() < ranked[j].tool.Name()
		}
		return ranked[i].score > ranked[j].score
	})
	if limit > 0 && len(ranked) > limit {
		ranked = ranked[:limit]
	}
	out := make([]CoreTool, 0, len(ranked))
	for _, s := range ranked {
		out = append(out, s.tool)
	}
	return out
}

// NewSearchExtraTools builds the always-loaded discovery tool. deferred is the set
// of tool names whose schemas are withheld; the tool searches those names in reg
// and returns each match's name + description + params schema.
func NewSearchExtraTools(reg *Registry, deferred []string) CoreTool {
	deferredSet := make(map[string]bool, len(deferred))
	for _, n := range deferred {
		deferredSet[n] = true
	}
	ordered := append([]string(nil), deferred...)
	sort.Strings(ordered)
	return Build(Spec{
		Name: SearchExtraToolsName,
		Description: "Discover deferred tools (not in your tool list) and get their schemas, then invoke via " +
			ExecuteExtraToolName + ". Query forms: \"select:Name\" exact, \"select:A,B\" multiple, or free keywords ranked by BM25 relevance (partial matches work; Chinese supported).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "\"select:<name>\" exact (comma-separated for multiple), or keywords.",
				},
			},
			"required": []any{"query"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var args struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(in, &args)
			q := strings.TrimSpace(args.Query)
			if q == "" {
				return Errorf("Error: query is required"), nil
			}
			var matches []CoreTool
			seen := map[string]bool{}
			addByFullName := func(name string) {
				if seen[name] || !deferredSet[name] {
					return
				}
				if t, ok := reg.Get(name); ok {
					seen[name] = true
					matches = append(matches, t)
				}
			}
			// addByQuery resolves one query token: exact full-name first, then
			// case-insensitive suffix match against each deferred tool name so that
			// short MCP tool names like "list_projects" also find
			// "mcp__<server>__list_projects".
			addByQuery := func(token string) {
				token = strings.TrimSpace(token)
				if token == "" {
					return
				}
				// 1. exact match
				addByFullName(token)
				if seen[token] {
					return
				}
				// 2. suffix / substring match (case-insensitive) for short names
				lower := strings.ToLower(token)
				for _, name := range ordered {
					lname := strings.ToLower(name)
					// match if full name equals, ends with __token, or contains token
					if lname == lower ||
						strings.HasSuffix(lname, "__"+lower) ||
						strings.Contains(lname, lower) {
						addByFullName(name)
					}
				}
			}
			if strings.HasPrefix(q, "select:") {
				for _, part := range strings.Split(strings.TrimPrefix(q, "select:"), ",") {
					addByQuery(part)
				}
			} else {
				// P2-6：从"每个词都必须逐字命中"改成 BM25 排序召回——前者多词时
				// 极易 0 结果，后者按相关度给 Top-N，且不需要 embedding。
				candidates := make([]CoreTool, 0, len(ordered))
				for _, name := range ordered {
					if t, ok := reg.Get(name); ok {
						candidates = append(candidates, t)
					}
				}
				for _, t := range bm25Rank(q, candidates, searchExtraTopN) {
					addByFullName(t.Name())
				}
			}
			if len(matches) == 0 {
				return Text("No matching deferred tools for query: " + q), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Found %d deferred tool(s). Invoke with %s({\"tool_name\":\"<name>\",\"params\":{...}}):\n",
				len(matches), ExecuteExtraToolName)
			for _, t := range matches {
				schemaJSON, _ := json.Marshal(t.InputSchema())
				fmt.Fprintf(&b, "\n## %s\n%s\nparams schema: %s\n", t.Name(), t.Description(), string(schemaJSON))
			}
			return Text(b.String()), nil
		},
	})
}

// NewExecuteExtraTool builds the always-loaded invoker for deferred tools. It runs
// the named tool from reg, but only if it is currently in the unlock set. Schema is
// validated before the call. unlock may be nil (then every registry tool is
// callable — no gating).
func NewExecuteExtraTool(reg *Registry, unlock *UnlockSet) CoreTool {
	return Build(Spec{
		Name: ExecuteExtraToolName,
		Description: "Invoke a deferred tool discovered via " + SearchExtraToolsName +
			". tool_name is the deferred tool's exact name; params must match its schema.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool_name": map[string]any{
					"type":        "string",
					"description": "Exact name of the deferred tool (from " + SearchExtraToolsName + " / <available-deferred-tools>).",
				},
				"params": map[string]any{
					"type":        "object",
					"description": "Parameters for the tool, matching its schema.",
				},
			},
			"required": []any{"tool_name"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
			var args struct {
				ToolName string          `json:"tool_name"`
				Params   json.RawMessage `json:"params"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return Errorf("Error: " + err.Error()), nil
			}
			if args.ToolName == "" {
				return Errorf("Error: tool_name is required"), nil
			}
			t, ok := reg.Get(args.ToolName)
			if !ok {
				return Errorf(deferredUnknownToolError(args.ToolName, unlock)), nil
			}
			if unlock != nil && !unlock.Has(args.ToolName) {
				return Errorf("Error: tool " + args.ToolName +
					" is not unlocked in this session — load the skill that provides it first."), nil
			}
			params := args.Params
			if len(params) == 0 {
				params = json.RawMessage("{}")
			}
			// Deferred tools are the measured hotspot for string-encoded numbers
			// (passive_recon.limit / job_output.lines / job_start.timeout). Normalize
			// in the deterministic layer so the model doesn't spend a correction turn.
			params = NormalizeInput(t.InputSchema(), params)
			if err := ValidateInput(t.InputSchema(), params); err != nil {
				return Errorf("Error: invalid params for " + args.ToolName + ": " + err.Error()), nil
			}
			// 经 harness 注入的受控回调重跑权限 + hook 链：否则 ExecuteExtraTool
			// 会成为绕过 guard/intercept PreToolUse 的后门（hook 只见工具名
			// ExecuteExtraTool，实际执行的是解包后的 Bash/MCP 等工具）。
			if tc != nil && tc.CallGuarded != nil {
				return tc.CallGuarded(ctx, args.ToolName, params)
			}
			return t.Call(ctx, params, tc)
		},
	})
}

// deferredUnknownToolError is the secondary-dispatch counterpart of the harness's
// unknown-tool repair message. ExecuteExtraTool is itself an always-visible tool,
// so a wrong tool_name must also hand the model a concrete next choice instead of
// a dead-end error. Candidates come from the unlock set: the names that are both
// deferred and currently callable.
func deferredUnknownToolError(name string, unlock *UnlockSet) string {
	var candidates []string
	if unlock != nil {
		candidates = unlock.List()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Error: unknown deferred tool %q.", name)
	if best := closestDeferredName(name, candidates); best != "" {
		fmt.Fprintf(&b, " Did you mean %q?", best)
	}
	if len(candidates) > 0 {
		b.WriteString(" Available deferred tools: ")
		b.WriteString(strings.Join(candidates, ", "))
		b.WriteString(".")
	}
	b.WriteString(" Use the exact name from <available-deferred-tools> or " + SearchExtraToolsName + ".")
	return b.String()
}

// closestDeferredName returns a confident exact/case/one-typo match, or "" when
// there are zero or several equally plausible names. Guessing wrong would just
// move the failed call from one name to another.
func closestDeferredName(name string, names []string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return ""
	}
	best, bestDist, ties := "", -1, 0
	for _, n := range names {
		if strings.EqualFold(n, low) {
			return n
		}
		d := deferredLevenshtein(low, strings.ToLower(n))
		if bestDist < 0 || d < bestDist {
			best, bestDist, ties = n, d, 1
		} else if d == bestDist {
			ties++
		}
	}
	if best == "" || ties > 1 {
		return ""
	}
	cap := 2
	if l := len(low) / 3; l > cap {
		cap = l
	}
	if bestDist > cap {
		return ""
	}
	return best
}

func deferredLevenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = minInt3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func minInt3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}
