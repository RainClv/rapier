package harness

import (
	"fmt"
	"strings"

	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/tool"
)

// unknownToolError builds an actionable tool_result for an unresolvable tool
// name. The harness feeds every tool_result back into the conversation, so a
// bare "unknown tool X" gives the model nothing to correct from and it keeps
// re-emitting the same hallucinated name. Listing the tools the model was
// actually shown, plus a confident closest-name hint, lets it pick a real tool
// on the next turn — the repair loop needs no extra model call.
//
// deferred are tools whose schemas were withheld from the model; listing them
// would invite the model to call something it was never told exists.
func unknownToolError(name string, schemas []llm.ToolSchema, deferred []string) string {
	blocked := make(map[string]bool, len(deferred))
	for _, d := range deferred {
		blocked[d] = true
	}
	visible := make([]string, 0, len(schemas))
	for _, s := range schemas {
		if s.Name != "" && !blocked[s.Name] {
			visible = append(visible, s.Name)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Error: unknown tool %q.", name)

	// Recover a real name from protocol-bleed garbage such as the truncated
	// Anthropic tag `Binvoke name="Bash`. Only accept a unique match so we never
	// point the model at the wrong tool.
	candidate := closestToolName(name, visible)
	if candidate == "" {
		if extracted := extractBleededName(name); extracted != "" {
			if unique := uniqueSubstringMatch(extracted, visible); unique != "" {
				candidate = unique
			}
		}
	}
	if candidate != "" {
		fmt.Fprintf(&b, " Did you mean %q?", candidate)
	}
	if len(visible) > 0 {
		b.WriteString(" Available tools: ")
		b.WriteString(strings.Join(visible, ", "))
		b.WriteString(".")
	}
	b.WriteString(" Use an exact name from this list and try again.")
	return b.String()
}

// extractBleededName pulls a probable tool name out of malformed tool-call
// text produced when the model mixes tool protocols (e.g. an XML <invoke
// name="Bash"> tag truncated to `Binvoke name="Bash`). It returns "" for
// ordinary names so normal hallucination repair goes through the distance
// matcher instead.
func extractBleededName(name string) string {
	low := strings.ToLower(name)
	if !strings.Contains(low, "name=") && !strings.Contains(low, "invoke") && !strings.Contains(name, "<") {
		return ""
	}
	// Take the token after name= if quoted or bare.
	if i := strings.Index(low, "name="); i >= 0 {
		rest := strings.TrimSpace(name[i+len("name="):])
		rest = strings.TrimLeft(rest, `"'`)
		end := strings.IndexAny(rest, `"'<>/ \t`)
		if end > 0 {
			return rest[:end]
		}
	}
	// Fallback: a trailing capitalized word before the truncation.
	fields := strings.FieldsFunc(name, func(r rune) bool {
		return r == '"' || r == '<' || r == '>' || r == '=' || r == ' ' || r == '\t'
	})
	for i := len(fields) - 1; i >= 0; i-- {
		f := strings.Trim(fields[i], `"`)
		if len(f) >= 2 && isAlphaNum(f) {
			return f
		}
	}
	return ""
}

func isAlphaNum(s string) bool {
	for _, r := range s {
		if r < 'a' || r > 'z' {
			if r < 'A' || r > 'Z' {
				if r < '0' || r > '9' {
					if r != '_' && r != '-' {
						return false
					}
				}
			}
		}
	}
	return true
}

// uniqueSubstringMatch returns the single visible tool that contains the
// candidate (case-insensitive), or "" when zero or several match. The model's
// mangled name typically keeps the real tool name as a substring.
func uniqueSubstringMatch(candidate string, visible []string) string {
	low := strings.ToLower(candidate)
	var found string
	for _, n := range visible {
		if strings.Contains(strings.ToLower(n), low) {
			if found != "" {
				return ""
			}
			found = n
		}
	}
	return found
}

// closestToolName returns the visible tool within a conservative edit distance
// of name, or "" when no confident match exists. Case is ignored. The distance
// cap scales with length but stays small so unrelated names never produce a
// misleading "did you mean".
func closestToolName(name string, visible []string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return ""
	}
	best := ""
	bestDist := -1
	ties := 0
	for _, n := range visible {
		d := levenshtein(low, strings.ToLower(n))
		if d <= 0 {
			continue
		}
		if bestDist < 0 || d < bestDist {
			best, bestDist, ties = n, d, 1
		} else if d == bestDist {
			ties++
		}
	}
	if best == "" {
		return ""
	}
	// Cap: at most 2 edits for short names, ~1/3 of length for longer ones.
	cap := 2
	if l := len(low); l/3 > cap {
		cap = l / 3
	}
	if bestDist > cap {
		return ""
	}
	// Several names equally close (e.g. "LS"/"GS" for a 2-letter typo) → no
	// confident guess. Pointing at the wrong tool is worse than no hint.
	if ties > 1 {
		return ""
	}
	return best
}

func levenshtein(a, b string) int {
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
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}

// visibleSchemas returns the tool schemas the model was actually given: the
// registry's schemas minus deferred tools whose definitions were withheld.
func visibleSchemas(t *tool.Registry, deferred []string) []llm.ToolSchema {
	if t == nil {
		return nil
	}
	schemas := t.Schemas()
	if len(deferred) > 0 {
		schemas = filterToolSchemas(schemas, deferred)
	}
	return schemas
}
