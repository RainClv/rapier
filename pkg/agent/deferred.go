package agent

import (
	"encoding/json"

	"github.com/RainClv/rapier/internal/norma/llm"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// deferredSystem builds an agent's system-prompt segments and cache boundary from
// its DeferredInfo. When globally-available MCP tools are present, their names + a
// "prefer core tools" instruction render into a <available-deferred-tools> block
// placed as the LAST system-prompt segment. Skill-gated MCP names are NOT in this
// block; they surface when their skill loads.
//
// The boundary always covers the WHOLE system prompt, with or without a global
// block: every caller renders a session-fixed system once per run and reuses it
// across all tool turns within that run (session-keyed cache, see provider.go).
// Leaving boundary at 0 when no global block exists would drop the cache
// breakpoint entirely, so the static system gets re-billed on every request —
// the exact waste the boundary exists to prevent. SDK semantics: b >= len(System)
// marks the entire system as one cacheable block; b <= 0 disables caching.
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	sysText += def.FindingGuidance
	sysText += def.CapabilityNote
	block := actool.RenderDeferredToolsBlock(def.GlobalNames)
	if block == "" {
		return []string{sysText}, 1 // single segment, fully cached (b >= len)
	}
	system = []string{sysText, block}
	boundary = len(system) // b >= len → whole system prompt cached (SDK guard)
	return system, boundary
}

// seedUnlockFromHistory replays prior Skill() invocations in the conversation so
// their skill-gated MCPs are re-unlocked on a resumed session (design doc C2). The
// main agent builds a fresh session each turn; its in-memory unlock set would
// otherwise reset, leaving the model able to see a skill-revealed tool name yet
// unable to call it. No-op when unlockSkill is nil (no deferred tools).
func seedUnlockFromHistory(msgs []llm.Message, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}
