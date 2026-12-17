package server

import (
	"log"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// reseedAutoPromptToolName fixes a stale tool name in the built-in Auto agent's
// prompt: it used to say `update_skill`, but the real platform tool is
// `update_skill_file`. SeedPromptIfEmpty is first-insert only, so an existing
// database keeps the old text forever — this one-shot migration appends a fresh
// default version (old versions stay in history) and flips to it.
func reseedAutoPromptToolName(pg *db.DB) {
	const flag = "auto_prompt_tool_name_v1"
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = pg.SetSetting(flag, "true") }() // try only once, even on failure

	a, err := pg.GetAgentByKey("auto")
	if err != nil || a == nil {
		return // fresh DB: seedPrompts already wrote the current default
	}
	tmpl := agent.BuiltinPromptSeeds()["auto"]
	if tmpl == "" {
		return
	}
	if cur, err := pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return // already current (fresh DB or user reset)
	}
	if _, err := pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] auto 提示词工具名修正失败: %v", err)
		return
	}
	log.Printf("[prompts] auto 提示词已追加新默认版本(update_skill -> update_skill_file,一次性)")
}
