package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	CapabilityNote  string            // 能力说明尾块（如内置武器库纪律），仅在对应工具真的挂上时非空
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
	// ListedSkills 是本次装配常驻列出的技能数（index-only 不计），供能力面 telemetry。
	// 0 表示未装配技能——与"装配了 0 个"语义相同，不影响判据。
	ListedSkills int
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	// 能力说明尾块：与 FindingGuidance 同一条思路——只在「该工具真的在这套装配里」时
	// 才注入，DB 把 kb_search 从某 agent 解绑后，提示词里也不会再出现查库指令。
	if hasTool(out, kbToolName) {
		def.CapabilityNote += kbCapabilityNote()
	}
	// 同一 (工具,参数) 在一次 run 内的重复计数：装配点即 run 边界，计数随 run 归零。
	// 挂在 guardPanic 外层——重复调用直接短路，不必进到 handler 再 panic。
	rg := newRepeatGuard(repeatHint(agentKey))
	for i, t := range out {
		out[i] = rg.wrap(guardPanic(t))
	}
	// 最外层：剥 ANSI/不可见字符（所有工具），并给外部来源的输出加
	// <untrusted_output> 边界。放在 repeat/panic 之外，短路消息与 panic 说明
	// 属于系统文本，不该被标成"外部数据"。
	for i, t := range out {
		out[i] = untrustedOutput(t)
	}
	// 能力面 telemetry（best-effort）：装配完成后采一次快照。deferred 工具只露名字，
	// schema 字节不计入——与 harness 实际下发一致。技能清单数由 host 侧补充（本层
	// 只看到 meta-tool，看不到它渲染后的清单条数）。
	deferSet := make(map[string]bool, len(def.Deferred))
	for _, name := range def.Deferred {
		deferSet[name] = true
	}
	reportCapability(ctx, snapshotCapability(agentKey, out, deferSet, def.ListedSkills))
	return out, def, cleanup
}

// hasTool reports whether a tool with this name survived tool resolution.
func hasTool(tools []actool.CoreTool, name string) bool {
	for _, t := range tools {
		if t.Name() == name {
			return true
		}
	}
	return false
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			// 结构化计数：panic 被恢复是「工具内部错误」的机器可读信号。
			// 只记工具名 + panic 值的短摘要，不记堆栈（那是日志的活）。
			reportRunEvent(ctx, runTaskID(ctx), toolWorkerName(ctx, tc), "panic_recovered",
				g.Name()+": "+firstLine(fmt.Sprint(r), 200))
			res, err = actool.SystemErrorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
