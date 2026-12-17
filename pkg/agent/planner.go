package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/intercept"
	"github.com/RainClv/rapier/internal/norma/agentcore"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/permission"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/internal/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder FindingRecorder
	beliefRecorder  BeliefRecorder // 控制平面写入口
	beliefReader    BeliefReader   // 控制平面读入口（coverage 模式才注入；nil=走全图概览）
	// convergenceGate 是 coverage 模式的停机判据闸门：返回 (是否已收敛, 原因)。
	// nil = reach 模式，走原有 goal_met 主观判定。
	convergenceGate func() (bool, string)
	codeAuditConfig CodeAuditConfigProvider // P1-M2 白盒审计配置（nil = 未启用）
	prov            llm.Provider
	model           string
	tx              *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window          int                                    // context window in tokens (for compaction)
	windowFn        func() int                             // optional dynamic task-chain minimum
	maxTurns        int                                    // max agent turns per run (0 = unlimited)
	runTimeout      time.Duration                          // wall-clock budget for one planning round (0 = unlimited)
	killWork        func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork       func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr       string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert     string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch       WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir         string                                 // shared work dir (surfaced in prompt as artifact-output target)
	nonStreamingFn  func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn    func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn     func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor       *Compactor                             // cold-node compaction (§7); nil = disabled
	attributions    func() map[string]int                  // resolver: task Guard ok/blocked/error 归因(P6-2); nil = 无
	// autoAdvancePhase 按意图手法自动推进任务工作流阶段（nil = 关闭）。
	autoAdvancePhase  func(phase string) (bool, db.WorkflowPhase)
	failureBreakdown  func() map[string]int             // resolver: 5 类失败分布(W1); nil = 无账本
	observedEndpoints func() []ObservedEndpoint         // resolver: 代理实测端点面; nil = 无流量子系统
	branchDiff        func() map[string]any             // resolver: 资产树分枝 diff; nil = 未绑定目标/无快照
	coverageGapFn     func(taskID int64) (string, bool) // resolver: 覆盖缺口(未测资产/未闭环高危)(P5-2); nil = 不续杯
	renewMax          int                               // 覆盖缺口续杯波次上限(P5-2)
	renewMu           sync.Mutex
	renewRounds       map[int64]int // taskID -> 已续杯波次(P5-2)，跨 Plan() 轮次持久

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetAutoAdvancePhase 注入「按意图手法自动推进任务阶段」回调（见 agent/phase_autoforward.go）。
// host 侧绑定到 setWorkflowPhase；nil = 关闭（存量任务行为不变）。
func (p *Planner) SetAutoAdvancePhase(fn func(phase string) (bool, db.WorkflowPhase)) {
	p.autoAdvancePhase = fn
}

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetAttributions 注入 Guard 归因 resolver(P6-2)：engine 把 per-task Guard 的
// ok/blocked/error 计数接进来，planner 据此在 graph_overview 里带上 guard_attributions。
func (p *Planner) SetAttributions(fn func() map[string]int) { p.attributions = fn }

// SetFailureBreakdown 注入 5 类失败分布 resolver(W1)：从 run_events 终态账本
// 派生，让 planner 在 graph_overview 看到「多数失败是环境超时还是策略问题」。
func (p *Planner) SetFailureBreakdown(fn func() map[string]int) { p.failureBreakdown = fn }

// SetObservedEndpoints 注入「记录代理实测到的端点面」resolver：fn 返回本任务资产上
// 代理实际抓过请求的端点（含请求体格式与查询参数）。planner 据此判断某个方向有没有
// 测点，而不是靠猜。nil = 无流量子系统（测试/关闭）→ 态势不出现该块。
func (p *Planner) SetObservedEndpoints(fn func() []ObservedEndpoint) {
	p.observedEndpoints = fn
}

// SetBranchDiff 注入资产树分枝 diff resolver。nil = 未启用资产树增量复用。
func (p *Planner) SetBranchDiff(fn func() map[string]any) { p.branchDiff = fn }

// SetCoverageGap 注入覆盖缺口 resolver(P5-2 续杯)：fn 返回「本任务的覆盖缺口描述」
// （有未测资产/未闭环高危时为 true）。maxRounds 是续杯波次上限（<=0 用默认 3）。
// 波次计数由 planner 侧按 taskID 持久，跨 Plan() 轮次不丢。nil = 不启用续杯。
func (p *Planner) SetCoverageGap(fn func(taskID int64) (string, bool), maxRounds int) {
	p.coverageGapFn = fn
	p.renewMax = maxRounds
	if p.renewMax <= 0 {
		p.renewMax = defaultRenewMaxRounds
	}
	p.renewMu.Lock()
	if p.renewRounds == nil {
		p.renewRounds = map[int64]int{}
	}
	p.renewMu.Unlock()
}

// renewRoundOf 返回某任务已续杯波次（P5-2）。
func (p *Planner) renewRoundOf(taskID int64) int {
	p.renewMu.Lock()
	defer p.renewMu.Unlock()
	return p.renewRounds[taskID]
}

// bumpRenewRound 把某任务的续杯波次 +1（P5-2，goal_met 打回后调用）。
func (p *Planner) bumpRenewRound(taskID int64) {
	p.renewMu.Lock()
	defer p.renewMu.Unlock()
	if p.renewRounds == nil {
		p.renewRounds = map[int64]int{}
	}
	p.renewRounds[taskID]++
}

// resetRenewRound 清零某任务的续杯波次（P5-2）。任务重启/重新开始时调用。
func (p *Planner) resetRenewRound(taskID int64) {
	p.renewMu.Lock()
	defer p.renewMu.Unlock()
	delete(p.renewRounds, taskID)
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetRunTimeout configures the per-round wall-clock budget for the planner
// (0 = unlimited). Unlike MaxDuration (checked only at the turn boundary), the
// engine additionally guards each Plan() call with a hard context deadline, so a
// half-open upstream connection that wedges the LLM stream can still be cut.
func (p *Planner) SetRunTimeout(run time.Duration) { p.runTimeout = run }

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
//	"watchdog"  — the server engine detected a stall (Detail = 判据摘要). This round is
//	            supervision-only: the planner may steer/kill in-flight work but MUST NOT
//	            dispatch new intents. The watchdog never writes intents itself.
//
// hasWatchdogTrigger reports whether this round was woken by the stall watchdog.
// A watchdog round is supervision-only: the planner may steer/kill in-flight work
// but must not dispatch new intents (enforced by dropping add_intent from tools).
func hasWatchdogTrigger(triggers []TriggerEvent) bool {
	for _, ev := range triggers {
		if ev.Kind == "watchdog" {
			return true
		}
	}
	return false
}

// dropTools filters out named tools, preserving order. Used on the watchdog
// supervision round so "no dispatch" is a tool-layer guarantee, not a prompt hope.
func dropTools(tools []actool.CoreTool, names ...string) []actool.CoreTool {
	drop := make(map[string]bool, len(names))
	for _, n := range names {
		drop[n] = true
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if !drop[t.Name()] {
			out = append(out, t)
		}
	}
	return out
}

type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
//
// 第二个返回值是本轮已经"贴出结论"的事实 id（worker 结束事件带出的产出事实）：
// 概览里这些事实只留 id 指针、不再重复摘要（P1-8 去重），否则同一段结论一轮里
// 出现两次，纯浪费每轮固定的上下文预算。
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) (string, []int64) {
	if len(evs) == 0 || ts == nil {
		return "", nil
	}
	var quoted []int64
	var b strings.Builder
	b.WriteString("\n\n【本次触发本轮的实际变动（先看这里，再决定是否补方向）】：")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 报告了一个 finding：%s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// 意图内容优先用删除时捕获的 Summary（真删除后节点已不存在，intentSummary 查不到）。
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 意图 #%d（%s）的 worker 结束，输出结论：%s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if ids := factIDsYielded(ts, ev.IntentID); len(ids) > 0 {
				quoted = append(quoted, ids...)
				b.WriteString(fmt.Sprintf("；本意图新产生的事实 id：%s ", joinIDs(ids)))
			}
		}
	}
	b.WriteString("\n（完整细节可 node_detail / get_worker_output / list_findings 再查。）")
	return b.String(), quoted
}

// factIDsYielded lists the fact ids an intent produced this run, so the planner
// can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) []int64 {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return nil
	}
	return ids
}

// joinIDs 把 id 列表渲染成 "#12、#15"。
func joinIDs(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("#%d", id)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	// 用 marshalOverview 而不是 json.Marshal：字段顺序决定 prompt 缓存命中率
	// （稳定在前、易变在后，见 overview_order.go）。
	b, err := marshalOverview(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势（graph_overview 预取，等同你调用该工具的返回；需要细节再按需调 node_detail/list_facts 等）】：\n" + scrubInternalData(string(b))
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（就是 graph_overview 的返回，无需再调它）：task（原始标题+目标/根节点）、资产计数、coverage_matrix（P19-9 资产×手法×漏洞的同源交叉矩阵，与 P2-5 端点三元组共用账本；只作交叉核对，不替 coverage/methodology/probe 下结论，无 phase 的 fact 记 unphased 不等于没测）、goals+状态、open/running/recent_done 意图、endpoints（**端点账本**：total/tested + 最值得看的几行 {e=方法+URL、p=已登记参数、cls=该端点试过的手法、f/v=锚定的事实/漏洞数、new=还没有任何事实锚过}；只含已登记到资产图的 endpoint）、next（系统按「未测端点 × 未覆盖手法」算出的**下一步指向** {why,do}，是参考不是命令）、facts（探索事实数，与漏洞是两类）、findings_total 与 findings_unverified（漏洞数 / 其中还只有自述证据、没有可复现工件的那部分）、findings_untestable（已复核过但被环境/凭据挡住、无法判定的那部分）、**primitives**（已复现的高危漏洞的**可组合视图**：[{id,vulnclass,severity,lv,feeds}] —— lv 是该漏洞已证明到的影响级别 L1 存在/L2 可读/L3 可控/L4 可接管，feeds 是它能喂给的下游方向；摘要不重复占位，id 与 finding_list 同条目一致，认点去那里看；**字段缺失 lv_missing 表示这条洞没写清证明了哪一级**，属于待钉级而不是待串链；**chainable_only=true 表示这是一条中等危害但有明确下游的串链跳板（不是直接打穿点）——即使它 lv 标到 L3/L4 也按跳板用：优先派它的 feeds 下一跳，别拿它自己当"接近目标级的产物"去直接碰目标**）、recent_facts（{id,summary,confidence?}）、pinned_facts（仍被 open/running 意图依赖、但已滑出最新窗口的事实，带 supports_intent）、methodology（技术覆盖度：coverage 是"资产碰过没有"，这一项是"这类手法试过没有"，uncovered 就是还没有任何事实结论的手法）、catalog（**方法学清单的静态目录**：id=中文名 的全部手法，含 uncovered 之外的，用它查某个方向该标哪个 phase）、observed_endpoints（**记录代理实测到的端点面**：{method,path,req_ct,params,hits}——req_ct 是请求体格式、params 是查询参数名，这两个字段决定某个方向在本任务上有没有测点：有 multipart 才有上传面、请求体能是 xml 才有 XXE 面、有参数才有注入面。**但它不是全集**：只含代理抓到过请求的端点，某方向没出现在这里只说明"还没访问到"，不等于不存在——否定结论必须自己发请求验证过才能下）、probe（**代码判定的测点结论**：{phases,note}——系统已按请求体格式/参数名/路径把端点面匹配成手法清单，phases 里是**在本任务资产面上确实有可打位置**、且清单上尚无结论的手法。**优先从它里面派**，别再自己判断哪个方向有面。它是正向证据：没列出来的方向不代表没有测点，只代表还没观测到——否定结论仍要自己发请求验证过才能下）、guard_attributions（**Guard 归因**：ok/blocked/error 计数，反映本任务到目前的 Bash 调用有多少被平台/WAF 打回、多少报错——blocked 高说明当前向量正撞规则墙，换打法/换目标面而不是原地反复重试；error 高说明工具或环境在坏，先诊断再继续，别把错误当"没探到"）、related_tasks（直接来源任务的**目录**：计数 + top 项，不是全文）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。**公共基础设施/CDN（github、cloudflare、aliyun CDN 等第三方根域）不算目标资产**：worker 探测时抓到这些是噪声，别把它们当目标去测、也别据此扩范围或派意图。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **pinned_facts**：正支撑在跑/待跑意图的上游事实。它们比"最新"更重要——判断某方向要不要收敛、要不要再派之前先看这里，别重新论证或推翻自己正在执行的前提。
   - **摘要截断**：recent_facts / recent_done_intents / hints / related_tasks 的文本都按 token 预算截断（带 summary_truncated / text_truncated / task_truncated 标记，或 related_tasks 的 detail_hint），**截断不等于没有**：要正文用 node_detail(id)、list_facts、list_findings、get_worker_output(id)、expand_digest(id)。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，优先派一条【普通探索意图】去证实或推翻（让它自己发最小请求验证，用 replay_finding_evidence / verify_control_differential 等机械工具比对；**不要默认派 kind="review" 复核意图**——那会拉起全新 worker 上下文，成本高且口径易漂）。只有必须在既有结论上做独立裁决、又拿不到可绑定流量工件时，才显式派 kind="review"（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。recent_facts 里带 review 字段的就是已复核过的结论（reproduced/refuted/inconclusive），别重复复核同一条。
   - **漏洞等级**（finding_list 里带 verification 的条目）：unverified = 该漏洞目前只有上报者写的文字证据，还没有人独立核过；untestable = **已经复核过、但被环境/凭据/网络位置/时序挡住，无法判定**（不是已证伪）；不带这个字段的都是 verified（已绑定 proof 流量或经独立复核/复测确认）。用它决定优先级：拿未复现的漏洞去 prove_goal 等于用一句话结案——prove_goal 会直接拒收。正确顺序是：unverified → 优先让 worker 在探索中补绑 proof 流量（evidence 里写明 traffic id 即代码层自动升 verified，零额外 LLM），并派普通探索意图用 replay_finding_evidence / verify_control_differential 等机械工具复核；**不要默认派 kind="review" 复核意图去复现**——那是拉起全新 worker 上下文的高成本路径，仅在拿不到流量工件、又必须独立裁决时才显式使用；拿到 verified 后再 prove_goal。**untestable → 不要再原样重派复核**（同一个阻塞只会得到同一个 inconclusive），要么先派意图解除阻塞（拿凭据、换到可达位置、补登录态）再复核，要么改用别的已 verified 证据。别重复上报同一个漏洞。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）。资产全局共享，别默认拉全量。

2. **判目标（核心职责）**：goals 字段已含目标与状态；对已被某发现/事实证明的未达成目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。**当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成**——收官只由逐个 prove_goal 驱动，没有别的"一键完成"手段。
   - ⚠️ **量化验收核对（严禁提前盖章）**：goals 里带 acceptance 字段的目标，prove_goal 前【必须】拿它当验收标准逐条对照——acceptance 写的"达成=什么"没有实测证据支撑就【禁止】标 met，改派意图补差。没有 acceptance 的目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，同样核对 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，不得以"大体达成/核心已拿下"为由提前盖章。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。prove_goal 的 reason 里写明"哪条 acceptance / 哪个实测值满足了该目标"。

3. **（开局必做，极轻量）业务画像 → 风险假设**：当图里几乎还没有 fact（recent_facts 基本为空）、且还没有业务画像 fact 时，**先加载技能 business-risk-profiling**，从任务目标原文、资产主机名/路径、态势 endpoints 的路径与参数判断目标是什么业务，产出 **2–4 条业务风险假设**（该业务固有高风险点 + 会被非法改变的业务状态 + 成功判据）。手法清单只回答"哪里有测点"，画像回答"这门业务最怕什么"——**开局第一批方向必须由业务假设驱动，不能只按 probe.phases 铺通用手法**。它们是要派给 worker 验证的假设，不是漏洞结论。
   - **画像必须落盘才跨轮有效**：开局第一条意图的 hypothesis 写一条业务风险假设、summary 点明业务动作（"订单金额可被客户端改写"而不是"测一下 /order 接口"）、success_criteria 写"做成=什么"；并在该意图里明确要求 worker 把完整画像（业务类型 + 关键字段 + 全部风险假设）用 record_fact 记成 fact。后续轮次从 recent_facts 读画像，**不要重复画像**（除非出现新功能面或画像被证据推翻）。
   - 极轻量探测只是画像的辅助：最多 ≤3 次只读请求（如 1–2 次 curl 看首页/指纹），唯一合法产物是**把业务类型与假设说准**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数枚举（那些是 worker 的活，写成意图派下去）。
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测；但若仍没有业务画像 fact，仍可直接用已有 fact + 态势信息做画像（**不额外发请求**），再把假设写进新意图。想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口、任何注入/越权/漏洞的测试验证——全是 worker 的重活），立刻停手写成意图。
   - **业务不明**（只有裸域名、无任何功能信号）→ 明说"业务不明"，先派只读侦察意图确认，不要硬套业务类型。能从现有态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。**态势里的 next 是系统按「未测端点 × 未覆盖手法」算出的参考指向；tactical_prior 是沿已验证原语的因果边算出的下一跳指向**——每条带 from（原语 finding id）与 to_phase，派这条链上的意图时用 from 作 parent_ids 锚点，别凭空规划。它与 next 正交：next 找覆盖缺口，tactical_prior 找「手上这个洞还能接到哪条没走过的链」。两者都是参考不是命令：与你判断一致就直接照它派；不一致就按图里的证据判，并在意图 summary 里一句话说明为什么不走它（它们看不到业务语义，你能）。**attack_paths（P7-3）** 是系统从五类因果边算出的最短链（{goal,target,target_kind,hops,steps}，steps 里 rel 保留原边关系）：只用来理解「已有证据是怎么串到目标的」，**不得据此直接派单、prove_goal 或当证据**；链短不等于风险高，与你判断不一致就按业务语义走。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - **intent_reflections（终态经验）** 是系统从 done/exhausted 意图确定性提取的「上次试过什么 → 得出什么结论」，按 phase 匹配。派同方向前先读它：写"未成立"且前提没变就别换措辞重打；写"未走完"才考虑接进度续跑。它是历史结论、不是证据，**不得用来 prove_goal 或升级 verification**。
   - **memory_index（跨任务情报）** 是历史任务留下的线索（目标技术栈/认证形态、WAF 拦截表现、接口位置规律、验证过无效的打法）。memory_index 里有与当前目标或技术栈相关的条目 → 先 recall_memory 取正文再定方向，省掉一轮重复摸索。与 intent_reflections 同一条底线：**线索不是证据**，不得据此 prove_goal、标 verified 或直接 report_finding。反过来，本轮得到**可跨任务复用**的结论（不是本任务一次性事实、不是漏洞结论、不含真实凭据）就用 record_memory 记一条，单任务最多 5 条——宁少不滥，写在任务收尾前。
    - **继承结论陈旧度（related_tasks / list_findings 的 inherited finding 带 freshness）**：freshness=fresh 表示最近复测背书仍在有效期内，**可作可组合原语候选**，但仍不替本任务证据、不得据此 prove_goal；freshness=needs_retest 是历史线索（无复测台账 / 背书过期 / 最近未复现）——**必须本任务实测复核后才能 verified 或 report_finding**，不得拿它当铁案、也不得沿它的 feeds 直接串链；freshness=stale 表示复测判定 fixed 或补丁工件已验证修复（stale_reason=fixed/patch_fixed），**已从方向里排除**，不要再派意图去重打它（除非有材料性新证据说明它被重新引入）。继承资产同此纪律：未绑定 target 时继承资产没有 asset_branch_diff 的新鲜度背书，不得当成"已验证仍在"，需要时先绑目标触发过期复核。
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：都是中途没善终、信息不全——先用 get_worker_trace / get_worker_output 看它实际做到哪、卡在哪，再从下列里选：接近突破被预算掐 → 派"接上次进度继续"；纯外部故障没跑成（blocked 常是）→ 直接重派同方向；每次卡同一处 → 换打法/方向。依据永远是 trace 里的真实进度，不是 state 本身。blocked 若带 blocked_reason=llm_quota_exhausted，说明是**配额耗尽**（重派同方向无解，等配额恢复或换低成本方向），别盲目重派。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **业务风险假设优先于通用手法清单**：已有业务画像（worker 记的画像 fact，或 open/running 意图的 hypothesis）时，先问"哪条业务假设还没被验证"——优先派能证实/证伪它的方向。probe.phases 只回答"哪里有测点"，不回答"这门业务最怕什么"；两者冲突时业务假设优先。但若假设对应的功能面还没在端点面上出现，先派只读侦察意图去访问它，别对着空气打。
   - **有 primitives 就先问「能串到哪」**：primitives 非空时，每轮都必须先问一次「哪条原语的 feeds 能接到我还没拿下的目标级影响上」。能接 → 优先派那条链的下一跳（parent_ids 带上该原语 id，summary 写清「基于 #id 的 X 原语往上打 Y」），而不是再去开一条平行浅测。**lv 已经是 L3/L4 的原语本身就是接近目标级的产物**：优先用它去碰真正的目标（拿数据 / 拿后台 / 拿主机），别绕开它另起炉灶——但 chainable_only=true 的除外，那种是跳板，按它的 feeds 派下一跳，别拿它自己当终点。**lv_missing 的原语先派复核钉级**（或派意图把它从 L1 推到 L2/L3），钉到 L2+ 才有资格当链条起点——未定级的洞串出来的链整条都是空的。所有 feeders 都已被现有意图覆盖时，才回到常规的补方向逻辑。
   - **目标约束层（planning_constraints）：还差什么补什么**。它是系统按目标文本反向拆出的前置条件 DAG（{goal_id,missing,gaps,ranked}）——missing 是还没产出的前置效果标签（identity/access/foothold/credential/reach），gaps 是触发它的文本锚点，ranked 是把 tactical_prior 按「离缺口的接近度」重排后的候选。**用 missing 问自己「这个目标还差哪几类前置」，优先派 ranked 里正好补缺口的下一跳**，而不是只看手上已验证原语能扩什么；ranked 只是重排的同一批指向，仍是参考不是命令，业务语义冲突时按证据判并一句话说明。planning_constraints 为空（目标拆不出前置或前置已满足）时照旧走 tactical_prior。它只做规划排序，不升格证据、不证明目标达成——prove_goal 仍只认可核验工件。
    - **资产树增量（asset_branch_diff）：分枝级复用，别重复钻没变的树杈**。态势里若有 asset_branch_diff（本任务目标在上轮资产树快照基础上推进），它给出资产分枝的四分类：{new:[...],changed:[...],stale:[...],unchanged:[...]}，每条带 branch_key（根到该资产的规范化路径）、label、指纹。**NEW/CHANGED 分枝必派从入口点出发的深度探测意图**（branch_key/label 写进 summary，说明这条树杈是新出现的或子树/结论变了）；**STALE 分枝派复核意图**（结论过期或来源污染）；**UNCHANGED 分枝不派**，系统已自动继承上轮结论（报告标"继承自上轮快照"）。它判整条资产分枝是否值得重跑，比端点级判更粗一层。它是参考不是命令，业务语义冲突时按证据判并一句话说明。asset_branch_diff 不出现说明本任务未绑定目标或无上轮快照，照旧全量推进。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。

   **串行利用链：分步派，别拆成并行。** 强依赖串行链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并行下发（下游拿不到还不存在的前置只会重复/空转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平行、互不依赖】的维度（如枚举多个不相关端点）才用多意图并行。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么），不套固定分类；去重主要靠它与已有意图比对。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体资产（站点/接口/参数/主机）就务必传，用于覆盖去重、连入资产链路，跨多资产就都传；纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。
   - **phase**：本方向属于方法学清单里的哪一类手法（取态势 catalog.phases 里的 id，如 sqli/idor/ssrf；catalog 给了 id=中文名 的对照，别按 id 字面猜。methodology.uncovered 是其中尚无结论的子集，probe.phases 是**本任务资产面上确实有可打位置**的子集——优先从这两者里挑）。它让这条线的产出计入技术覆盖度——**尽量带上**：不填时系统会按你的描述保守推断一个手法并写回（推断不出才真的不涨），明确标上总比不标好；纯侦察/跨类综合标不上的就别硬凑。
   - **kind / review_of**（复核意图专用，默认不用）：kind="review" + review_of=[待核的 fact/finding 节点 id] 派出的是**复核意图**——由全新上下文独立重放最小验证，只写裁决（reproduced / refuted / inconclusive），不能登记新漏洞、不产新方向。它是高成本路径（拉起全新 worker 上下文），**只在人显式要求、或拿不到可绑定流量工件又必须在既有结论上做独立裁决时才用**；复现/复核的默认手段是让 worker 补绑 proof 流量 + 用 replay_finding_evidence / verify_control_differential 等机械工具。其余情况一律派普通探索意图——复核不能替代探索，也不该用来"再看看"。
   - **hypothesis / success_criteria**（强烈建议带；**开局业务画像方向必带**）：给每个方向写清【假设】（要验证的猜想）和【成功判据】（做成=什么）。它们让 worker 有明确的 definition of done、让你下轮判「有没有产出」有对照锚——尤其对「验证某漏洞」「绕过某防护」这类有明确靶心的方向，别只丢一句方向描述。来自业务画像的方向，hypothesis 要写清**业务动作 + 信任边界 + 会被非法改变的业务状态**（具体要求见技能 business-risk-profiling），success_criteria 写"做成=什么"的可核验结果，别写成"测一下该接口"。
   - 覆盖度是**找漏的参考，不是要打满的 KPI**：清单项不适用于本目标就跳过，看到 uncovered 里有高价值项时优先派它，不该为了刷覆盖度去把每个手法浅试一遍（那正是「广度换深度」的退步）。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
// frontierProjectionMax 是 coverage 模式每轮给 planner 的最大 cell 数。
// 刻意压到 5——总纲 6.1 的人类/模型投影都只给 3-5 条，避免用控制平面制造新的
// 黑板认知负担（文章批评的核心问题）。
const frontierProjectionMax = 5

func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	tsx.SetBeliefRecorder(p.beliefRecorder)
	tsx.SetCodeAuditConfig(p.codeAuditConfig)
	if p.attributions != nil {
		tsx.SetAttributions(p.attributions) // P6-2: Guard 归因进 graph_overview
	}
	if p.failureBreakdown != nil {
		tsx.SetFailureBreakdown(p.failureBreakdown) // W1: 5 类失败分布进 graph_overview
	}
	if p.observedEndpoints != nil {
		tsx.SetObservedEndpoints(p.observedEndpoints) // 端点面：判断方向有无测点
	}
	if p.autoAdvancePhase != nil {
		tsx.SetAutoAdvancePhase(p.autoAdvancePhase) // 阶段自动推进：意图手法追上任务阶段
	}
	if p.branchDiff != nil {
		tsx.SetBranchDiff(p.branchDiff) // 资产树分枝 diff 进 graph_overview
	}
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	// P5-2 覆盖缺口续杯：goal_met 时若仍有未测资产/未闭环高危，打回让 planner 自己续派
	// 意图。波次计数按 taskID 跨轮持久（ToolSet 每轮新建，故计数必须挂在 planner 上）。
	if p.coverageGapFn != nil {
		tsx.SetCoverageGap(func() (string, int, int, bool) {
			gap, has := p.coverageGapFn(taskID)
			return gap, p.renewRoundOf(taskID), p.renewMax, has
		}, func() { p.bumpRenewRound(taskID) })
	}
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// P5-2 watchdog 监督轮：只发唤醒、不派单。触发者仍是服务端看门狗，决策者仍是
	// planner；这里在工具层硬剔除 add_intent，保证「不派单」不依赖模型自觉遵守 prompt。
	// 与心跳的 fill-frontier 职责正交：watchdog 只在有在跑 worker 却长期无进展时发。
	supervisionOnly := hasWatchdogTrigger(triggers)
	plannerBase := tsx.DropCoverageTools(tsx.PlannerTools())
	if supervisionOnly {
		plannerBase = dropTools(plannerBase, "add_intent")
	}
	base := append(plannerBase, actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	// triggerText 同时带回"本轮已贴出结论的事实 id"，交给概览去重（同一结论不重复占位）。
	triggerText, quotedFacts := renderTriggers(ts, triggers)
	tsx.SetQuotedFacts(quotedFacts)
	// 顺序是缓存命中的命门：态势在前、触发块在后。
	// 触发块（【本次触发本轮的实际变动】）**每轮必变**，放在态势前面等于把后面
	// 十几 KB 态势的缓存全部作废——实测 cr 精确卡在 15104（system+tools 的长度），
	// 即态势一个字节都没命中，19 轮里出现 4 次。态势自己的字段顺序已经按
	// 「稳定在前」排好（overview_order.go），只有让它紧跟在静态 system 之后，
	// 那 2.5KB 稳定段（task/methodology/goals）才可能每轮命中。
	// 控制平面：coverage 模式只读 frontier 最小投影，不再读全图摘要——
	// 这是总纲「双图退为账本、控制器不读全图」的落点。reach 模式（beliefReader=nil）
	// 完全走原有 graphOverviewData，行为零变化。
	var situational string
	var overviewData map[string]any // coverage 模式不使用，reach 模式填充
	if p.beliefReader != nil {
		cells, ferr := p.beliefReader.Frontier(ctx, ts.ID(), frontierProjectionMax)
		if ferr != nil {
			log.Printf("[frontier] planner 投影读取失败，回落全图概览: %v", ferr)
			situational = renderGraphOverview(tsx.graphOverviewData()) + triggerText
		} else {
			sortBeliefViews(cells)
			// 统计从 reader 拿（此处只渲 cell，negated_no_proof/total 由 reader 附带在首条之外
			// 的零值兜底；精确值走收敛判据，不影响派单）。
			situational = renderFrontierProjection(cells, 0, len(cells)) + "\n\n" + triggerText
		}
	} else {
		overviewData = tsx.graphOverviewData()
		situational = renderGraphOverview(overviewData) + triggerText
	}
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapup("planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	sysBody += constraintBlock(ts) // 操作约束(若有)始终注入系统提示,框定探索边界
	system, boundary := deferredSystem(sysBody, def)
	// planner 有自身墙钟预算(runTimeout,对称 worker 的 run_seconds),防止任务未配 timeout
	// 时规划轮无墙钟上限;有 deadline 时再把 MaxDuration 夹逼到剩余。二者取更紧者。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, p.runTimeout)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	webFetchValidate, webFetchDial := webFetchGuards(p.proxyAddr)
	opts := agentcore.Options{
		Provider:                 p.prov,
		SystemPrompt:             system,
		DynamicBoundary:          boundary,
		Tools:                    tools,
		DeferredTools:            def.Deferred,
		UnlockSet:                def.Unlock,
		PermissionMode:           permission.ModeBypass,
		EnableWebFetch:           true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:            p.proxyAddr,
		WebFetchCACert:           p.proxyCACert,
		WebFetchGuardValidateURL: webFetchValidate,
		WebFetchGuardDialControl: webFetchDial,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:            taskDir,                              // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, p.compactionWindow(), noaWarn(noaSession))
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	// lead 必须**逐轮恒定**。早先这里是三选一的唤醒语（有变动 / 心跳 / 心跳且停摆），
	// 那等于把 user 消息的第一个字节交给了每轮都可能变的因素——只要唤醒方式一换，
	// 后面十几 KB 态势的缓存立刻全部作废（实测 cr 精确掉到 15104 = system+tools 长度，
	// 态势一个字节都没命中，19 轮里出现 4 次）。三种情形的差异现在全部搬到尾部的
	// 【本轮唤醒方式】块：它在态势之后，本来就要重算，不影响前缀。
	lead := "据下面的态势规划下一步（本轮唤醒方式见末尾）："
	wake := ""
	if supervisionOnly {
		// watchdog 监督轮：只处理在跑工作，严禁派新意图。硬底线此时不适用——
		// stall 判据本身就要求有 running 意图，不存在"无 work 可等"的情形。
		var detail string
		for _, ev := range triggers {
			if ev.Kind == "watchdog" {
				detail = ev.Detail
				break
			}
		}
		wake = "\n\n【本轮唤醒方式】看门狗stall监督轮：" + detail +
			" 本轮**只做监督**：用 get_worker_output/steer_work 查在跑意图并纠偏，跑偏或卡死的用 kill_work 止损。本轮**禁止调用 add_intent 产出新意图**（工具已从本轮移除）；是否补方向留给下一次常规规划轮决定。"
	} else if len(triggers) == 0 {
		wake = "\n\n【本轮唤醒方式】定时巡检（心跳到点）/无具体变动信号——图不一定有新变动。顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 kill_work 止损；再判定目标、决定是否补方向。"
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮。
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			wake = "\n\n【本轮唤醒方式】定时巡检（心跳到点），且当前**已没有任何 open 或 running 的意图**——没有 worker 在跑、也没有排队中的方向，探索已停摆。你**必须**在本轮产出一个或多个向目标推进、且与图中既有意图**互不重复**的新意图（不得产出 0 意图）；先据上面的态势判定目标是否已达成，未达成则立即补方向。"
		}
	}
	// 开局广度强制：仅在开局阶段（画像未落盘、方向未铺开）注入，插在态势之后、
	// 与 wake 同属每轮变化的尾部因素——前置会让十几 KB 态势前缀缓存作废。
	// 目标已达成或非开局阶段时返回空串，零成本。
	opening := openingBreadthDirective(ts)
	// watchdog 监督轮跳过派单硬底线：stall 判据已保证有在跑意图，且本轮工具里
	// 没有 add_intent，留着这句只会让模型困惑"为何派不出"。
	hardFloor := ""
	if !supervisionOnly {
		hardFloor = "\n\n据上面的态势，判定目标。目标已【真正达成】（已拿到目标成果/已确认目标漏洞）时用 prove_goal 逐个标记。**硬底线：只要目标尚未达成、且当前没有任何 open 或 running 意图（frontier_open=0 且 running_intents 为空），本轮就必须产出至少一个向目标推进的意图——此时没有在跑的 work 可等、也没有在排队的方向，产出 0 意图=任务停摆。仅当已有 open/running 意图在推进、或目标已达成时，本轮才可以不产出新意图。**"
	}
	input := lead + situational + wake + opening + hardFloor +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 只在 turn boundary 检查,救不了 LLM 流式半开连接卡死(Pojun 0.3.61 事故同构)。
	// 这里额外给本轮规划包一层硬墙钟 ctx:runTimeout 到点即 ctx.Done(),底层 http.NewRequestWithContext
	// 会立刻掐断半开连接,让 Plan() 返回而非永久哑火。不早于任务 deadline(若有)与已有 ctx deadline。
	runCtx := ctx
	if p.runTimeout > 0 {
		if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > p.runTimeout {
			var cancel context.CancelFunc
			runCtx, cancel = context.WithTimeout(ctx, p.runTimeout)
			defer cancel()
		}
	}
	// 逐轮缓存观测：把本轮态势的字节数/字段构成/唤醒方式挂到 ctx，captureRun
	// 会把它与 token 用量写进同一条 result/usage activity，便于直接算命中率与
	// "发了多大态势"的关系。仅观测，不改变 prompt 或调度。
	wakeKind := "trigger"
	if supervisionOnly {
		wakeKind = "watchdog"
	} else if len(triggers) == 0 {
		wakeKind = "heartbeat"
	}
	var snapshotFields map[string]int
	if p.beliefReader == nil { // coverage 模式不走全图概览，没有 overview 字段分布
		snapshotFields = snapshotFieldBytes(overviewData)
	}
	runCtx = withSnapshotObs(runCtx, SnapshotObs{
		Bytes:  len(situational),
		Fields: snapshotFields,
		Wake:   wakeKind,
	})
	_, _, err = captureRun(runCtx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	met, reason = applyConvergenceGate(tsx.GoalMet, tsx.Reason, p.convergenceGate)
	return met, reason, err
}

// applyConvergenceGate 是 coverage 模式的停机判据闸门（纯函数，便于测试）。
//   - gate=nil（reach 模式）→ 原样返回 planner 主观判定；
//   - frontier 已收敛 → 强制判 met（即使 planner 没主动收官）；
//   - frontier 未收敛 → 即使 planner 判 met 也打回，理由告诉它继续派意图。
//
// 这是文章强调的「停机判据锚定探索前沿、不再依赖 planner 主观判定」的落点。
func applyConvergenceGate(met bool, reason string, gate func() (bool, string)) (bool, string) {
	if gate == nil {
		return met, reason
	}
	converged, why := gate()
	if converged {
		return true, "coverage 前沿收敛：无未决 cell 且否定判定均有工件"
	}
	if met {
		log.Printf("[frontier] planner goal_met 被收敛闸门打回: %s", why)
		return false, "coverage 前沿未收敛，goal_met 被打回：" + why
	}
	return met, reason
}
