package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	acperm "github.com/RainClv/rapier/internal/norma/permission"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/internal/toolconv"
	"github.com/RainClv/rapier/pkg/codeaudit"
	"github.com/RainClv/rapier/pkg/db"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		// P6-5 stop_reason 进态势：blocked 意图带出细化原因（如 llm_quota_exhausted），
		// planner 据此区分「配额耗尽(重派无解)」与「模型/网络错误(可重派)」，而不是
		// 把所有 blocked 一视同仁。
		if n.State == "blocked" && n.BlockedReason != "" {
			m["blocked_reason"] = n.BlockedReason
		}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// 复核意图要和探索意图区分开：它不产出新方向，出现在"已结束"里只说明某条
		// 结论被核过一次。带上 review_of 让规划者直接看到核的是哪条结论。
		if k, ok := p["kind"].(string); ok && k == IntentKindReview {
			m["kind"] = IntentKindReview
			if ro, ok := p["review_of"]; ok && ro != nil {
				m["review_of"] = ro
			}
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// capIntentSummaries 逐条截断意图摘要，并把超长的打上 summary_truncated 标记——
// planner 据此知道"这只是方向摘要，细节在 node_detail(id)"，不会把截断当成信息缺失。
func capIntentSummaries(items []map[string]any, max int) []map[string]any {
	for _, m := range items {
		summary, cut := capRunes(m["summary"], max)
		m["summary"] = summary
		if cut {
			m["summary_truncated"] = true
		}
	}
	return items
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	// beliefRecorder 是控制平面的写入口（coverage 模式才注入；nil = 零开销）。
	beliefRecorder BeliefRecorder
	// codeAuditConfig 由 host 注入（P1-M2）。nil = 能力未装配，两个审计工具
	// 都返回"未启用"；agent 包不依赖 server/settings，避免包循环。
	codeAuditConfig CodeAuditConfigProvider
	// codeAuditScope 是本次会话绑定的审计任务范围（源码路径 + 后端）。
	// 代码审计工作台里它优先于全局配置：任务路径即扫描范围。
	codeAuditScope *codeaudit.Config
	// auditStore 是审计候选的读写入口。nil = 只给扫描工具，不给复核/处置工具。
	auditStore auditReviewStore
	// auditTaskCreator 是「对话建审计任务」能力，由 server 注入。nil = 不挂 start_audit_task。
	auditTaskCreator AuditTaskCreator
	// evidenceReplay reads back a finding's bound raw request for mechanical
	// re-send + compare (P7-2). nil = replay_finding_evidence reports unavailable.
	evidenceReplay EvidenceReplay
	// patchStore 由 host 注入（P1-M3）：读写补丁草案与验证结论。
	patchStore PatchStore
	// postexStore 由 host 注入（后渗透）：登记外部 C2 回显工件。
	// nil = postex_* 工具返回「未启用」。
	postexStore PostexStore
	// postexWindowEnd 由 host 注入（G3 授权时间窗）：返回授权窗口结束 unix 秒，
	// 0=无窗口约束。nil=不校验（存量任务零变化）。
	postexWindowEnd func() int64
	// checkpointStore 由 host 注入（v4 P1）：查已完成的串行链步骤，避免重跑。
	checkpointStore CheckpointStore
	// autoAdvancePhase 由 host 注入：按意图手法自动推进任务工作流阶段。
	// nil = 关闭（存量任务行为不变）。见 agent/phase_autoforward.go。
	autoAdvancePhase func(phase string) (bool, db.WorkflowPhase)
	currentIntentID  int64
	as               *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs               *db.CompanyStore // company store (optional)
	ts               *db.ExplorationStore
	worker           string
	taskID           int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// memWrites 本任务已写几条跨任务记忆（R25/P19-2）。单任务上限见
	// memoryWritesPerTask：全局记忆只有一份，一个跑飞的任务不该把它刷满。
	// 只增不清：ToolSet 每个 run 新建一次，生命周期天然等于一次规划/执行。
	memWrites int
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// quotedFacts 是本轮【触发块】里已经贴出结论的事实 id（worker 结束时的输出结论）。
	// 概览的 recent_facts 对这些只留 id 指针、不再重复摘要——同一段结论在一轮里出现
	// 两次是纯浪费，而"上文已引"已经保住了可追溯性（要全文仍可 node_detail(id)）。
	// 仅 planner 装配时设置；graph_overview 被模型自己调用时该集合为空。
	quotedFacts map[int64]bool
	// reviewIntent 非 0 表示本次 run 在复核一条复核意图（见 agent/review.go）：
	// reviewClaims 是它被授权裁决的节点集合，report_finding 在本 run 被拒。
	reviewIntent int64
	reviewClaims map[int64]reviewClaim
	// attributions 返回本任务的 Guard 归因计数(ok/blocked/error)，注入 graph_overview
	// 让 planner 看到「同一向量被 WAF 打回 N 次」就换策略(P6-2)。nil = 无归因(worker/其他)。
	attributions func() map[string]int
	// failureBreakdown 返回本任务按 5 类归一的失败分布(从 run_events 的终态账本派生)。
	// nil = 无账本(测试/未接)→ 态势不出现该块。只给 planner。
	failureBreakdown func() map[string]int
	// observedEndpoints 返回「记录代理在本任务资产上实际抓到过的端点」。注入
	// graph_overview 的 observed_endpoints 块，让 planner 判断某个方向有没有测点
	// 时有实测依据（req_ct 有没有 multipart/xml、端点有没有查询参数），而不是靠猜。
	// 数据源是流量库 exchanges 表——那条链一直在记录，只是从没汇总给规划者。
	// nil = 未接（测试/无流量子系统）→ 态势不出现该块，行为与接入前完全一致。
	observedEndpoints func() []ObservedEndpoint
	// branchDiff 返回本任务目标资产探索树的分枝 diff（资产树版增量）。
	// 未绑定目标 / 无快照返回 nil，态势不出现该块。
	branchDiff func() map[string]any
	// phaseIDs 是方法学清单的 id 集合（懒加载，run 内缓存）。只给 phase 兜底推断
	// 做白名单校验用——清单是数据（运营可增删），而推断用的关键词表是代码里的
	// 静态表，两者会漂移。nil = 还没查过/查不到。
	phaseIDs map[string]bool
	// coverageGap 返回「目标虽已达成、但仍有未测资产/未闭环高危」的缺口描述(P5-2)：
	// (缺口文案, 本任务已续杯波次, 波次上限, 是否有缺口)。goal_met 被调用时用它做续杯
	// 研判：有缺口且未超上限 → 打回，让 planner 自己追加下一层意图。意图生成者始终是
	// planner，这里只提供新判据，不越界。nil = 不启用续杯（worker/main 或未注入）。
	coverageGap func() (gap string, round, max int, has bool)
	// renewMark 在续杯打回后调用，让 planner 侧把本任务波次 +1（跨轮持久，见 Planner）。
	renewMark func()
	// runEnv 是领域执行器(http_request/session_login/job_*/poc_scaffold 等)的运行环境：
	// workDir 决定任务级落盘位置(<workDir>/tasks/<taskID>/)，proxy 决定 HTTP 探测走
	// recording MITM 代理并信任其 CA。零值 = 领域执行器降级为「未配置」错误，而非
	// 空指针崩溃（handler 内部判空）。P5-1。
	runEnv DomainRunEnv
}

// DomainRunEnv 承载领域执行器所需的运行环境（P5-1）。与 ToolSet 分开持有，
// 由 worker 在装配工具前注入；planner/main 不设（它们不该直接探测目标）。
type DomainRunEnv struct {
	WorkDir string // 任务级工作目录根（领域执行器落盘 <WorkDir>/tasks/<taskID>/）
	Proxy   string // recording MITM 代理地址（http://host:port），空 = 直连
	CACert  string // recording 代理的 CA 证书路径（HTTPS 校验用），空 = 系统根
	// UAPool 是客户端 UA 池（settings web_ua_pool）。由 server 每 run 注入；
	// 空 = 用默认池。领域执行器按任务稳定从中取一个，不写死 RAPIER 指纹。
	UAPool []string
	// AllowedLocalTargets 是任务级 allow 规则授权的本地目标（host 或 host:port）。
	// 由 server 从任务的 task_intercept_rules(action=allow) 构造；nil 时只用环境开关。
	AllowedLocalTargets map[string]bool
}

// SetRunEnv 注入领域执行器的运行环境（P5-1）。worker execute 装配工具前调用；
// taskID 已在 ToolSet 上(SetTaskID)。planner/main 不调用，领域工具 handler 判
// runEnv.WorkDir=="" 时返回「未配置」错误，保证它们只在 worker 侧可用。
func (t *ToolSet) SetRunEnv(env DomainRunEnv) { t.runEnv = env }

// SetAttributions 注入 Guard 归因 resolver(P6-2)。planner 装配时设置，graph_overview
// 据此把「被拦截/报错多少次」带进态势块；worker 不设(nil)，避免无关信号污染上下文。
func (t *ToolSet) SetAttributions(fn func() map[string]int) { t.attributions = fn }

// SetFailureBreakdown 注入失败分布 resolver：fn 返回按 FailureCategory 归一的计数。
// 只给 planner 装配（同 SetAttributions），worker 不设(nil)，避免无关信号污染执行上下文。
func (t *ToolSet) SetFailureBreakdown(fn func() map[string]int) { t.failureBreakdown = fn }

// SetObservedEndpoints 注入「记录代理实测到的端点面」resolver。只给 planner 装配：
// 它决定「往哪个方向派意图」，需要知道本任务实际有哪些可打的端点；worker 拿到的
// 是已定方向的执行上下文，端点面由它自己探测，不需要再塞一份（既占上下文、
// 也可能让它在已知端点上打转而不去发现新的）。
func (t *ToolSet) SetObservedEndpoints(fn func() []ObservedEndpoint) { t.observedEndpoints = fn }

// SetBranchDiff 注入资产树分枝 diff resolver。nil = 未启用资产树增量复用。
func (t *ToolSet) SetBranchDiff(fn func() map[string]any) { t.branchDiff = fn }

// hasDirectSources 报告本任务是否只读继承了至少一个来源任务。用于判断"无
// asset_branch_diff 但存在继承资产"是否该打过期无背书标记；读失败按无来源处理。
func (t *ToolSet) hasDirectSources() bool {
	sources, err := t.ts.DirectSourceStores()
	return err == nil && len(sources) > 0
}

// phaseInCatalog 报告某个 phase id 是否在方法学清单里。
//
// 用途只有一个：给「planner 没标 phase、按描述兜底推断」的结果做白名单校验。
// **显式标出来的 phase 不校验**（那是 planner 的选择，未知值只是不计入覆盖度，
// 不污染统计）；兜底推断出来的才校验——它是代码的猜测，比模型的选择更该保守。
//
// 查不到清单（DB 故障/未初始化）时返回 false：兜底宁可不写回，也不写一个
// 不可能被记账的 phase。查不到时不缓存空集，否则 DB 恢复后仍会一直不写回。
func (t *ToolSet) phaseInCatalog(phase string) bool {
	phase = normalizePhase(phase)
	if phase == "" {
		return false
	}
	if t.phaseIDs == nil {
		ids := map[string]bool{}
		if t.ts != nil {
			if usage, _, err := t.ts.TechniqueCoverage(); err == nil {
				for _, u := range usage {
					if u.ID != "" {
						ids[normalizePhase(u.ID)] = true
					}
				}
			}
		}
		if len(ids) > 0 {
			t.phaseIDs = ids
		}
	}
	return t.phaseIDs[phase]
}

// SetCoverageGap 注入「覆盖缺口」resolver + 波次递增回调(P5-2 续杯研判)。planner 装配
// 时设置：goal_met 被调用且目标已达成时，若仍有未测资产/未闭环高危且未超波次上限，则
// 打回并注入续杯依据，由 planner 自己追加下一层意图。波次计数由 planner 侧跨轮持久。
func (t *ToolSet) SetCoverageGap(gap func() (string, int, int, bool), mark func()) {
	t.coverageGap = gap
	t.renewMark = mark
}

// defaultRenewMaxRounds 是覆盖缺口续杯的默认波次上限（P5-2）。比 Pojun 的 10 保守：
// 续杯是为补齐覆盖，不是无限续命。
const defaultRenewMaxRounds = 3

// SetQuotedFacts 标注本轮触发块已经引述过的事实，供 graphOverviewData 去重。
func (t *ToolSet) SetQuotedFacts(ids []int64) {
	if len(ids) == 0 {
		return
	}
	t.quotedFacts = make(map[int64]bool, len(ids))
	for _, id := range ids {
		t.quotedFacts[id] = true
	}
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(taskID, id int64, host string)
	ProbeSite(taskID, id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// ParseID reads an id from a tool argument that may arrive as a JSON number (5)
// or a numeric string ("5"). Absent/unparseable values return 0. The server's
// host tools use the same reader, so finding/profile ids behave identically in
// the in-task and cross-task paths.
func ParseID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pid is the in-package shorthand for ParseID.
func pid(raw json.RawMessage) int64 { return ParseID(raw) }

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	return toolconv.Object(props, required...)
}
func str(desc string) map[string]any { return toolconv.String(desc) }
func intp(desc string) map[string]any {
	return toolconv.Integer(desc)
}
func idp(desc string) map[string]any {
	return toolconv.Integer(desc)
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) { return toolconv.Result(v) }

// --- read tools (planner + worker) ---

func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// verify_cell：coverage 收敛抽查的零推理判定（reach 模式不会用到，描述里已声明前提）。
		t.verifyCellTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// R25/P19-2 长期记忆：planner 可读可写——写完下一轮规划就能用上。
		// 全局只有一份，写入靠 record_memory 的克制规则（单任务 ≤5 条、拒真凭据）。
		t.recallMemory(), t.recordMemory(),
		// kb_search：派活前先确认「这个产品有没有现成路径 / 这个 CVE 有没有模板」，
		// 否则派出去的 intent 是空壳（库是离线 embed，不耗外部配额）。
		t.kbSearch(),
		// P1-M2 白盒审计：planner 可派白盒方向；未启用时工具自身报"能力未启用"。
		t.scanSourceTree(), t.auditDiff(),
	}
}
