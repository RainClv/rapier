package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)、pinned_facts(仍被在跑意图依赖的事实)、related_tasks(直接来源任务目录，正文按需 list_facts/node_detail 取)。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
// countFindingVerification 把漏洞按证据等级分成「未复现」与「已复核但不可测」两桶。
// 纯函数（从 graphOverviewData 抽出）：verified 两桶都不计；untestable 必须与
// unverified 分开——否则 planner 会反复派复核意图去重测那些环境上根本测不了的洞
// （P4-1 的循环）。返回 (unverified, untestable)。
func countFindingVerification(nodes []*db.Node) (unverified, untestable int) {
	for _, n := range nodes {
		switch n.Verification {
		case db.FindingVerifyVerified:
			// 已复现，不进任何待办桶。
		case db.FindingVerifyUntestable:
			untestable++
		default:
			unverified++
		}
	}
	return unverified, untestable
}

func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gm := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		if ac, ok := p["acceptance"].(string); ok && strings.TrimSpace(ac) != "" {
			gm["acceptance"] = ac // 可核验验收标准：prove_goal 前对照它，不是按目标文本自行判断
		}
		gsum = append(gsum, gm)
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		// 正文可能很长（实测最长约 1200 字符），每轮都随态势重发——截到 hintTextMax，
		// 全文用 node_detail(id) 召回（hint 也是探索节点）。
		text, cut := capRunes(p["text"], overviewHintTextMax)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": text}
		if cut {
			hint["text_truncated"] = true
		}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// P7-3：五类因果边的最短链，只读提示——规划器可参照，不派单、不当证据。
	// 图本身不改，也不据此调用 add_intent / prove_goal。
	pathNodes, _ := t.ts.Nodes(attackPathMaxNodes)
	out["attack_paths"] = computeAttackPaths(pathNodes, edges)
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                      // 探索事实/结论数（含否定结论）
	// 等级由 findings 表带出（一次查询，不逐条回查）：planner 判目标时最需要知道的
	// 不是「有几个漏洞」，而是「哪几个只有自述证据」。
	// 吞错误会让 Verification 全零值 → unverified 计数被系统性高估 → planner 依据
	// 被污染的证据等级判定目标（体检报告第四节 P2-1）。失败必须留日志，显式降级。
	if err := t.ts.PopulateFindingVerification(vulnNodes); err != nil {
		log.Printf("[graph_overview] PopulateFindingVerification 失败（%d 条漏洞的证据等级降级为未知）: %v", len(vulnNodes), err)
	}
	unverified, untestable := countFindingVerification(vulnNodes)
	if unverified > 0 {
		// 只在真有未复现漏洞时出现，避免零值字段常驻每位 planner 上下文。
		out["findings_unverified"] = unverified
	}
	if untestable > 0 {
		// 有阻塞证据、不值得再派复核的那部分；说明见 planner 提示词。
		out["findings_untestable"] = untestable
	}
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	// 每条只留 {id, summary, from_intent?, verification?}；verification 只对非 verified
	// 打标（见上），已复现的不占 token。
	listedIDs := make(map[int64]bool, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		if n.Verification != "" && n.Verification != db.FindingVerifyVerified {
			m["verification"] = n.Verification
		}
		findingList = append(findingList, m)
		listedIDs[n.ID] = true
	}
	out["finding_list"] = findingList
	// primitives：已复现的高危漏洞的**可组合视图**。finding_list 回答「有哪些洞」，
	// primitives 回答「手上有什么原语、能喂给下一跳什么」。没有原语时不出现该字段，
	// 避免零值常驻每一位 planner 上下文。规则见 primitives.go。
	//
	// listedIDs 用于**同一条消息内的去重**：这批原语大多本来就在 finding_list 里，
	// 再带一遍 summary 是纯重复（实测占 17% 的态势体积、2.1KB/轮）。省略后 planner
	// 按 id 到 finding_list 里读同一段摘要即可，信息没丢、可追溯性还在。
	if prims := findingPrimitives(vulnNodes, listedIDs); len(prims) > 0 {
		out["primitives"] = prims
	}
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	// 两条 P1-8 的减法：
	//  ① 摘要按 factSummaryMax 截断（与 list_facts 同一把尺，正文 node_detail 取）；
	//  ② 本轮触发块已经贴出结论的事实（quotedFacts，worker 输出原文）只留 id 指针——
	//     同一段结论一轮里出现两遍是纯重复，信息没丢，可追溯性也还在。
	const recentFactsCap = 20
	inWindow := make(map[int64]bool, recentFactsCap)
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		inWindow[n.ID] = true
		if t.quotedFacts[n.ID] {
			m := map[string]any{"id": n.ID, "quoted": true}
			if from := factFrom[n.ID]; from > 0 {
				m["from_intent"] = from
			}
			recentFacts = append(recentFacts, m)
			continue
		}
		m := compactFact(n) // 含摘要上限 + summary_truncated 标记
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// pinned_facts（P1-8 pin）：open/running 意图的上游事实即使已经滑出最新窗口，也必须
	// 每轮可见——它们是在跑工作的依据，看不见就只能重复论证或推翻自己的前提。
	// 窗口里已有的不重复给（去重），最多 pinnedFactsCap 条。
	if live := append(append([]*db.Node{}, fr...), running...); len(live) > 0 {
		if pins := pinnedFacts(factNodes, parentsOf, live, inWindow, pinnedFactsCap); len(pins) > 0 {
			out["pinned_facts"] = pins
		}
	}
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。摘要逐条截断：实测最长 1228
	// 字符，12 条就是 12.6KB/轮，而"别重复派"只需看懂方向，全文仍可 node_detail。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = capIntentSummaries(compactIntents(recentDone, parentsOf, yieldsOf), overviewDoneIntentSummaryMax)
	// R25/P19-1：终态经验层放"每轮都变"档的最末尾（见 overview_order.go），
	// 它每轮随新终态增长，绝不能排在 finding_list/primitives 前面。
	if reflections := plannerReflectionSummaries(t.ts, 8); len(reflections) > 0 {
		out["intent_reflections"] = reflections
	}
	// R25/P19-2：跨任务记忆索引——只有名字/摘要/龄期，正文靠 recall_memory 取。
	// 写入是低频事件（单任务 ≤5 条），但一旦写入这一段就变，所以同样垫底。
	if idx := plannerMemoryIndex(memoryIndexCap); len(idx) > 0 {
		out["memory_index"] = idx
	}
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		m := map[string]any{}
		if !t.coverageDisabled {
			if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
				m["denominator"] = cov.Denominator
				m["tested"] = cov.Tested
				m["by_type"] = cov.ByType
				m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
				if cov.Denominator == 0 {
					m["pct"] = nil
					m["status"] = "范围未锚定"
				} else {
					m["pct"] = cov.Pct
				}
			}
		}
		if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
			// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
			// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
			m["host_count"] = len(hosts)
		}
		if len(m) > 0 {
			out["coverage"] = m
		}
		// P19-9：资产 × 手法 × 漏洞的同源交叉矩阵，只作交叉核对基线，
		// 与 P2-5 端点三元组共用 anchors 账本，不新增记账点。
		if matrix, merr := t.as.CoverageMatrixCross(t.taskID); merr == nil {
			if block := coverageMatrixBlock(matrix); block != nil {
				out["coverage_matrix"] = block
			}
		}
	}
	// 方法学清单拆两块注入（都只给 planner）：写 phase 的是 add_intent（planner 专属
	// 工具），其它角色拿到既用不上、又要白付 token。
	//
	//   catalog（静态）：全部 phase 的 id+label 与用法规则。只在运营增删 phase 时变，
	//     排在态势第 2 位（overviewKeyOrder ①），每轮 100% 命中前缀缓存。它回答
	//     "这条任务有哪些手法可派"——planner 派意图时靠它认 id 的含义。
	//   methodology（动态）：covered/uncovered/attempted。每产出一条带 phase 的新
	//     事实就变，所以只能垫底（⑤），与 coverage/endpoints 同频。它回答"哪些手法
	//     已经有结论、哪些派过没结果"。
	//
	// 合成一个字段的旧写法曾让动态部分绑架静态部分：一次新结论就作废后面 14KB 的
	// 前缀缓存（含 finding_list+primitives 4.7KB）。
	if t.worker == "planner" {
		catalogBlk, blk := t.techniqueBlocksFor()
		if catalogBlk != nil {
			out["catalog"] = catalogBlk
		}
		if blk != nil {
			out["methodology"] = blk
		}
		// endpoints / next（P2-5 覆盖率三元组的接口维度）：只在规划者侧注入，受同一个
		// 覆盖度开关约束。三个维度全部来自既有账本（endpoint 资产 + params + 事实 phase），
		// 不新增记账点；账本为空时不刷屏，只在"已经有事实"的任务上给一条提醒。
		if !t.coverageDisabled && t.as != nil && t.taskID > 0 {
			// 历史任务（事实全产生于 phase 标注上线前）的 uncovered 不是"没测过"，
			// 拿它去算 next 会推着模型重做已完成的方向——这类任务只给账本、不给指向。
			legacy := blk != nil && blk["legacy_unlabeled"] == true
			// tactical_prior（R23）：沿已验证原语的因果边推荐下一跳手法。与 next
			// 正交——next 看「端点×手法」的覆盖缺口，它看「手上的原语能接哪条链」。
			// 同样受 legacy 门控：老任务 uncovered 不可信，推链会指错方向。
			if !legacy {
				if chain := tacticalPrior(vulnNodes, uncoveredIDs(blk)); len(chain) > 0 {
					out["tactical_prior"] = chain
					// 目标约束层（方案 §4.3）：把 tactical_prior 按「离未满足前置条件的距离」
					// 重排成 planning_constraints —— 让 planner 从「看到什么扩什么」变成
					// 「还差什么补什么」。只重排、不升格、不证明目标。
					if goalsNodes, gerr := t.ts.ListByKind(db.KindGoal, 100); gerr == nil {
						if constraints := BuildGoalConstraints(goalsNodes, vulnNodes, chain); len(constraints) > 0 {
							out["planning_constraints"] = constraints
						}
					}
				}
			}
			if cov, err := t.as.EndpointCoverage(t.taskID, endpointRowsShown); err == nil {
				if cov.Total > 0 {
					out["endpoints"] = endpointBlock(cov, endpointRowsShown)
					if !legacy {
						if next := nextEndpointAction(cov, uncoveredIDs(blk)); next != nil {
							out["next"] = next
						}
					}
				} else if len(factNodes) > 0 && !legacy {
					if next := nextEndpointAction(cov, uncoveredIDs(blk)); next != nil {
						out["next"] = next
					}
				}
			}
		}
		// observed_endpoints：记录代理**实测**到的端点面，给 planner 判断「某个方向
		// 在本任务上有没有测点」提供依据——multipart → 上传面、请求体能是 xml → XXE
		// 面、有查询参数 → 注入面。这些是正向证据，永远不会错。
		// 注意它**不能**用来排除方向：没观察到只说明还没访问到，note 里写明了这一点。
		// 无数据时不出现，零成本。
		//
		// probe（3.14）：把「端点面 → 该派哪个方向」这一步从模型推理搬进代码。
		// 33 个 phase × 十几个端点 × 四个字段的确定性匹配，模型做既不可靠（漏判 =
		// 永久绕开真实攻击面）又费 token；测点签名表（agent/probe.go）算完，模型
		// 只读结论。resolver 只调一次，两块共用同一批数据。
		if t.observedEndpoints != nil {
			rows := t.observedEndpoints()
			if ep := observedEndpointBlock(rows); ep != nil {
				out["observed_endpoints"] = ep
				// 只提示「清单上尚无结论、且端点面上确实有测点」的方向。已覆盖的不必
				// 再提示；一个都没有时不出这块（不占上下文）。
				if pb := probeBlock(rows, uncoveredIDs(blk)); pb != nil {
					out["probe"] = pb
				}
			}
		}
		// guard_attributions（P6-2）：本任务 Guard 的 ok/blocked/error 归因计数。只在
		// 确有拦截/报错时注入(零值字段不常驻上下文)，planner 据此看到「被 WAF/平台拦
		// 打回 N 次」就换向量，而不是反复撞墙烧 token。error 高=工具/环境在坏，先诊断。
		if t.attributions != nil {
			if attr := guardAttributionBlock(t.attributions()); attr != nil {
				out["guard_attributions"] = attr
			}
		}
		// asset_branch_diff（资产树增量）：本任务目标相对上轮资产树快照的分枝
		// 四分类。NEW/CHANGED 分枝才值得从入口深测，UNCHANGED 继承上轮结论。
		// 未绑定目标或无快照时 resolver 返回 nil，态势不出现该块。
		if t.branchDiff != nil {
			if bd := t.branchDiff(); bd != nil {
				out["asset_branch_diff"] = bd
			} else if t.hasDirectSources() {
				// 当前任务绑定了目标却拿不到 diff（无上轮快照），或有来源但没启用
				// resolver：继承资产没有过期复核背书，planner 不得当"已验证仍在"。
				out["asset_staleness"] = "无本轮 asset_branch_diff——继承资产结论无过期复核背书，需绑目标建快照后再复用"
			}
		} else if t.hasDirectSources() {
			out["asset_staleness"] = "本任务未启用 asset_branch_diff——继承资产结论无过期复核背书"
		}
		// failure_breakdown（W1）：本任务按 5 类归一的失败分布，从 run_events 的终态
		// 账本 + Guard 归因派生——不是模型自述，也不引入概率分。planner 看到 env_timeout
		// 占多数就知道该调预算/换工具而非改推理提示；reasoning 占多数才改规划策略。
		if t.failureBreakdown != nil {
			if fb := failureBreakdownBlock(t.failureBreakdown()); fb != nil {
				out["failure_breakdown"] = fb
			}
		}
	}
	// 认知防线支柱二+三：图级自动翻案 + 假设漂移硬闸门。
	// 无条件每轮运行（不依赖 t.as/端点等可选 resolver），只依赖探索图本身。
	// 带上被新证据推翻的旧否定结论（及其 stale 依赖方）与"连续意图在同一否定假设
	// 上耗尽"的强制重审信号——都是代码确定性派生，不依赖模型自觉回头质疑地基。
	if l := NewAssumptionLedger(t.ts); l != nil {
		if blk := l.Scan().OverviewBlock(); blk != nil {
			for k, v := range blk {
				out[k] = v
			}
		}
	}
	if d := (DriftDetector{}).Analyze(t.ts); d.Triggered {
		if blk := d.OverviewBlock(); blk != nil {
			for k, v := range blk {
				out[k] = v
			}
		}
	}
	return out
}

// failureBreakdownBlock 决定失败分布是否进 graph_overview。全零或空不注入——
// 与 guardAttributionBlock 同一纪律：零值字段不常驻上下文白付 token。
func failureBreakdownBlock(fb map[string]int) map[string]int {
	if len(fb) == 0 {
		return nil
	}
	total := 0
	for _, n := range fb {
		total += n
	}
	if total == 0 {
		return nil
	}
	return fb
}

// guardAttributionBlock 决定 guard 归因是否进 graph_overview（P6-2）。只有确有
// blocked 或 error 时才返回非 nil——纯 ok 或空计数不注入，避免零值字段常驻每位
// planner 的上下文白付 token。
func guardAttributionBlock(attr map[string]int) map[string]int {
	if len(attr) == 0 {
		return nil
	}
	if attr["blocked"] <= 0 && attr["error"] <= 0 {
		return nil
	}
	return attr
}

// uncoveredIDs 从 methodology 块里取未覆盖手法 id（已按价值排序）。
func uncoveredIDs(blk map[string]any) []string {
	if blk == nil {
		return nil
	}
	raw, ok := blk["uncovered"].([]string)
	if !ok {
		return nil
	}
	return raw
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

// 态势体积预算（P1-8）。实测依据（2026-11-19，真实库里节点最多的两个任务）：
// 一轮 graph_overview 序列化后 56KB≈16.5k token，构成 related_tasks 26KB(45%)、
// recent_done_intents 12.6KB(22%)、hints 8KB(14%)、recent_facts 6.8KB(12%)。
// planner 每轮都是全新会话、这段内容不享受缓存，所以它等于每轮的固定白送开销。
// 处理原则：**常驻目录，正文按需召回**（每处截断都留 node_detail(id) / list_facts 的出口），
// 以及把"被在跑意图依赖的事实"固定住（pin），不让它滑出最新的时间窗。
const (
	overviewIntentSummaryMax = 200 // 已结束意图摘要上限（pin 的事实也用这把尺）
	// 已结束意图在态势里的摘要上限：比 pin 的窄一档。它唯一的职责是「别重复派、
	// 别重复挖」，看懂方向就够；全文仍可 node_detail(id)。12 条 × 200 字符在中文里
	// 是约 4.1KB，占态势 27%，且整块每轮重发（新意图完成会插到最前，整块位移）。
	overviewDoneIntentSummaryMax = 150
	overviewHintTextMax          = 400 // 战略提示正文（实测最长约 1200 字符）
	pinnedFactsCap               = 4   // 在跑/待跑意图正依赖的事实，每轮固定可见
)

// relatedCatalog*：关联任务每轮只给"目录"（计数 + top 项），不再是整块黑板直出。
// 一个来源原本能吃掉 8k runes（≈26KB），目录化后约 1–2KB，差额靠按需工具取回。
const (
	relatedCatalogTaskText    = 160
	relatedCatalogGoalText    = 120
	relatedCatalogFactText    = 120
	relatedCatalogFindingText = 120
	relatedCatalogIntentText  = 140
	relatedCatalogResultText  = 200
	relatedCatalogHintText    = 200
	relatedCatalogMaxGoals    = 3
	relatedCatalogMaxFacts    = 4
	relatedCatalogMaxFindings = 3
	relatedCatalogMaxIntents  = 3
	relatedCatalogMaxHints    = 2
	relatedCatalogMaxDigests  = 3
)

// capRunes 按 rune 截断任意文本值并报告是否真的截了；非字符串用 fmt.Sprint 归一。
// 用 rune 而非 byte：中文按字节切会把多字节字符切坏（tools_overview_test 守住这条）。
func capRunes(v any, max int) (string, bool) {
	var text string
	switch value := v.(type) {
	case nil:
		return "", false
	case string:
		text = strings.TrimSpace(value)
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" || max <= 0 {
		return "", false
	}
	runes := []rune(text)
	if len(runes) <= max {
		return text, false
	}
	if max == 1 {
		return "…", true
	}
	return string(runes[:max-1]) + "…", true
}

// pinnedFacts 选出"当前 open/running 意图依赖、但已经不在最新窗口里"的上游事实。
// 这些事实是在跑工作的依据：一旦滑出窗口，planner 只能看到下游意图、看不到它凭什么叫
// 得动，于是要么重复论证要么反过来推翻自己的前提（实测真实库有 10 条属于这一类）。
// 纯函数（不查库），顺序按意图 id 降序 → 结果稳定可测。
func pinnedFacts(factNodes []*db.Node, parentsOf map[int64][]int64, live []*db.Node, inWindow map[int64]bool, limit int) []map[string]any {
	if limit <= 0 || len(factNodes) == 0 || len(live) == 0 {
		return nil
	}
	factByID := make(map[int64]*db.Node, len(factNodes))
	for _, n := range factNodes {
		factByID[n.ID] = n
	}
	sorted := append([]*db.Node(nil), live...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID > sorted[j].ID })
	seen := map[int64]bool{}
	out := make([]map[string]any, 0, limit)
	for _, intent := range sorted {
		for _, pid := range parentsOf[intent.ID] {
			if seen[pid] || inWindow[pid] {
				continue
			}
			fact := factByID[pid]
			if fact == nil {
				continue // 上游可能是意图/漏洞，只有 fact 进 pin
			}
			seen[pid] = true
			var payload map[string]any
			_ = json.Unmarshal(fact.Payload, &payload)
			summary, cut := capRunes(payload["summary"], overviewIntentSummaryMax)
			m := map[string]any{"id": pid, "summary": summary, "supports_intent": intent.ID}
			if cut {
				m["summary_truncated"] = true
			}
			if c, ok := payload["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
			out = append(out, m)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews 渲染"直接来源任务"的只读【目录】，而不是整块黑板。
//
// P1-8 实测：整块直出时一个来源就能吃掉 8k runes（≈26KB，占一轮态势的 45%），而
// planner 每轮都是新会话、这段内容不享受缓存。改成目录后每轮只带"哪个任务、做到哪、
// 手上有什么结论"（计数 + top 项），正文一律按需召回 —— list_facts(q=)/list_findings/
// node_detail(id)/get_worker_output(id)/expand_digest(id) 本来就能读直接来源任务
// （GetNodeWithSources / ListByKindPageWithSources），所以这不是砍能力，而是把
// "常驻全文"换成"按需取全文"。继承仍只读一层：只读来源任务自己的 local store，
// 不再递归它的来源。
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// 来源任务自己折叠进 digest 的成员不再平铺（§2 cross-task 只读折叠视图）。
		hidden := hiddenMembersFor(ts)
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
		}
		desc, descCut := capRunes(source.Task.Description, relatedCatalogTaskText)
		goal, goalCut := capRunes(source.Task.Goal, relatedCatalogTaskText)
		item["task"] = map[string]any{"description": desc, "goal": goal, "status": source.Task.Status}
		if descCut || goalCut {
			item["task_truncated"] = true
		}

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedCatalogMaxGoals)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			text, _ := capRunes(payload["text"], relatedCatalogGoalText)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": text,
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedCatalogMaxHints)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			text, _ := capRunes(payload["text"], relatedCatalogHintText)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": text,
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		// facts / findings：先多取一点再跳过折叠成员，最后只留 top N。
		facts, _ := ts.ListByKind(db.KindFact, relatedCatalogMaxFacts*4)
		findings, _ := ts.ListByKind(db.KindFinding, relatedCatalogMaxFindings)
		// 台账按 findings.id 键入：先用 node_id 批量补出 FindingID，继承洞才能带上
		// 陈旧度。失败不致命——annotateFindingFreshness 会把缺 id 当"无记录"处理。
		if len(findings) > 0 {
			_ = ts.PopulateFindingTrafficIDs(findings)
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"], _ = capRunes(entry["summary"], relatedCatalogFindingText)
			if finding.FindingID > 0 {
				entry["finding_id"] = finding.FindingID
			}
			t.annotateFindingFreshness(entry, finding.FindingID)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, relatedCatalogMaxFacts)
		for _, fact := range facts {
			if len(recentFacts) >= relatedCatalogMaxFacts {
				break
			}
			if hidden(fact.ID) {
				continue // 已折进来源任务的 cold_digests —— 用 expand_digest(id) 读正文
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"], _ = capRunes(m["summary"], relatedCatalogFactText)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		// intents：最近结束的 top N（意图 + 一句结果结论）。全文用 node_detail(id)。
		recentDoneRaw := recentTerminalIntents(ts, relatedCatalogMaxIntents*3)
		recentDone := make([]*db.Node, 0, relatedCatalogMaxIntents)
		for _, intent := range recentDoneRaw {
			if len(recentDone) >= relatedCatalogMaxIntents {
				break
			}
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"], _ = capRunes(intentResults[i]["summary"], relatedCatalogIntentText)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"], _ = capRunes(resultSummary, relatedCatalogResultText)
			}
		}
		item["recent_intent_results"] = intentResults

		// 折叠冷区只给 digest id：正文用 expand_digest(id)（跨任务可展开）。
		if cds, more := coldDigestsRecent(ts, relatedCatalogMaxDigests); len(cds) > 0 {
			ids := make([]int64, 0, len(cds))
			for _, cd := range cds {
				if id, ok := cd["id"].(int64); ok {
					ids = append(ids, id)
				}
			}
			if len(ids) > 0 {
				item["cold_digest_ids"] = ids
			}
			if len(more) > 0 {
				item["cold_digests_more"] = more
			}
		}

		// counts：让 planner 知道"目录外面还有多少"，不会把 top N 当成全部。
		counts := map[string]any{}
		if stats, err := ts.Stats(); err == nil {
			for kind, key := range map[string]string{
				db.KindFact: "facts", db.KindFinding: "findings", db.KindGoal: "goals",
				db.KindHint: "hints", db.KindIntent: "intents", db.KindDigest: "digests",
			} {
				if n := stats[kind]; n > 0 {
					counts[key] = n
				}
			}
		}
		if len(counts) > 0 {
			item["counts"] = counts
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				item["asset_scope_count"] = len(scopeRows) // 范围明细按需：list_assets / 覆盖度已计入分母
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		item["detail_hint"] = "这是来源任务目录（计数 + top 项），不是全文。要更多：list_facts(q=…)、list_findings、node_detail(id)、get_worker_output(id)、expand_digest(id)。"
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	// 复核裁决跟着结论一起出现：否则规划者会把"已复核且未复现"的结论继续当铁案用。
	if rv, ok := p["review"].(map[string]any); ok {
		if v, ok := rv["verdict"].(string); ok && v != "" {
			m["review"] = v
		}
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	// verification 只在节点被 finding-aware 读取填充过时才有值；为空说明这条不是
	// 漏洞节点或还没带出等级，此时不写字段（缺省即"未知"，不要凭空标成 unverified）。
	if n.Verification != "" {
		m["verification"] = n.Verification
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
					// 继承洞带陈旧度：台账裁决决定它是否已过期 / 须本任务复核。
					// 本任务自己的洞不需要——它的证据就在本任务里。
					t.annotateFindingFreshness(m, n.FindingID)
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	// conditions 是结论成立的限定条件（身份/参数/方法/时间），摘要压缩时绝不能丢——
	// 否则「当前身份 403」会被读成「接口无法访问」，后续 worker 直接排除未试身份/路径。
	// 只带结构化键值，长度很小；摘要截断也不影响它。
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["conditions"].(map[string]any); ok && len(c) > 0 {
			m["conditions"] = c
		}
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 继承洞的全文也要带陈旧度：目录/list_findings 标了 stale/needs_retest，
			// 这里取全文时不能漏，否则规划者看到证据详情又把它当当前有效结论。
			if n.Inherited && n.Kind == db.KindFinding {
				fresh, meta := t.findingFreshnessFor(n.FindingID)
				if raw, merr := json.Marshal(n); merr == nil {
					var full map[string]any
					if json.Unmarshal(raw, &full) == nil {
						applyFindingFreshness(full, fresh, meta)
						return jsonResult(full)
					}
				}
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	// Phase 标这条方向属于方法学清单里的哪一类手法（sqli / xss / idor …，id 见
	// methodology_phases）。可选：纯侦察、跨类综合的意图可以不带。带了的价值在于
	// 其产出的事实会自动继承它，从而计入技术覆盖度——planner 若不标，覆盖度永远
	// 不涨（这也是本字段存在的唯一理由，别指望 worker 自己猜）。
	Phase string `json:"phase"`
	// Kind 意图形态：空/normal = 普通探索意图；"review" = 复核意图（见 agent/review.go）。
	// 复核意图由 worker 用另一套纪律执行，只产出裁决、不产出新方向或新漏洞。
	Kind string `json:"kind"`
	// ReviewOf 复核意图的待核节点 id（必须已在图里存在）。仅 kind=review 时有意义。
	ReviewOf []json.RawMessage `json:"review_of"`
	// Hypothesis 本方向的假设（P6-5）：这条方向想验证/利用的猜想是什么。可选，但
	// 给了能让 worker 领单时知道 definition of done、planner 下轮判「有没有产出」有锚。
	Hypothesis string `json:"hypothesis"`
	// CellID 是控制平面（coverage 模式）里本意图要消解的探索前沿 cell id。
	// 可选：reach 模式完全不用；coverage 模式下 planner 从 frontier 投影里取。
	// worker 收场时的 fact 写回会锚定同一个 cell，使"意图"成为状态转换操作。
	CellID json.RawMessage `json:"cell_id"`
	// SuccessCriteria 本方向的成功判据（P6-5）：什么算「这条方向做成了」（拿 flag /
	// 复现某漏洞 / 确认某端口关闭等）。可选，给了 worker 才有明确的完成标准。
	SuccessCriteria string `json:"success_criteria"`
}

// dedupeIntent 是 P6-6 的意图派发硬去重判据：把新 summary 与同任务已在跑的意图
// summary 做确定性比对。判重口径刻意保守（对齐 Pojun 0.3.26）：
//   - 归一化（去空白/小写/去标点）后完全相同 → 重复；
//   - 互相包含（一个 summary 是另一个的子串）且两者都 ≥ dedupeMinLen 字符 → 重复；
//   - P14-2 第三闸：SimHash 64 位汉明距离 ≤ simNearThreshold 且两侧都 ≥ simShortTextLen → 重复。
//
// 第三闸只拦改写后仍高度同簇的（如只换了标点/语序/同义修饰），阈值刻意保守；
// 语义判重仍靠 planner 看态势，宁可漏判不误杀不同方向。
func dedupeIntent(summary string, active []*db.Node) (dup bool, dupSummary string) {
	norm := normalizeForDedupe(summary)
	if norm == "" {
		return false, ""
	}
	near := len([]rune(norm)) >= simShortTextLen
	var nearFP uint64
	if near {
		nearFP = simhashText(norm)
	}
	for _, n := range active {
		if n == nil {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		other, _ := p["summary"].(string)
		onorm := normalizeForDedupe(other)
		if onorm == "" {
			continue
		}
		if norm == onorm {
			return true, other
		}
		if len([]rune(norm)) >= dedupeMinLen && len([]rune(onorm)) >= dedupeMinLen &&
			(strings.Contains(norm, onorm) || strings.Contains(onorm, norm)) {
			return true, other
		}
		if near && len([]rune(onorm)) >= simShortTextLen &&
			hamming64(nearFP, simhashText(onorm)) <= simNearThreshold {
			return true, other
		}
	}
	return false, ""
}

// dedupeMinLen 是互相包含判重的最小字符数（按 rune 计，中文一字一 rune）。太短的
// 字面包含（如「扫描」「测注入」）太常见会误杀不同方向；8 个字符对中文已是具体方向、
// 对英文也不至于误杀常见短词。Pojun 原值 12 按英文计，中文 10 字已是完整意图，故下调。
const dedupeMinLen = 8

// normalizeForDedupe 归一化 summary：去空白、小写、去常见标点，让「同一件事」的
// 不同写法（大小写/空格/标点差异）归到同一串。
func normalizeForDedupe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			continue
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r >= 'A' && r <= 'Z':
			b.WriteRune(r) // 字母/数字保留(大写统一在外层处理)
		case r >= 0x4e00 && r <= 0x9fff: // CJK 统一表意
			b.WriteRune(r)
		default:
			continue // 标点/符号丢弃
		}
	}
	return strings.ToLower(b.String())
}

// intentDedupeKey 用「归一化 summary + 资产集合 + 手法 + 复核标记」生成稳定幂等键。
// summary 走 normalizeForDedupe（忽略大小写/空白/标点），所以重放同一次 add_intent
// 时 key 不变；priority/hypothesis/success_criteria 刻意不进键——同一方向的措辞修饰
// 不该产生第二条意图。reviewOf 参与键：同一句话的探索意图与复核意图是不同的活。
func intentDedupeKey(summary, phase, kind string, reviewOf, anchors []int64) string {
	sorted := func(in []int64) []int64 {
		out := append([]int64(nil), in...)
		sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
		return out
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%v|%v", normalizeForDedupe(summary), phase, kind, sorted(anchors), sorted(reviewOf))
	return "intent:" + hex.EncodeToString(h.Sum(nil))
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	// 意图形态：普通探索 / 复核。拼错的 kind 直接报错而不是静默降级——否则一条本该
	// 复核的意图会以探索身份跑掉，复核纪律整段失效，而图上看起来一切正常。
	kind := strings.ToLower(strings.TrimSpace(it.Kind))
	if kind == "normal" || kind == "explore" {
		kind = ""
	}
	var reviewOf []int64
	switch kind {
	case "":
		if len(it.ReviewOf) > 0 {
			return 0, fmt.Errorf("review_of 只在 kind=review 时可用；普通探索意图的待核对象没有意义")
		}
	case IntentKindReview:
		reviewOf = pidList(it.ReviewOf)
		if len(reviewOf) == 0 {
			return 0, fmt.Errorf("复核意图必须给 review_of：列出要核的 fact/finding 节点 id（只核一条也要写成数组）")
		}
		if len(reviewOf) > 5 {
			return 0, fmt.Errorf("一条复核意图最多核 5 条结论（当前 %d 条）：复核要逐条重放，摊太多会退化成走过场；请拆成多条意图", len(reviewOf))
		}
		for _, rid := range reviewOf {
			n, err := t.ts.GetNode(rid)
			if err != nil || n == nil {
				return 0, fmt.Errorf("review_of 里的 %d 不在本任务图中：复核只能针对本任务已有的事实(fact)/发现(finding)", rid)
			}
			if n.Kind != db.KindFact && n.Kind != db.KindFinding {
				return 0, fmt.Errorf("review_of 里的 %d 是 %q 节点：只能复核事实(fact)或发现(finding)", rid, n.Kind)
			}
		}
		// 复核意图天然派生自被核结论（血缘从意图指向结论），planner 没显式给
		// parent_ids 时自动补上，图里因此不会出现"凭空出现的复核"。
		if len(parents) == 0 {
			parents = append(parents, reviewOf...)
		}
	default:
		return 0, fmt.Errorf("kind 只能是空（普通探索）或 review（复核），收到 %q", it.Kind)
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	// 方法学标记：意图带着它，其产出的事实才能计入技术覆盖度（见 agent/methodology.go）。
	//
	// 兜底（3.14）：planner 实测只有约 58% 的意图带 phase（它把 phase 当「建议」，
	// 纯侦察/跨类综合还会刻意不填），剩下 42% 白丢三样东西：事实继承不了 phase
	// （覆盖度统计失真）、worker 拿不到场景骨架、planner 下轮看到该方向仍是
	// 「未覆盖」于是反复重派同一方向。
	//
	// **写回 payload 是关键**：只在渲染时推断，账本里仍是空的，覆盖度不会因它
	// 改善。推断按描述保守匹配（agent/playbook.go 的 inferPhaseUnique），命中才写。
	//
	// 用 inferPhaseUnique 而不是 inferPhase：后者在多方向描述上会挑优先级最高的
	// 那个，拿它记账就把一条跨方向意图记到单一方向上（实测：一条同时涉及
	// cmdi/ssti/lfi 的复核意图被记成 ssti，另外两个方向的结论全落到 ssti 账上）。
	// 记账要的是"确定"——唯一命中才写，不写只是这条不计入覆盖度，写错则是把
	// 已覆盖方向的事实搬到别的方向，账直接烂掉。
	phase := normalizePhase(it.Phase)
	if phase == "" {
		phase = inferPhaseUnique(it.Summary)
		if phase != "" && !t.phaseInCatalog(phase) {
			phase = "" // 推断出来的但不在清单里（如 recon）→ 不写，避免记到不存在的手法上
		}
	}
	if phase != "" {
		payload["phase"] = phase
	}
	// 复核意图的两个标记：kind 决定 worker 用哪套纪律执行，review_of 决定它能裁决谁。
	if kind == IntentKindReview {
		payload["kind"] = IntentKindReview
		payload["review_of"] = reviewOf
	}
	// P6-5 意图结构化：假设 + 成功判据落进 payload，worker 领单时结构化渲染，planner
	// 下轮据此判「有没有产出」。可选字段，空则不带。
	if h := strings.TrimSpace(it.Hypothesis); h != "" {
		payload["hypothesis"] = h
	}
	if sc := strings.TrimSpace(it.SuccessCriteria); sc != "" {
		payload["success_criteria"] = sc
	}
	// 控制平面：意图锚定要消解的 frontier cell（coverage 模式）。写入 payload 让
	// worker 领单时看到自己要把哪个 cell 从 unknown 变成结论。
	if cell := pid(it.CellID); cell > 0 {
		payload["cell_id"] = cell
	}
	// 幂等写回（重试安全）：key 由「归一化 summary + 资产集合 + 手法 + 复核标记」派生，
	// 不含 priority/hypothesis/success_criteria —— 它们是同一方向的修饰，措辞变化不该
	// 造出第二条意图。崩溃重跑或同 provider 重试会重放这次 tool_use，命中 key 即为重放：
	//   · 旧节点仍 open/running：直接复用，不再建第二条方向。必须先查 key 再做模糊判重，
	//     否则重放会被下面的 P6-6 判成「与已在跑的意图高度重合」而报错，重试永远失败。
	//   · 旧节点已终态：不静默复用（那会把新探索折进一条结束了的旧意图），明确拒绝。
	key := intentDedupeKey(it.Summary, phase, kind, reviewOf, anchors)
	id := int64(0)
	if prev, perr := t.ts.NodeByDedupeKey(key); perr == nil && prev != nil {
		if prev.State != db.IntentStateOpen && prev.State != db.IntentStateRunning {
			return 0, fmt.Errorf("同内容意图 #%d 已处于终态（%s），未重复下发；若确需再探该方向，请把 summary 写得更具体以区别于它", prev.ID, prev.State)
		}
		id = prev.ID
	}
	if id == 0 {
		// P6-6 硬去重：与同任务已在跑(open/running)的意图做确定性比对——归一化后完全相同，
		// 或互相包含且都 ≥12 字符，就拒绝下发。这层挡的是「两条 worker 并行干同一件事空烧
		// token」，不是语义判重（语义判重仍靠 planner 看态势）；所以口径刻意保守：只拦字面
		// 高度重合的，宁可漏判也不误杀不同方向。查询失败降级放行(去重是优化不是正确性闸门)。
		if active, err := t.ts.ActiveIntents(); err == nil {
			if dup, dupSummary := dedupeIntent(it.Summary, active); dup {
				return 0, fmt.Errorf("与已在跑/排队的意图高度重合（已存在：「%s」），不予重复下发；若确是新方向，请把 summary 写得更具体、区别于已有意图", dupSummary)
			}
		}
		var err error
		if id, _, err = t.ts.AddNodeIdempotent(db.KindIntent, payload, priority, db.IntentStateOpen, "planner", anchors, key); err != nil {
			return 0, err
		}
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	// 阶段自动推进：planner 派出高阶手法的意图时，把任务工作流阶段推进到对应阶段，
	// 让阶段标签追上实际行为（此前阶段与意图手法完全脱节）。只前进不回退。
	if phase != "" {
		t.maybeAutoAdvancePhase(phase)
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。\n"+
		"☆phase（可选，建议带）：本方向属于哪一类手法，取态势 catalog.phases 里的 id（如 sqli/xss/idor/ssrf/file-upload…；catalog 同时给了 id=中文名 的对照，别按 id 字面猜）。methodology.uncovered 是其中尚无结论的子集，probe.phases 是【本任务资产面上确实有可打位置】的子集——优先从这两者里挑。它决定「技术覆盖度」记账：你产出的事实会继承这个标记；不填时系统会按描述保守推断一个手法并写回（推断不出才真的不计入）。纯侦察或跨类综合的方向可以不填。\n"+
		"☆复核意图（kind=review + review_of）：把「验证别人的结论」派成一条独立意图，由全新上下文去重放最小验证，而不是自己在 plan 里断言。只用于两种场景：①某条漏洞还是 unverified、而你打算拿它 prove_goal；②某条否定/推断结论要作为收束某方向的依据。复核者只能裁决、不能登记新漏洞，也不会替你开新方向——所以它不能替代探索意图。",
		obj(map[string]any{
			"intents":          map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/asset_ids/parent_ids/priority/phase/kind/review_of）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":          str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"asset_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（**尽量传**，0/1/多个；是 list_assets 返回的资产 id，不是探索节点 id）：这条探索方向针对哪些资产（站点/接口/参数/主机等）。只要方向围绕某些具体资产就务必传上——它是「这条探索打哪些目标」的结构化标记，用于覆盖去重、把意图连入资产链路。仅当纯全局侦察、确实没有具体目标资产时才留空。"},
			"parent_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
			"priority":         intp("优先级 0-10，默认5"),
			"phase":            str("[单条，可选] 本方向属于哪类手法（方法学清单 id，取自态势 catalog.phases，如 sqli/xss/idor）；事实会继承它计入技术覆盖度。不填会按描述保守推断"),
			"kind":             str("[可选] 留空=普通探索意图；填 review=复核意图（必须同时给 review_of）。复核意图由独立上下文重放最小验证并写回裁决，不产出新方向、不能登记新漏洞。"),
			"review_of":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "kind=review 时必填：要复核的事实(fact)/发现(finding)节点 id（1–5 条）。只填真正需要独立验证的结论——漏洞 unverified 却要拿来 prove_goal、或否定结论要封死某方向。"},
			"hypothesis":       str("[可选] 本方向的【假设】：这条方向想验证/利用的猜想是什么（一句话）。给了它，worker 领单时有明确的对错靶心、你下轮判「有没有产出」也有对照锚。"),
			"cell_id":          idp("[coverage 模式专用，可选] 本方向要消解的探索前沿 cell id（取自态势里的 frontier 投影）。reach 模式忽略它。给了它，worker 写回时会锚定同一个 cell，让这条意图成为一次明确的状态转换。"),
			"success_criteria": str("[可选] 本方向的【成功判据】：什么算这条方向做成了（如「拿到某权限」「复现某漏洞」「确认某端口关闭/开放」）。给了它，worker 才有 definition of done，不会把「试过了」当「做成了」。"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			// 证据闸门（P1-6）：拿一条 unverified 漏洞给目标盖章，等于用一句话结案。
			// 等级只能由平台工件升级（proof 流量 / 独立复核），不能由模型改口升级——
			// 所以这里直接把「先复核」写进拒绝理由，而不是让它先 prove 再补救。
			// 只挡本任务的 finding：继承来的结论由来源任务负责，跨任务信息不足以判定。
			if evidenceNode.Kind == db.KindFinding && !evidenceNode.Inherited {
				if grade, ok, gerr := t.ts.FindingVerificationByNodeID(ev); gerr == nil && ok && grade != db.FindingVerifyVerified {
					if grade == db.FindingVerifyUntestable {
						return actool.Errorf(fmt.Sprintf("evidence_id %d 是 untestable 漏洞：复核已经试过，但被环境/凭据/网络位置挡住，无法判定。它不是「已证伪」，但也不能拿来盖章——先解除阻塞（拿到凭据、换到可达位置、目标恢复）再重派复核升 verified；或者换个已 verified 的证据来 prove_goal。原样重派复核不会得到不同结论。", ev)), nil
					}
					return actool.Errorf(fmt.Sprintf("evidence_id %d 是 unverified 漏洞（目前只有上报者写的文字证据）。优先让 worker 补绑 proof 流量（evidence 里写明 traffic id，代码层自动升 verified），或用 replay_finding_evidence / verify_control_differential 等机械工具复核；升为 verified 后再 prove_goal。只有在拿不到流量工件、又必须在既有结论上做独立裁决时，才显式 add_intent(kind=\"review\", review_of=[%d]) 派复核意图。", ev, ev)), nil
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// P6-3：goal_met 收官研判——整体收官不能一句话绕过逐个 prove_goal。确定性
			// 研判：若仍有 open 目标、且 reason 里没有「量化达标/诚实收官」的信号，则打回
			// （列出未达成的 open 目标），避免「提前盖章」。这是对现有 defaultUnbound 隔离
			// + prove_goal 证据闸门的补强：prove_goal 逐个证明有闸门，goal_met 全局收官也
			// 要有底线研判。
			if t.ts != nil {
				if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil {
					var open []string
					for _, g := range goals {
						if g.State != "met" {
							open = append(open, fmt.Sprintf("#%d %s", g.ID, goalSummary(g)))
						}
					}
					// 有 open 目标、且 reason 未体现「量化达标/诚实收官」信号 → 打回。
					if len(open) > 0 && !goalMetReasonSignal(a.Reason) {
						return actool.Errorf(fmt.Sprintf(
							"goal_met 被收官研判打回：仍有 %d 个目标处于 open 状态（%s）。"+
								"整体收官要求这些目标已真正达成——请用 prove_goal 逐个证明，或在 reason 里写明「量化达标」的证据（具体 flag/具体漏洞已复现/具体数据已验证），而不是仅作结束本轮的理由。",
							len(open), strings.Join(open, "、"))), nil
					}
				}
			}
			// P5-2 覆盖缺口续杯：目标已达成（P6-3 研判已通过），但任务范围内仍有
			// 未被任何 fact 覆盖的资产、或仍有未闭环高危漏洞时，自主推进不在此收工——
			// 打回并注入续杯依据，要求 planner 自己追加下一层意图补齐缺口。波次上限默认 3，
			// 超限后放行（避免无限续命）。意图生成者仍是 planner，这里只提供判据、不派意图。
			if t.coverageGap != nil && !renewWaiverSignal(a.Reason) {
				if gap, round, max, has := t.coverageGap(); has && round < max {
					if t.renewMark != nil {
						t.renewMark()
					}
					return actool.Errorf(fmt.Sprintf(
						"goal_met 被续杯研判打回（第 %d/%d 波）：目标虽已达成，但%s。"+
							"自主推进要求先补齐这些缺口——请追加下一层意图覆盖它们；"+
							"若确认这些缺口确无需处理，请在 reason 里写明「为何无需处理」的依据后重试。",
						round+1, max, gap)), nil
				}
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// goalMetReasonSignal 判断 goal_met 的 reason 是否含「量化达标/诚实收官」信号。
// 缺这些信号的 reason 通常是「本轮无新方向」「所有意图已派完」这类结束本轮的理由，
// 而非「目标真达成」的证据。P6-3。
func goalMetReasonSignal(reason string) bool {
	r := strings.ToLower(strings.TrimSpace(reason))
	if r == "" {
		return false
	}
	markers := []string{
		"已达成", "达成", "已完成", "完成", "已复现", "复现", "已验证", "验证通过",
		"flag", "漏洞已", "已证明", "证明", "全部目标", "所有目标", "已实现", "实现",
		"achieved", "completed", "verified", "reproduced", "all goals", "done",
	}
	for _, m := range markers {
		if strings.Contains(r, m) {
			return true
		}
	}
	return false
}

// renewWaiverSignal 判断 goal_met 的 reason 是否显式豁免覆盖缺口续杯（P5-2）。
// planner 若已说明「剩余资产无需处理」，就不该被续杯打回反复纠缠——放行收工。
// 只在 reason 明确给出豁免理由时命中，避免「随便写个词」就绕过续杯。
func renewWaiverSignal(reason string) bool {
	r := strings.ToLower(strings.TrimSpace(reason))
	if r == "" {
		return false
	}
	markers := []string{
		"无需处理", "无需测试", "无需再测", "不在范围", "超出范围", "范围外",
		"已排除", "可排除", "重复资产", "无价值", "无攻击价值", "不值得",
		"out of scope", "no value", "duplicate", "not applicable",
	}
	for _, m := range markers {
		if strings.Contains(r, m) {
			return true
		}
	}
	return false
}

// goalSummary 取目标节点的摘要（payload.summary），用于收官研判打回时的提示。
func goalSummary(g *db.Node) string {
	if g == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(g.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return "未命名目标"
}

// --- worker write tools ---

// minFindingEvidenceRunes 是 report_finding 对 evidence 的最低要求。设这个门槛不是
// 为了卡字数，而是因为库里 281 条漏洞里有 104 条证据完全为空、254 条不足 20 字——
// 「可能存在 SQL 注入」这种一句话既不能复现也不能反驳，事后没人能判断它真假。
// 一条真正的证据（命令/请求 + 关键响应行）自然会超过这个长度。
const minFindingEvidenceRunes = 16

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "记录你在本次运行里真实触发过的漏洞。evidence 必填：贴命令/请求与关键响应行（例如 `curl -i '…/?id=1%27'` → `HTTP/1.1 500` + `SQL syntax error`），要能让别人照着复现；只有版本比对、CVE 匹配、代码推断不算。默认证据等级是 unverified（仅自述）；绑定 proof 流量或经独立复测确认后才升为 verified。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id": idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence":         str("【必填】可复现证据：执行的命令/请求原文 + 关键响应行，或 PoC 步骤。只写「可能存在」「疑似」这类判断会被拒收——那种情况用 record_fact 记成 inferred 结论，不要当漏洞上报。"),
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 证据补充（全部作为复现流程步骤内嵌，不单列证据段）。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
		// 复现过程就地结构化落库。request/response 存完整可重放 RAW HTTP 报文
		// (请求行/状态行+头+body),traffic_id 把该步截图插到报告步骤下方。不写预期结果。
		"reproduction_steps": map[string]any{"type": "array", "description": "可选；把真实发出的复现过程按步骤结构化记录（agent 执行利用时就地写,绝不事后编造）。每步：request 填【完整 RAW 原始请求报文】——从请求行开始、含 Host/关键头/空行/body 的原文，可直接粘进 Burp Repeater 重放（不要写成「访问 xx」「发送请求」这类描述，也不要写 curl 命令）；response 填【完整 RAW 原始响应报文】——状态行+关键响应头+空行+正文片段；traffic_id 填该步已录制的真实流量 ID（可选,用于把该步截图插到报告步骤下方）。按发起顺序编号,一步一个请求、一步一张对应截图。TCP/无包时 traffic_id 省略、request 填完整命令原文。空数组表示不记步骤。严禁预期结果/推测字段——只记录观测到的真实报文。",
			"items": obj(map[string]any{"request": str("该步完整 RAW 原始请求报文：请求行+头+空行+body，可直接重放"), "response": str("该步完整 RAW 原始响应报文：状态行+头+空行+正文片段"), "traffic_id": str("可选：该步对应的真实流量 ID，报告会把该流量截图插在本步骤下方")}, "request")},
		// P8-3：结构化富化字段（可选），让报告直接消费而不必从 evidence 里抠。
		"cvss_vector": str("可选：CVSS 3.1 向量，按洞类取默认模板再按实测微调（别一律全 H）：sqli/nosqli=AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H；cmdi/deser=AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H；xss=AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N；ssti=AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H；lfi/xxe=AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N；ssrf=AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N。S=C 只在作用域真改变时填；PR/UI 按是否需登录/交互调整；impact 仅到 L1（回显/报错）就别填 C:H。"),
		"impact":      str("【强烈建议填，判 severity 时会被核对】漏洞影响：写清「证明到第几级 + 真实拿到什么」。L1 仅证明可触发（报错/回显/延时）→ 最多 medium；L2 真实读到不该拿的数据/文件 → high；L3 能写入/篡改/执行 → critical；L4 能稳定接管会话/后台/主机 → critical。写不出 impact 说明还没证明影响，应改用 record_fact 记 inferred。"),
		"remediation": str("可选：修复建议（结构化，供报告渲染）"),
		"source_refs": map[string]any{"type": "array", "description": "可选（P1-M2 白盒）：从 scan_source_tree / audit_diff 结果里挑出真正支持本漏洞的源码位置，逐条填 fingerprint/file/line/rule_id/cwe/snippet。只是证据锚点，不会把 verification 升为 verified；与黑盒用相同意图/类别/名称/资产即可去重为一条 finding。没有可核验位置时不要填。",
			"items": obj(map[string]any{
				"fingerprint": str("审计工具返回的 fingerprint"),
				"file":        str("源码文件相对路径"),
				"line":        map[string]any{"type": "integer", "description": "新文件行号（diff 用 + 行坐标）"},
				"rule_id":     str("规则 ID（可选）"),
				"cwe":         str("CWE（可选）"),
				"snippet":     str("关键代码片段（可选，仅供复核）"),
			}, "fingerprint", "file", "line")},
	}, "vulnclass", "severity", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
			// P8-1 / P8-3
			ReproductionSteps []db.ReproductionStep `json:"reproduction_steps"`
			CVSSVector        string                `json:"cvss_vector"`
			Impact            string                `json:"impact"`
			Remediation       string                `json:"remediation"`
			SourceRefs        []db.SourceRef        `json:"source_refs"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// 复核者不得产出新漏洞：它的职责是裁决已有结论。允许登记的话，一条"复核"意图
		// 就能顺手塞进新漏洞，图上的意图语义和证据门槛同时失效。
		if t.reviewIntent > 0 {
			return actool.Errorf(fmt.Sprintf("本次是复核意图（intent #%d）：只对 review_of 里的结论给裁决，不能登记新漏洞。若重放时发现了独立的新漏洞，请用 record_fact 记成 observed 事实，由规划者另派意图按完整证据链登记。", t.reviewIntent)), nil
		}
		// 证据门槛放在登记之前：漏洞一旦入库就会进推送、进报告、进目标判定，
		// 事后很难把它降级回去。缺证据的结论应当在 record_fact 里以 inferred 存着，
		// 等真的复现出来再升级成 finding。
		if n := utf8.RuneCountInString(strings.TrimSpace(a.Evidence)); n < minFindingEvidenceRunes {
			return actool.Errorf(fmt.Sprintf(
				"evidence 不足以支撑一个漏洞结论（当前 %d 字，至少 %d 字）：需要可复现的东西——执行的命令或请求原文 + 关键响应行/回显、或 PoC 步骤。若只是「疑似/可能存在」，请改用 record_fact 记成 confidence=inferred 的结论，等复现后再报漏洞。", n, minFindingEvidenceRunes)), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if iid := pid(a.IntentID); iid > 0 {
			node, nerr := t.ts.GetNode(iid)
			if nerr != nil || node == nil || node.Kind != db.KindIntent || !intentStateAcceptsWrites(node.State) {
				return actool.Errorf("intent_id 必须是本任务当前活动的意图（已删除或已完成的意图不可锚定漏洞）"), nil
			}
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), CVSSVector: a.CVSSVector, Impact: a.Impact, Remediation: a.Remediation, ReproductionSteps: a.ReproductionSteps, SourceRefs: db.NormalizeSourceRefs(a.SourceRefs, 50)}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// 只有真正新建才唤醒 planner / 计数：幂等命中再推一次会让 planner
		// 对同一条漏洞做重复判断，前端"写回数"也会虚高。
		if !recorded.Deduped {
			if t.notifyFinding != nil {
				iid := input.IntentID
				if iid <= 0 {
					iid = t.ownerNode
				}
				t.notifyFinding(iid, a.Summary)
			} else if t.notify != nil {
				t.notify()
			}
			t.writes.Findings++
			// 控制平面：确认漏洞 → 对应 cell 升为 confirmed（最高置信度）。
			// 只有真新建才更新；幂等命中说明这条认知已经在库里。
			if t.beliefRecorder != nil {
				assetID := int64(0)
				if len(input.AssetIDs) > 0 {
					assetID = input.AssetIDs[0]
				}
				// technique_class 必须是方法学 phase id（如 sqli/ssrf），不能塞中文漏洞类——
				// 否则 frontier 按手法聚合会碎片化成「信息泄露(版本信息泄露)」这类唯一值。
				// 优先取归属意图的 phase；意图没标就归一 any，不硬猜。
				tech := "any"
				if node, nerr := t.ts.GetNode(input.IntentID); nerr == nil && node != nil {
					var ip map[string]any
					if json.Unmarshal(node.Payload, &ip) == nil {
						if ph, ok := ip["phase"].(string); ok {
							if ph = normalizePhase(ph); ph != "" {
								tech = ph
							}
						}
					}
				}
				if err := t.beliefRecorder.Upsert(context.Background(), BeliefUpdate{
					ExplorationID: t.ts.ID(), TaskID: t.taskID, AssetID: assetID,
					TechniqueClass: tech, Verdict: "confirmed", Confidence: 1.0,
					EvidenceNodeID: recorded.NodeID, UpdatedBy: input.IntentID,
				}); err != nil {
					log.Printf("[belief] finding %d 上报失败（不影响主写回）: %v", recorded.NodeID, err)
				}
			}
		}
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
			Verification   string `json:"verification"`
			EvidenceSignal any    `json:"evidence_signal,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", Verification: db.FindingVerifyUnverified}
		for _, b := range recorded.Traffic.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				result.Verification = db.FindingVerifyVerified
				break
			}
		}
		// P5-3：机械验证信号评估（确定性、不落库，只作即时反馈）。有流量绑定时视为
		// 强信号，补充到 hits 里，让「bound proof」与「纯文字」在反馈上可区分。
		sig := assessEvidenceSignal(a.Evidence)
		if len(recorded.Traffic.Bindings) > 0 {
			sig.Grade = "full"
			sig.Hits = append(sig.Hits, "bound_traffic")
			sig.Note = "已绑定真实流量证据（proof/verification），机械可核验"
		}
		result.EvidenceSignal = sig
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		if result.Verification == db.FindingVerifyUnverified {
			result.EvidenceNote = strings.TrimSpace(result.EvidenceNote + " 当前等级 unverified（只有你写的文字证据）；绑定 proof 流量或经独立复测确认后才会变成 verified——报告里不要把它写成已验证。")
		}
		if recorded.Deduped {
			result.EvidenceNote = strings.TrimSpace(result.EvidenceNote + " 该漏洞已存在（幂等命中），本次未重复创建，也不重复推送。")
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string `json:"summary"`
	Detail     string `json:"detail"`
	Evidence   string `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	// Outcome 是结论极性，与 confidence 正交：否定结论用 observed + blocked 才是正确标注。
	// 攻击链只把 success 计为阶段进度；blocked/unverified 保留为线索但不点亮。
	Outcome  string            `json:"outcome"` // success | blocked | unverified（默认，不点亮）
	IntentID json.RawMessage   `json:"intent_id"`
	AssetIDs []json.RawMessage `json:"asset_ids"`
	// Phase 一般不用填：所属意图的 phase 会自动继承过来（见 recordOneFact）。
	// 只在极少数情况下显式覆盖——比如一条意图跨了两类手法，事实要分归不同类。
	Phase string `json:"phase"`
	// Conditions 是结论成立的条件限定（身份/参数/方法/时间等），防摘要压缩失真。
	// 例如 403 必须记「在身份=未登录、参数=page=1 下被拒」，而不是让摘要退化成
	// 「接口无法访问」——后者会让后续 worker 排除掉从未试过的身份/路径。
	// 只存结构化键值，不存自由文本（自由文本走 detail / evidence）。
	Conditions map[string]string `json:"conditions"`
	// Falsifier/Exhaustion 是否定结论的"可证伪契约"（认知防线支柱一）：
	// falsifier=什么证据出现即推翻本结论；exhaustion=exhaustive|sampled|single_probe。
	// 否定结论想标 observed/confirmed 必须两者齐全（exhaustion=exhaustive + falsifier），
	// 否则强制降 candidate，防止 sampled 观察被固化为封路事实。
	Falsifier  string `json:"falsifier"`
	Exhaustion string `json:"exhaustion"`
}

// factState 把 worker 的 confidence 标签折算成事实节点的 state，返回 (state, 归一化后的
// confidence)。只有 observed 才算已确认；inferred、空值、以及任何不认识的取值一律按
// candidate（待验证）落库——缺字段不该成为"升格为事实"的捷径。
func factState(rawConfidence string) (state, confidence string) {
	switch strings.ToLower(strings.TrimSpace(rawConfidence)) {
	case "observed":
		return db.StateFactConfirmed, "observed"
	case "", "inferred":
		return db.StateFactCandidate, "inferred"
	default:
		return db.StateFactCandidate, strings.TrimSpace(rawConfidence)
	}
}

// normalizeOutcome 把 worker 的结论极性标签归一化。只认 success/blocked 两组别名，
// 其余（空、unverified、未知值）一律 unverified——默认不点亮阶段，宁可空格也不要假进度。
// 注意：它与 confidence 正交，"观察到失败"是 confidence=observed + outcome=blocked。
func normalizeOutcome(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "succeeded", "achieved", "done":
		return "success"
	case "blocked", "failed", "negative", "deadend", "dead-end":
		return "blocked"
	default:
		return "unverified"
	}
}

// intentStateAcceptsWrites 判定一个意图是否还允许挂载 finding/fact 血缘。
// 已软删除与终态意图仍留在探索图上，若继续接收写回会污染血缘与覆盖度统计。
func intentStateAcceptsWrites(state string) bool {
	switch state {
	case db.IntentStateOpen, db.IntentStateRunning, db.IntentStatePaused:
		return true
	default:
		return false
	}
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	state, confidence := factState(it.Confidence)
	payload := map[string]any{"summary": it.Summary, "confidence": confidence}
	// outcome 是结论极性，永久字段（缺省 unverified），进幂等键：
	// "试过失败"和"后来做成"是两条不同结论，应可并存而非互相去重。
	payload["outcome"] = normalizeOutcome(it.Outcome)
	if len(it.Conditions) > 0 {
		// 只保留非空条件，避免 {"identity":""} 这类噪声进 payload / 幂等键。
		conds := make(map[string]string, len(it.Conditions))
		for k, v := range it.Conditions {
			if k = strings.TrimSpace(k); k != "" {
				if v = strings.TrimSpace(v); v != "" {
					conds[k] = v
				}
			}
		}
		if len(conds) > 0 {
			payload["conditions"] = conds
		}
	}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	// 认知防线：可证伪契约字段（否定结论的推翻条件与穷尽度）。
	if f := strings.TrimSpace(it.Falsifier); f != "" {
		payload["falsifier"] = f
	}
	if ex := strings.TrimSpace(it.Exhaustion); ex != "" {
		payload["exhaustion"] = ex
	}
	// 认知防线支柱一：否定结论无"可证伪契约"（falsifier + exhaustion=exhaustive）
	// 不得标 confirmed——强制降 candidate，避免一条 sampled 观察被固化成封路事实。
	state, confidence, _ = enforceFalsifiability(payload, state, confidence)
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	// 方法学标记：显式给的优先，否则继承所属意图的 phase。worker 因此完全不必认识
	// 清单——planner 派意图时标一次，一路带到事实上。这条事实才计入技术覆盖度。
	if ph := normalizePhase(it.Phase); ph != "" {
		payload["phase"] = ph
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
		if !intentStateAcceptsWrites(node.State) {
			return 0, fmt.Errorf("intent #%d 状态为 %s（已删除或已结束），不能再挂载 fact；请用当前活动的意图或让 planner 另派", intent, node.State)
		}
		if _, own := payload["phase"]; !own {
			var ip map[string]any
			if json.Unmarshal(node.Payload, &ip) == nil {
				if ph, ok := ip["phase"].(string); ok {
					if ph = normalizePhase(ph); ph != "" {
						payload["phase"] = ph
					}
				}
			}
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	anchors := pidList(it.AssetIDs)
	key := factDedupeKey(intent, payload, anchors)
	id, created, err := t.ts.AddNodeIdempotent(db.KindFact, payload, 5, state, t.worker, anchors, key)
	if err != nil {
		return 0, err
	}
	if intent > 0 && created {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	if created {
		t.writes.Facts++
	}
	// 控制平面：fact 落库后同步上报认知更新（best-effort，coverage 模式才注入）。
	// 只有 confirmed（observed）的 fact 升为 confirmed verdict；candidate 记 uncertain
	// 进入 frontier 等复核。conditions 原样带过去——防 403 失真。
	t.reportFactBelief(payload, state, confidence, condsOf(payload), id, intent, anchors)
	return id, nil
}

// condsOf 从 fact payload 提取 conditions，供 BeliefUpdate 复用。
func condsOf(payload map[string]any) map[string]string {
	if raw, ok := payload["conditions"].(map[string]string); ok {
		return raw
	}
	if raw, ok := payload["conditions"].(map[string]any); ok {
		out := make(map[string]string, len(raw))
		for k, v := range raw {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}

// reportFactBelief 把一条 fact 映射成 BeliefUpdate。零值维度按 any 处理（DB 层归一化）。
func (t *ToolSet) reportFactBelief(payload map[string]any, state, confidence string, conditions map[string]string, nodeID, intentID int64, anchors []int64) {
	if t.beliefRecorder == nil {
		return
	}
	verdict := "uncertain"
	conf := 0.3
	if state == db.StateFactConfirmed && confidence == "observed" {
		verdict = "confirmed"
		conf = 0.9
	}
	phase, _ := payload["phase"].(string)
	assetID := int64(0)
	if len(anchors) > 0 {
		assetID = anchors[0]
	}
	if err := t.beliefRecorder.Upsert(context.Background(), BeliefUpdate{
		ExplorationID: t.ts.ID(), TaskID: t.taskID, AssetID: assetID,
		IdentityRole: condIdentity(conditions), ParamDim: condParamDim(conditions),
		TechniqueClass: phase, Verdict: verdict, Confidence: conf,
		Conditions: conditions, EvidenceNodeID: nodeID, UpdatedBy: intentID,
	}); err != nil {
		log.Printf("[belief] fact %d 上报失败（不影响主写回）: %v", nodeID, err)
	}
}

// condIdentity / condParamDim 从 conditions 里提取控制平面的两个 key 维度。
func condIdentity(c map[string]string) string {
	if v := c["identity"]; v != "" {
		return v
	}
	return "any"
}
func condParamDim(c map[string]string) string {
	if v := c["param_dim"]; v != "" {
		return v
	}
	return "any"
}

// factDedupeKey 用「意图 + 载荷 + 资产集合」生成稳定幂等键：崩溃重跑或同 provider
// 重试再次写同一条结论时复用已有节点，而不是追加一条重复事实。载荷经
// encoding/json 编码，map key 会排序，因此同内容得到同 hash；intent<=0 不启用
// 去重，保持无意图写回的旧行为。
func factDedupeKey(intentID int64, payload map[string]any, anchors []int64) string {
	if intentID <= 0 {
		return ""
	}
	ids := append([]int64(nil), anchors...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	raw, _ := json.Marshal(payload)
	h := sha256.New()
	fmt.Fprintf(h, "%d|%v|", intentID, ids)
	_, _ = h.Write(raw)
	return "fact:" + hex.EncodeToString(h.Sum(nil))
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。**它决定落库的信任级**：observed 记为已确认，inferred 或不填记为待验证（candidate）——目标判定与后续规划按未验证对待，需要你后续补证据才能升格。\n"+
		"  · outcome=success（本次确实做成/拿到，如拿到明文凭据、命令执行成功、漏洞成立）| blocked（实测确认此路不通，如凭据复用失败、端口关闭、注入不成立）| unverified（未定，默认）。**它与 confidence 正交**：否定结论用 confidence=observed + outcome=blocked 才是正确标注。攻击链只把 success 显示为阶段进度；blocked 保留为实测线索但不点亮。\n"+
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed，并标 outcome=blocked。\n"+
		"  · conditions=结论成立的条件限定（可选但强烈建议，尤其否定结论）：用结构化键值写清身份/参数/方法/时间等，如 {\"identity\":\"未登录\",\"method\":\"GET\",\"params\":\"page=1\"}。它保证摘要不会被压缩成「接口无法访问」这种失真结论——规划者据此才知道还有哪些身份/参数没试过。\n"+
		"  · ★否定结论的【可证伪契约】（想把'无/不可/失败'标成 observed 时必须填，否则系统强制降为待验证）：falsifier=什么具体证据出现就推翻本结论（如'任一账号在该主机认证成功'）；exhaustion=exhaustive（真的穷尽了所有手段）| sampled（只试了样本）| single_probe（只探一次）。系统会把 falsifier 与后续事实自动比对，一旦被推翻就给该结论降级并提醒规划者重审——所以否定结论务必写清边界与推翻条件，别把'没找到'写成'不存在'。",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/outcome/intent_id/asset_ids/conditions）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":  idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":     str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":   str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"confidence": str("observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。"),
			"outcome":    str("结论极性：success（做成/拿到/证明成立）| blocked（探到死路/失败/不成立）| unverified（未定，默认）。与 confidence 正交；攻击链只把 success 计为进度。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
			"conditions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "结论成立的条件限定（可选）：身份/参数/方法/时间等结构化键值，如 {\"identity\":\"未登录\",\"method\":\"GET\"}。防摘要失真，否定结论强烈建议填。"},
			"falsifier":  str("否定结论的可证伪条件：什么具体证据出现即推翻本结论。observed 的否定结论必填，否则强制降 candidate。"),
			"exhaustion": str("穷尽度：exhaustive（穷尽所有手段）| sampled（样本试探）| single_probe（单次）。observed 的否定结论需 exhaustive 才不被降级。"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id 与是否新建。
// 幂等(重试安全):hint 语义由 text + traffic_refs + 锚定资产决定,重放同一次 add_hint
// 命中同一 dedupe_key 时复用既有节点(created=false)。created=false 时 addHint 不得
// 再唤醒 planner——重复唤醒会再触发一轮规划,把「重复 hint」放大成「重复意图」。
func (t *ToolSet) addOneHint(it hintItem) (int64, bool, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, false, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, false, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, false, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNodeIdempotent(db.KindHint, payload, 0, "active", "human", anchors,
		hintDedupeKey(it.Text, refs, anchors))
}

// hintDedupeKey 归一化 text + 流量引用 + 锚定资产取 hash。traffic_refs 归一化后是
// 结构体切片，json.Marshal 的字段顺序固定，同内容得到同 hash。
func hintDedupeKey(text string, refs []db.TrafficRef, anchors []int64) string {
	ids := append([]int64(nil), anchors...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	raw, _ := json.Marshal(refs)
	h := sha256.New()
	fmt.Fprintf(h, "%s|%v|", normalizeForDedupe(text), ids)
	_, _ = h.Write(raw)
	return "hint:" + hex.EncodeToString(h.Sum(nil))
}

type goalItem struct {
	Text       string `json:"text"`
	VulnClass  string `json:"vulnclass"`
	Acceptance string `json:"acceptance"` // 可核验验收标准：达成=什么（可量化/可观测），供 planner prove_goal 前对照
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
//
// 幂等(重试安全):目标语义完全由 text/vulnclass/acceptance 决定,重放同一次
// set_goals 命中同一 dedupe_key 时复用既有 goal(created=false),不再追加。重复 goal
// 不只是脏数据——「全部目标 met 才自动收官」的判定会被多出来的 open 目标永久卡住,
// 任务再也无法自动完成,进度分母也会失真。created=false 时调用方必须跳过唤醒/复活。
func (t *ToolSet) addOneGoal(it goalItem) (int64, bool, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, false, fmt.Errorf("text 不能为空")
	}
	vulnclass := strings.TrimSpace(it.VulnClass)
	acceptance := strings.TrimSpace(it.Acceptance)
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	if acceptance != "" {
		payload["acceptance"] = acceptance
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, created, err := t.ts.AddNodeIdempotent(db.KindGoal, payload, 0, "open", origin, nil,
		goalDedupeKey(text, vulnclass, acceptance))
	if err != nil {
		return 0, false, err
	}
	if created {
		if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
			_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
		}
	}
	return id, created, nil
}

// goalDedupeKey 归一化 text/vulnclass/acceptance 后取 hash：同一目标的措辞只差
// 大小写/空白/标点时仍归到同一 key。
func goalDedupeKey(text, vulnclass, acceptance string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", normalizeForDedupe(text), normalizeForDedupe(vulnclass), normalizeForDedupe(acceptance))
	return "goal:" + hex.EncodeToString(h.Sum(nil))
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。\n"+
			"acceptance 建议填:该目标的【可核验验收标准】——达成=什么、写成可观测/可量化的结果(如「未授权接口不带凭据返回 200 且含真实业务数据」「覆盖度达 100%」「拿到 3 个 flag」)。planner 在 prove_goal 前会对照它,没给就只能按目标文本自行判断。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":      map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)+ acceptance(可选,可核验验收标准)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":       str("[单条] 一个独立可验证的最终目标"),
			"vulnclass":  str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
			"acceptance": str("[单条] 可核验验收标准:达成=什么,写成可观测/可量化的结果"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			createdFlags := make([]bool, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, created, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdFlags[i] = created
				if created {
					addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
				}
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				if !createdFlags[0] {
					return actool.Text(fmt.Sprintf("goal already exists: %d（内容相同，未重复新增）", ids[0])), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
// 幂等(重试安全)由 db.ExplorationStore.AddConstraint 保证:同一 (kind,text) 已存在时
// 返回既有 id,不再插入第二行——约束会整段注入 planner/worker 系统提示,重复行只会
// 让提示膨胀、让运营者看到重复条目。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		HintSchema(),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, created, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if created {
					addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
				}
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
