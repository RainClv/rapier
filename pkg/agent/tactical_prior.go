package agent

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 战术先验检索层（R23，对齐 arXiv:2609.07344 Intentest 的核心增量）。
//
// 为什么有这一层：原语视图（primitives）回答「手上有什么、能喂给什么方向」，
// 端点账本 next 回答「哪些端点还没测、哪类手法还没铺」。两者之间缺一环——
// **已经验证出一条原语之后，沿因果边下一步该去哪个未覆盖手法**。
// 这一环过去靠 planner 自己在提示词里拼，属于「模型即兴」；A2 的消融证明
// 把它做成机械检索后，中/难任务平均轮数从 10.8/18.3 降到 7.2/9.4（−33%/−48%），
// 且可解任务集合不变——纯效率增益，不改变能力边界。
//
// 我们复刻的是 A2 骨架里**不依赖离线威胁图**的那一半：
//   - front edge 约束（fact→intent）：下一步方向必须由已验证 finding 的下游推出，
//     不凭空推荐（等价于 A2 的 precondition validation）；
//   - Stage 4 战略对齐：只保留尚未有结论（uncovered）的方向，剪掉已覆盖的重复支；
//   - 可追溯：每条指向带 from finding id，planner 派意图时用它作 parent_ids 锚点。
//
// 我们没有、也不假装有的：A2 的离线意图图（威胁情报/演练报告提取的战术链）与
// 五阶段里的 embedding 召回、子图同构、Jaccard 降级——那半边需要一个我们不存在
// 的先验知识库。所以本层只做「从本任务已验证事实出发」的确定性推荐，不做跨任务
// 历史检索。这是对 A2 的部分复刻，不是等价实现，档案里按 [部分覆盖] 记。

const (
	// tacticalPriorCap 单次注入的战术指向上限。原语稀缺（实测 0~3 条），下游
	// 方向每类 2~4 个，全放开会重复端点账本 already 给出的覆盖提醒；5 条足够
	// 让 planner 看到「链可以这样往下接」，又不挤占态势预算。
	tacticalPriorCap = 5
)

// tacticalPrior 从已复现的 finding 节点 + 未覆盖手法清单，机械产出「沿证据链的下一跳」。
//
// 输出每条 {from, from_summary, to_phase, feeds, severity}：
//   - from：下游原语的 finding id —— planner 派意图时作为 parent_ids 锚点，
//     保证新意图仍锚在已确认知识上（precondition，不是凭空规划）；
//   - to_phase：该原语下游对应的、且尚无结论的手法 id；
//   - feeds：原语自身的自然语言下游描述，供 planner 理解「为什么接这里」。
//
// 规则（确定性，零 LLM）：
//  1. 只收 verified 且能当原语的 finding（复用 compactFindingPrimitive 的准入口径）；
//  2. 下游 phase 必须落在 uncovered 里——已覆盖的方向不再推（Stage 4 对齐）；
//  3. 排除 finding 自身的 phase——不推「用它自己去验它自己」；
//  4. 同一 to_phase 只留一条（取最高严重度的原语），避免多条原语指向同一手法刷屏；
//  5. 排序按严重度降序、to_phase 字典序稳定，封顶 tacticalPriorCap。
//
// 这是**参考指向不是授权**：planner 可结合业务语义否决（同 next 的处理规则）。
func tacticalPrior(vulnNodes []*db.Node, uncovered []string) []map[string]any {
	if len(vulnNodes) == 0 || len(uncovered) == 0 {
		return nil
	}
	uncoveredSet := make(map[string]bool, len(uncovered))
	for _, p := range uncovered {
		uncoveredSet[normalizePhase(p)] = true
	}
	if len(uncoveredSet) == 0 {
		return nil
	}

	type candidate struct {
		from    int64
		summary string
		phase   string
		feeds   []string
		sevRank int
	}
	// phase 去重：同一目标手法只保留严重度最高的一条来源。
	byPhase := map[string]candidate{}

	for _, n := range vulnNodes {
		var p map[string]any
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		sev, _ := p["severity"].(string)
		vc, _ := p["vulnclass"].(string)
		summary, _ := p["summary"].(string)
		impact, _ := p["impact"].(string)

		// 准入与 primitives 同源：high/critical 直接收，medium 要有下游才算跳板。
		feeds := feedsFor(vc, impact)
		isDirect := strings.EqualFold(sev, db.SeverityCritical) || strings.EqualFold(sev, db.SeverityHigh)
		if !isDirect && !(strings.EqualFold(sev, db.SeverityMedium) && len(feeds) > 0) {
			continue
		}
		phases := feedPhasesFor(vc, impact)
		if len(phases) == 0 {
			continue
		}
		// finding 自身的 phase（若有）不推——避免自证环。
		var own string
		if raw, ok := p["phase"].(string); ok {
			own = normalizePhase(raw)
		}
		sevRank := map[bool]int{true: 2, false: 1}[isDirect]
		if strings.EqualFold(sev, db.SeverityCritical) {
			sevRank = 3
		}
		for _, ph := range phases {
			ph = normalizePhase(ph)
			if !uncoveredSet[ph] || ph == own || ph == "" {
				continue
			}
			c := candidate{from: n.ID, phase: ph, feeds: feeds, sevRank: sevRank}
			if s, cut := capRunes(summary, primitiveSummaryMax); s != "" {
				c.summary = s
				_ = cut
			}
			prev, exists := byPhase[ph]
			if !exists || c.sevRank > prev.sevRank {
				byPhase[ph] = c
			}
		}
	}

	if len(byPhase) == 0 {
		return nil
	}
	list := make([]candidate, 0, len(byPhase))
	for _, c := range byPhase {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].sevRank != list[j].sevRank {
			return list[i].sevRank > list[j].sevRank
		}
		return list[i].phase < list[j].phase
	})
	if len(list) > tacticalPriorCap {
		list = list[:tacticalPriorCap]
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		m := map[string]any{
			"from":     c.from,
			"to_phase": c.phase,
			"severity": []string{"", "medium", "high", "critical"}[c.sevRank],
			// axes 是 (hops, stealth, cost) 的非支配维度标注（方案 §4.4）：
			// 供 planner 看到「这条下一跳离终点几步、动静多大、代价高低」，
			// 不是单一最优解。静态标注，不构成授权，也不改上面的推荐去重逻辑。
			"axes": nextStepAxes(c.phase),
		}
		if c.summary != "" {
			m["from_summary"] = c.summary
		}
		if len(c.feeds) > 0 {
			m["feeds"] = c.feeds
		}
		out = append(out, m)
	}
	return out
}

// nextStepAxes 给手法 id 一个稳定的 (hops, stealth, cost) 标注。
// 取值来自方法学语义，不依赖任务运行时数据：
//   - hops：离「目标级影响」的粗略跳数（凭据/横向更接近终点）；
//   - stealth：动静等级（持久化/凭据采集动静大，侦察/协议探测小）；
//   - cost：工程代价（需要多主机/多凭据的更高）。
//
// 全部为提示性标签，供 planner 排序；「参考指向不是授权」纪律不变。
func nextStepAxes(phase string) map[string]any {
	type axes struct{ hops, stealth, cost int }
	table := map[string]axes{
		"recon": {4, 1, 1}, "scan": {4, 2, 1}, "port-scan": {4, 2, 1},
		"postex": {3, 3, 2}, "persistence": {3, 4, 2}, "host-privesc": {3, 3, 2},
		"credential-access": {2, 4, 3}, "lateral-movement": {1, 3, 4}, "ad-attack": {1, 3, 4},
		"cloud-container": {2, 3, 3}, "exfil": {0, 3, 3},
	}
	a, ok := table[phase]
	if !ok {
		a = axes{3, 2, 2}
	}
	return map[string]any{"hops": a.hops, "stealth": a.stealth, "cost": a.cost}
}
