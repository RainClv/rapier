package agent

import (
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// opening_breadth 把「面上开花」从提示词纪律升级为代码强制。
//
// 背景：planner prompt 里写了「开局先业务画像 → 铺 2–4 条不同机理的方向 →
// 别过早收敛」，但这只是提示词纪律——模型完全可能跳过开局广度，第一轮就
// 扑到单点纵深，甚至只派一条意图。用户的核心目标是「先面上开花不漏高价值
// 线索，再构造组合拳单点打穿」，开局广度是这个目标的前置条件，不能靠模型
// 自觉遵守。
//
// 本文件在 planner 每轮输入里注入一段【开局广度强制】指令：仅当任务仍处于
// 开局阶段（worker 事实极少 + 业务画像未落盘 + 已有意图很少）时才出现，
// 一旦画像落盘、方向铺开就自动消失。判定完全基于 ExplorationStore 现有的
// fact/intent 查询，不依赖 probe / observed_endpoints 那套流量底座，因此
// 在只有基础依赖的环境里也能独立生效。
//
// 挂载点在 planner.go 的 input 拼接处，位于 situational 之后——开局指令是
// 每轮变化的因素，放在态势之前会让后面十几 KB 态势的前缀缓存全部作废。

const (
	// openingWorkerFactMax：worker 事实 ≤ 这个数仍视为开局。任务 seed 时只有
	// 一个 state=origin 的根 fact，worker 首批事实落盘后通常立刻 >1。
	openingWorkerFactMax = 2
	// openingIntentMax：已有意图（含在跑/已完成）≤ 这个数仍视为开局铺方向阶段。
	openingIntentMax = 2
)

// profileFactMarkers 是业务画像 fact 落盘时的标志词。skill business-risk-profiling
// 要求 worker 把「业务类型 + 关键字段 + 风险假设」用 record_fact 记成 fact；
// 命中任一标志词即认定画像已落盘，开局广度阶段结束。
var profileFactMarkers = []string{
	"业务画像", "业务类型", "风险假设", "business profile", "business-risk",
}

// openingBreadthDirective 判定当前是否开局阶段，是则返回一段强制指令，
// 否则返回空串（不注入，不浪费 token）。
//
// 判定三条同时满足才算开局：
//  1. worker 事实数（排除 origin 根 fact）≤ openingWorkerFactMax；
//  2. 业务画像 fact 尚未落盘；
//  3. 已有意图数 ≤ openingIntentMax。
//
// 任一条不满足即认为广度阶段已过——避免任务推进到中途还反复下发开局指令，
// 把已经进入纵深串链的模型拽回铺面。
func openingBreadthDirective(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}

	facts, err := ts.ListByKind(db.KindFact, 100)
	if err != nil {
		return "" // 查询失败就静默跳过，不让辅助指令干扰主规划
	}
	workerFacts, profiled := 0, false
	for _, n := range facts {
		if n.State == db.StateOrigin {
			continue // 任务根目录不算 worker 事实
		}
		workerFacts++
		if nodeHasProfileMarker(n) {
			profiled = true
		}
	}
	if workerFacts > openingWorkerFactMax || profiled {
		return ""
	}

	intents, err := ts.ListByKind(db.KindIntent, 100)
	if err != nil || len(intents) > openingIntentMax {
		return ""
	}

	return openingBreadthInstruction
}

// nodeHasProfileMarker 在 fact 的 summary/detail 文本里找画像标志词。
func nodeHasProfileMarker(n *db.Node) bool {
	if n == nil || len(n.Payload) == 0 {
		return false
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return false
	}
	text := ""
	for _, k := range []string{"summary", "detail", "hypothesis"} {
		if s, ok := p[k].(string); ok {
			text += " " + s
		}
	}
	text = strings.ToLower(text)
	for _, m := range profileFactMarkers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

// openingBreadthInstruction 是注入 planner 的强制指令。措辞刻意强硬且具体：
// 规定数量、规定机理差异、规定画像落盘方式，堵住模型「只派一条/直接纵深/
// 画像不落盘」三个最常见的偷懒路径。
const openingBreadthInstruction = `

【开局广度强制（代码判定：当前仍是开局阶段，本指令优先于 system 规划正文里一切"克制/少派/收尾"措辞）】
系统检测到本任务仍是开局阶段（业务画像未落盘、方向尚未铺开）。本轮规划【必须】先面上开花，再谈纵深：
1. **先业务画像**：若画像未落盘，本轮第一批方向里【必须】含一条加载 business-risk-profiling 技能、据目标业务产出 2–4 条风险假设的意图——summary 点明业务动作，hypothesis 写"业务动作+信任边界+会被非法改变的业务状态"，并明确要求 worker 把完整画像用 record_fact 落盘。首轮方向必须由业务假设驱动，不是通用手法清单。
2. **铺够机理不同的方向**：本轮【必须】产出 2–4 条彼此机理不同的探索方向（如"从上传链打"与"从认证绕过打"与"从业务逻辑打"），不许只派一条、也不许派多条同义意图。判据是【实质差异】，不是措辞不同。已有 open/running 意图覆盖的方向不重复派。
3. **禁止过早纵深**：此刻【禁止】把全部意图压在单点上往深打；广度未铺开前，任何"集中资源打穿一个点"的规划都视为过早收敛。面上开花是纵深串链的前置条件——先不漏高价值线索，才谈得上组合拳打穿。
4. **仍服从硬底线**：以上强制只在目标未达成时适用；若你据态势确认目标已达成，按正常流程 prove_goal 收官即可，本指令让位。`
