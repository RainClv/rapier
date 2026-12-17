package agent

import (
	"sort"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// P1-10 方法学清单：把"该测哪些手法"从提示词挪到数据，并把"还没测的"注入规划者态势。
//
// 为什么需要它：RAPIER 已有资产覆盖度（task_scope 内资产被 fact 碰过的比例），
// 但那个口径只回答"这个资产碰过没有"。一个任务完全可以把范围内每个站点都 curl
// 一遍、资产覆盖度刷到 90%，同时一次上传、越权、反序列化都没试过。planner 的
// 现有提示词只能靠"保持路线多样"这类软约束，它并不知道清单上还剩哪些没做——
// 于是偏离是结构性的，不是偶发的。
//
// 数据来源：methodology_phases 表（43 项，运营可增删）+ fact.payload.phase。
// 往事实里写 phase 的不是 worker，而是它所属的意图：planner 派意图时标一次
// （add_intent 的 phase 字段），事实自动继承。这样 worker 的工具契约不变，
// 也不必认识清单——少一处需要模型记住的东西。

// techniqueUncoveredLimit 是注入 planner 态势的未覆盖项上限。0 = 不裁剪。
//
// 为什么是 0（别改回 8）：这条上限曾经按「weight desc, sort asc」取前 8，而
// 22 项清单里 weight=3 的就有 12 个——排序后 ssrf(210)、xxe(170)、file-upload(190)、
// deserialization(180)、logic-flaw(220)、param-discovery(50) 恒定落在第 9~22 名，
// **永远进不了 planner 的视野**，只以 uncovered_more=N 的形式留个数字。实测后果：
// 一个任务跑穿，phase 只落在 xss/ssti/cmdi/sqli/nosql/lfi 六类，ssrf/xxe/上传/
// 反序列化一次都没派过意图，对应技能自然全程 0 加载。
//
// 成本对照：全列 43 个 id 约 680 字符 ≈ 170 token/轮，而漏掉一个可打方向 = 少一个
// 漏洞类别。这个交换在任何情况下都不该犹豫。
//
// 已到 43 项（2026-11-28 补了 10 个非 Web 面：host-privesc / lateral-movement /
// ad-attack / cloud-container / mobile-app / llm-app / binary-exploit /
// reverse-analysis / crypto-attack / forensics-stego），仍**不分页**：
//   - 分页就会藏方向，等于把"漏掉可打方向"这个老问题换个形式复发；
//   - 这 10 项 weight=1（Web 项是 2~3），未覆盖列表按 weight desc 排，纯 Web 任务
//     里它们自然落尾，不会挤占 Web 缺口——用排序解决噪音，比裁剪安全。
//
// 真要再扩，优先想"能不能并进已有 phase"，而不是调这个上限。
// **不许用单一 weight 排序裁剪**——weight 相同的项彼此挤占，等于随机淘汰。
const techniqueUncoveredLimit = 0

// normalizePhase 把模型给的 phase 归一化成清单里用的形态（小写、去空白、下划线
// 转连字符）。不做白名单校验：清单是数据、可运营增删，硬校验会让"运营刚加的项"
// 在模型用上时直接失败；未知值只是不会计入覆盖（TechniqueCoverage 按 id 配表），
// 不会污染统计。
func normalizePhase(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.ReplaceAll(p, "_", "-")
	p = strings.ReplaceAll(p, " ", "-")
	return p
}

// catalogRule 是方法学目录的**定位说明**，随 catalog 一起注入，永久命中缓存。
//
// 只写「这个字段是什么、和 methodology 怎么配合」——派意图带 phase 的具体规则在
// planner 系统提示里（agent/planner.go 第 5 步），不要在这里复述：重复的内容放
// 在每轮都要重发的态势里，等于把静态成本乘以轮数。
//
// 为什么规则要跟目录走、而不是留在 methodology.note 里：methodology 是动态块
// （covered/uncovered/attempted 每有新结论就变），它一旦排在态势前段，任何一次变化
// 都会作废后面十几 KB 的前缀缓存。把不变的部分挂到静态 catalog 上，就等于让它
// 只付一次全价、之后永久免费。
const catalogRule = "catalog.phases 是方法学手法全表（id=中文名），派意图时 phase 取其中 id；" +
	"methodology.covered 之外的 id 都还没有结论，优先从这些里挑与当前资产面吻合的方向。"

// techniqueCatalogBlock 是方法学清单的**静态目录**：全部 phase 的 id 与中文名。
//
// 为什么必须与 methodology（覆盖状态）拆成两个字段：
//   - 目录是「这条任务该测哪些手法」的定义，只在运营增删 phase 时才变，可以做到
//     每轮 100% 命中前缀缓存；
//   - 覆盖状态（uncovered/attempted）每产出一条新事实就变，属于「每轮都可能变」
//     的那一档，必须跟 coverage/endpoints 一起垫底。
//
// 两者合在一个字段里时，动态部分绑架了静态部分：overviewKeyOrder 曾把 methodology
// 放在第 2 位（注释写「全程不变、100% 命中」），而它内部的 uncovered 恰恰随覆盖变化，
// 于是一次新结论就把后面 finding_list+primitives（4.7KB）连同 goals 全部作废——
// 注释与实现自相矛盾了很久。
//
// 为什么带中文名而不只给 id：planner 派意图靠 id 字面猜含义，xxe/ssrf 还自解释，
// param-discovery、authz-misconfig 这类未必。决策骨架（playbookByPhase）只注入
// worker，planner 唯一能看到手法定义的地方就是这里。
//
// 顺序沿用 TechniqueCoverage 的 sort 序（侦察→认证→注入→逻辑），不用 weight 重排：
// 目录要保持**绝对稳定**才能命中缓存，而 weight 是运营可调的字段。
func techniqueCatalogBlock(usage []db.PhaseUsage) map[string]any {
	if len(usage) == 0 {
		return nil
	}
	phases := make([]string, 0, len(usage))
	for _, u := range usage {
		if u.ID == "" {
			continue
		}
		if u.Label == "" {
			phases = append(phases, u.ID)
			continue
		}
		phases = append(phases, u.ID+"="+u.Label)
	}
	if len(phases) == 0 {
		return nil
	}
	return map[string]any{
		"phases": phases,
		"rule":   catalogRule,
	}
}

// techniqueBlock folds the catalog + this exploration's fact counts into the
// graph_overview `methodology` block. Returns nil when there is nothing to say
// (empty catalog, or every technique already has a conclusion) — an always-on
// block that never changes is pure per-round token cost.
//
// 注意这里**只产出动态状态**（covered/total/uncovered/attempted + 变化相关的
// note），静态目录与规则在 techniqueCatalogBlock 里。任何写死的说明文字都不该
// 回到这个函数——它所在的字段每轮都可能变，静态内容放在这里等于每轮重付一遍。
//
// Uncovered techniques are ordered by weight desc (then catalog sort asc): the
// point is to surface the highest-value gap first, not to enumerate. The note is
// code-owned wording so it survives prompt edits — it carries the two rules the
// model would otherwise get wrong: intents do not count as coverage, and the
// list is a gap-finder rather than a KPI to fill.
//
// totalFacts is the exploration's live fact count. When it is > 0 while nothing
// is covered, the task predates phase tagging: without saying so, a planner
// waking on an old task would read 22 uncovered items as "nothing has been tried"
// and redo finished work. Legacy mode keeps the id list (it is still the valid
// catalog) but replaces the note with the honest reading.
func techniqueBlock(usage []db.PhaseUsage, totalFacts int, limit int) map[string]any {
	if len(usage) == 0 {
		return nil
	}
	covered := 0
	uncovered := make([]db.PhaseUsage, 0, len(usage))
	for _, u := range usage {
		if u.Facts > 0 {
			covered++
		} else {
			uncovered = append(uncovered, u)
		}
	}
	if len(uncovered) == 0 {
		return nil
	}
	sort.SliceStable(uncovered, func(i, j int) bool {
		if uncovered[i].Weight != uncovered[j].Weight {
			return uncovered[i].Weight > uncovered[j].Weight
		}
		return uncovered[i].Sort < uncovered[j].Sort
	})
	hidden := 0
	if limit > 0 && len(uncovered) > limit {
		hidden = len(uncovered) - limit
		uncovered = uncovered[:limit]
	}
	ids := make([]string, 0, len(uncovered))
	// attempted：派过意图、但仍没有结论的方向。它们同时出现在 uncovered 里（确实
	// 没结论），单列出来的目的是打断「原样重派」——没有这个信号，planner 看到
	// uncovered 只会再派一遍同一手法，预算烧在同一处。
	attempted := make([]string, 0)
	for _, u := range uncovered {
		ids = append(ids, u.ID)
		if u.Intents > 0 {
			attempted = append(attempted, u.ID)
		}
	}
	blk := map[string]any{
		"covered":   covered,
		"total":     len(usage),
		"uncovered": ids,
	}
	if len(attempted) > 0 {
		blk["attempted"] = attempted
		blk["note"] = "attempted=已派过意图但仍无结论的方向：别原样重派——换测点、换信道、或换同向手法，" +
			"再派之前先看它上面已有的 fact 说了什么。"
	}
	if covered == 0 && totalFacts > 0 {
		// 历史任务：事实都产生于 phase 标注上线前。不解释清楚，planner 会把 22 项
		// 未覆盖读成"什么都没测过"，然后重做已经做完的方向。
		blk["legacy_unlabeled"] = true
		blk["note"] = "技术覆盖度：本任务已有 " + strconv.Itoa(totalFacts) + " 条事实，但均产生于 phase 标注上线前，" +
			"没有归类——**不要把 uncovered 当成「这些方向没测过」**，它们只是没标注。" +
			"uncovered 里的 id 仍可直接用作 phase 取值；从现在起派意图带上它，新产生的事实才开始计入覆盖度。"
	}
	if hidden > 0 {
		blk["uncovered_more"] = hidden
	}
	return blk
}

// techniqueBlocksFor 是态势装配的唯一入口：一次 TechniqueCoverage 查询产出两块——
// 静态目录（catalog）与动态覆盖（methodology）。
//
// 为什么合并成一个方法而不是各查一次：TechniqueCoverage 是多子查询的聚合 SQL，
// planner 每轮都要跑；拆成两个方法就是每轮白跑一遍同样的聚合。两块来自同一份
// usage，天然该一起产出。
//
// 目录与覆盖分别对应态势里两个键（见 overviewKeyOrder 的 ① 与 ⑤），**不要**为了
// 省一次组装把它们并回一个字段——那正是缓存被动态内容绑架的成因。
func (t *ToolSet) techniqueBlocksFor() (catalog, coverage map[string]any) {
	if t == nil || t.ts == nil {
		return nil, nil
	}
	usage, totalFacts, err := t.ts.TechniqueCoverage()
	if err != nil || len(usage) == 0 {
		return nil, nil
	}
	return techniqueCatalogBlock(usage), techniqueBlock(usage, totalFacts, techniqueUncoveredLimit)
}

// techniqueBlockFor is the ToolSet-bound wrapper: reads the catalog join from the
// exploration store and hands it to the pure folder. Errors are swallowed on
// purpose — a coverage hint must never break the planner's situational snapshot;
// the block just won't appear and planning proceeds as before.
func (t *ToolSet) techniqueBlockFor() map[string]any {
	_, cov := t.techniqueBlocksFor()
	return cov
}
