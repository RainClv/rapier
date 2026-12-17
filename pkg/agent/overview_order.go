package agent

import (
	"bytes"
	"encoding/json"
	"sort"
)

// 态势 JSON 的字段顺序 —— 这份清单的唯一目的是**提高 prompt 缓存命中率**。
//
// 机制：DeepSeek / OpenAI / Anthropic 的自动前缀缓存都按「从第一个 token 起
// 连续相同的前缀」计费。任何一个字段的值变了，**它之后的所有字节都要重新
// 计费**——所以把易变字段排在前面，等于每轮主动作废后面所有稳定内容。
//
// 实测（task 1375，16.5KB 态势）：planner 每轮都是空上下文重建（见
// graphOverviewData 注释），命中率 85~89%，而 worker（态势只注入一次、之后
// 靠对话历史）是 95%。缺口就在「每轮重发但本该命中的那段」。
//
// json.Marshal(map) 输出字典序，稳定性完全不受控：`coverage`（每轮必变）
// 恰好按字母排在第一位，于是它一抖，后面 16KB 全部 miss。这里改为显式顺序：
// 稳定在前、易变在后。
//
// 未列入清单的键按字典序补在末尾 —— 新增字段不必同步改这里，也不会丢。
// 排序判据是**变化频率升序**，不是「看起来重要」升序：前缀缓存只认连续相同的
// 字节，排在前面的字段一旦变，它后面所有字段都白搭。所以「每轮都变的计数器」
// 必须排在「偶尔变的清单」后面——早期版本把 coverage（每轮 tested 计数都在涨）
// 排在 finding_list/primitives 之前，导致这两块（合计 4.7KB）**每轮必 miss**，
// 哪怕这一轮根本没新增漏洞。真实漏洞一轮才出几条，把偶尔变的放前面等于每轮
// 主动作废它们。
var overviewKeyOrder = []string{
	// ① 全程不变：任务身份与方法学**目录**。每轮 100% 命中。
	//
	// catalog 只含 phase 的 id+label 与用法规则（运营增删 phase 才变），必须与
	// methodology（覆盖状态）分开——后者每产出一条新事实就变。混在一起时，动态部分
	// 绑架静态部分：methodology 曾排在这个位置，而它的 uncovered 随覆盖变化，于是
	// 一次新结论就把后面 14KB（finding_list+primitives 4.7KB、goals、计数）
	// 的前缀缓存全部作废。拆开后 methodology 移到 ⑤ 档，与 coverage 同频。
	"task", "catalog",

	// ② 极少变：资产目录、归属、关联任务目录、战略提示（资产增长/归属变化才动）。
	// 它们体积都是百字节级，排在这里即使断了也只损失自己。
	// 注意：guard_attributions / failure_breakdown 曾放这里，但它们其实每轮累加
	// （Guard 归因计数、终态失败分类），一抖就作废后面 ③ 档 finding_list+primitives
	// 4.7KB 缓存；已移到 ⑤ 档每轮必变区，见下方。
	"assets", "related_tasks", "hints",

	// ③ 少变：漏洞清单与原语（新报一条才动）——**必须排在 goals 前面**。实测一轮
	// 任务里 goals 会变十几次（每个目标 met 一次），漏洞清单只变三五次；v6 把 goals
	// 放在它前面，cr 卡在 16384/16512（= system+tools+1.3KB），每个目标达成都要
	// 重算后面 4.7KB。
	//
	// 反例（别再犯）：v8 曾把 finding_list 提到 assets 之前，理由是「块大更值钱」。
	// 实测反而最差（轮首 cr 17843 → 15159）：那一轮漏洞几乎每轮新增（0→10 条），
	// 变化最频繁的块必须垫底。**没有全局最优顺序**——churn 取决于任务性质，所以
	// 这里选的是"期望值最优"：小而易变的 assets 先走，大块 finding_list 居中，
	// 每轮必变的计数/窗口垫底。
	"finding_list", "primitives",
	"cold_digests", "cold_digests_more",

	// ④ 偶尔变：目标（达成时动）与全局计数（有结论/有漏洞时才动）。
	"goals",
	"facts", "findings_total", "findings_unverified", "findings_untestable",
	"frontier_open", "done_intents_total",

	// ⑤ 每轮都变：覆盖面与端点统计、技术覆盖状态、在跑意图、本轮窗口。
	// 反正要重算，垫底。
	//
	// methodology（covered/uncovered/attempted）是**动态块**：每次新增带 phase 的
	// 事实都会改 uncovered，所以它只能待在这一档。它的静态目录与规则在 ① 的 catalog 里。
	//
	// observed_endpoints（记录代理实测到的端点面）同理：每发现一个新端点就变，体积
	// 又不小（十几行 × 数十字节），放前段会不定期作废后面全部内容。它给出的只是
	// 「往哪打」的线索，晚一点读到不影响规划质量。
	//
	// probe（3.14，代码判定的测点结论）紧随其后：它由 observed_endpoints 派生，
	// 变化频率完全跟着后者走，放一起最省缓存。内部顺序是 note 在前、phases 在后
	// （键名字典序），于是文案那 100 来 token 恒定命中，只有列表需要重发。
	// coverage_matrix（P19-9）与 coverage 同源但由交叉查询得出，紧随其后缓存同频。
	"endpoints", "observed_endpoints", "probe", "coverage", "coverage_matrix", "methodology",
	"pinned_facts", "open_intents", "running_intents", "next", "tactical_prior", "planning_constraints", "asset_branch_diff",
	// attack_paths（P7-3）随因果边变化，与 tactical_prior 同频；只做只读提示，
	// 位置紧随其后既省缓存，也避免排在 stable 字段前作废整个前缀。
	"attack_paths",
	"recent_facts", "recent_done_intents",
	// intent_reflections（R25）每有新终态就变，排在最后；它比 recent_done_intents
	// 更可能在单轮内被写入，往前放会作废整个尾部前缀。
	"intent_reflections",
	// guard_attributions（Guard ok/blocked/error 累计计数）与 failure_breakdown
	// （终态失败分类计数）都是每轮随工具调用/任务终态累加的计数——放前段会每轮
	// 作废 finding_list+primitives 等大块缓存，垫在⑤档与「每轮必变」同频。
	"guard_attributions", "failure_breakdown",
	// memory_index（R25/P19-2）同理：record_memory 一写就变，且内容是跨任务情报，
	// 晚读到不影响本轮规划，保持在态势最末。
	"memory_index",
}

// marshalOverview 按 overviewKeyOrder 序列化态势，稳定字段在前、易变字段在后，
// 让前缀缓存尽可能长。清单外的键按字典序追加在末尾（新增字段无需改清单）。
func marshalOverview(data map[string]any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	first := true
	seen := make(map[string]bool, len(data))
	write := func(k string) error {
		v, ok := data[k]
		if !ok {
			return nil
		}
		// 递归有序：顶层管键的先后，内部对象由 overview_field_order.go 决定
		// （描述型字段在前、状态型在后），否则 goals 之类的数组元素仍走字典序。
		raw, err := marshalOrdered(v)
		if err != nil {
			return err
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		kb, err := json.Marshal(k)
		if err != nil {
			return err
		}
		b.Write(kb)
		b.WriteByte(':')
		b.Write(raw)
		seen[k] = true
		return nil
	}
	for _, k := range overviewKeyOrder {
		if err := write(k); err != nil {
			return nil, err
		}
	}
	rest := make([]string, 0, len(data))
	for k := range data {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		if err := write(k); err != nil {
			return nil, err
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
