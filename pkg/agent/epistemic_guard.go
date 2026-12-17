package agent

// 认知防线（根除"早期推断被固化为事实污染后续规划"的三根支柱）。
//
// 失效模式：worker 把一条 sampled 的否定观察（"在字典X内未找到凭据"）写成
// confirmed fact，后续每个 planner 都把它当前提，整条路线在错误假设上越走越深，
// 每一步都有进展感，没人回头质疑地基。提示词纪律扛不住一次标注失误——缺的是
// 代码层的结构化约束和图级自动翻案。本文件提供：
//
//   支柱一 enforceFalsifiability：否定结论无"可证伪契约"不得标 confirmed，强制降 candidate。
//   支柱二 AssumptionLedger.Scan：falsifier 被其它 fact 满足 → 自动降级否定 fact + 标记依赖方 stale。
//   支柱三 DriftDetector：连续 exhausted 无新 finding 且同源否定 fact → 强制 planner 重审假设。
//
// 全部与具体靶场/漏洞类型解耦，只认认知结构（观察 vs 推断、可证伪、依赖、耗尽）。

import (
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// negativeMarkers 判定一条 fact 是否为"否定/封闭类"结论——这类结论天然危险，
// 因为它会关闭一整条探索路线。命中任一即进入可证伪契约校验。
var negativeMarkers = []string{
	"无可用", "无", "未发现", "未找到", "不存在", "不可", "无法", "失败", "关闭", "封住",
	"not found", "no ", "none", "cannot", "can't", "failed", "closed", "denied", "unavailable",
}

// isNegativeClaim 同时看 outcome 与文本，取并集：显式 outcome=blocked 直接算否定；
// 否则文本命中否定词也算（防止 worker 忘了标 outcome）。
func isNegativeClaim(payload map[string]any) bool {
	if oc, _ := payload["outcome"].(string); oc == "blocked" {
		return true
	}
	parts := factText(payload)
	lower := strings.ToLower(parts)
	for _, m := range negativeMarkers {
		if strings.Contains(lower, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

func factText(payload map[string]any) string {
	var b strings.Builder
	for _, k := range []string{"summary", "detail", "evidence"} {
		if s, _ := payload[k].(string); s != "" {
			b.WriteString(s)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// enforceFalsifiability（支柱一）：对否定结论施加可证伪契约。
//
// 契约字段（写进 payload，供支柱二与 planner 读取）：
//   claim_scope：断言范围（字典/身份/参数/主机），默认从 conditions 推导；
//   falsifier：什么证据出现即推翻该结论（一句关键词串）；
//   exhaustion：exhaustive | sampled | single_probe（穷尽度）。
//
// 规则：否定结论若想成为 confirmed（observed），必须同时具备 falsifier 与
// exhaustion=exhaustive；否则强制降为 candidate 并打 epistemic=unfalsified 标记。
// 返回调整后的 (state, confidence, changed)。
func enforceFalsifiability(payload map[string]any, state, confidence string) (string, string, bool) {
	if state != db.StateFactConfirmed || !isNegativeClaim(payload) {
		return state, confidence, false
	}
	// 从 conditions 推导默认 scope（worker 没显式填 claim_scope 时）。
	if _, ok := payload["claim_scope"]; !ok {
		if c := condsOf(payload); len(c) > 0 {
			pairs := make([]string, 0, len(c))
			for k, v := range c {
				pairs = append(pairs, k+"="+v)
			}
			payload["claim_scope"] = strings.Join(pairs, ",")
		}
	}
	falsifier, _ := payload["falsifier"].(string)
	exhaustion, _ := payload["exhaustion"].(string)
	hasScope := strings.TrimSpace(strOf(payload["claim_scope"])) != ""
	hasFalsifier := strings.TrimSpace(falsifier) != ""
	exhaustive := strings.EqualFold(strings.TrimSpace(exhaustion), "exhaustive")
	if hasFalsifier && exhaustive {
		payload["epistemic"] = "falsifiable"
		return state, confidence, false
	}
	// 契约不全 → 降级：confirmed 的权威光环撤销。
	payload["epistemic"] = "unfalsified"
	if !hasScope {
		payload["claim_scope"] = "unspecified"
	}
	if exhaustion == "" {
		payload["exhaustion"] = "sampled" // 默认样本性，不替 worker 声称穷尽
	}
	return db.StateFactCandidate, "inferred", true
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// AssumptionLedger（支柱二）：图级断言账本。每轮扫描 confirmed 的否定 fact，
// 检查它的 falsifier 是否已被其它 fact/finding 满足；命中即自动翻案。
type AssumptionLedger struct {
	ts *db.ExplorationStore
}

func NewAssumptionLedger(ts *db.ExplorationStore) *AssumptionLedger {
	return &AssumptionLedger{ts: ts}
}

// Revision 是一条被翻案的记录。
type Revision struct {
	FactID    int64  `json:"fact_id"`
	Claim     string `json:"claim"`
	Falsifier string `json:"falsifier"`
	ByFactID  int64  `json:"refuted_by_fact"`
}

// ScanResult 供 planner 态势注入 + 测试断言。
type ScanResult struct {
	Revisions      []Revision      `json:"revisions,omitempty"`
	StaleIntents   []int64         `json:"stale_intents,omitempty"`
	StaleGoals     []int64         `json:"stale_goals,omitempty"`
}

// Scan 执行图级翻案。返回本轮新翻转的否定 fact 及受污染的依赖方。
// 幂等：只处理仍为 confirmed 且 epistemic=falsifiable 的否定 fact，翻一次后 dismissed 不再处理。
func (l *AssumptionLedger) Scan() ScanResult {
	var out ScanResult
	if l == nil || l.ts == nil {
		return out
	}
	facts, err := l.ts.ListByKind(db.KindFact, 0)
	if err != nil {
		return out
	}
	// 收集所有可能充当"反证"的文本（非被检 fact 本身）。
	all := make([]factTextRec, 0, len(facts))
	for _, n := range facts {
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		all = append(all, factTextRec{id: n.ID, text: strings.ToLower(factText(p)), negative: isNegativeClaim(p)})
	}
	for _, n := range facts {
		if n.State != db.StateFactConfirmed {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil || !isNegativeClaim(p) {
			continue
		}
		falsifier := strings.TrimSpace(strOf(p["falsifier"]))
		if falsifier == "" {
			continue // 无契约的否定事实已由支柱一降为 candidate，这里不动
		}
		// 反证：另一条 fact 的文本命中 falsifier 的关键词，且它自己不是同类否定结论。
		// 用 falsifier 的分词片段（≥2 字）做子串匹配，避免整句精确匹配的脆弱。
		refuter := findRefuter(n.ID, falsifier, all)
		if refuter == 0 {
			continue
		}
		// 翻案：confirmed → dismissed，并记下被谁推翻。
		_ = l.ts.MergeNodePayload(n.ID, map[string]any{
			"epistemic": "refuted", "refuted_by": refuter,
		})
		_ = l.ts.SetNodeState(n.ID, db.StateFactDismissed)
		claim, _ := p["summary"].(string)
		out.Revisions = append(out.Revisions, Revision{FactID: n.ID, Claim: claim, Falsifier: falsifier, ByFactID: refuter})
		// 传播：找所有依赖该 fact 的 intent/goal（derived_from / spawns），标记 stale。
		stale := l.dependentsOf(n.ID)
		out.StaleIntents = append(out.StaleIntents, stale.intents...)
		out.StaleGoals = append(out.StaleGoals, stale.goals...)
		for _, iid := range stale.intents {
			_ = l.ts.MergeNodePayload(iid, map[string]any{"founded_on_stale": true, "stale_fact": n.ID})
		}
	}
	return out
}

type factTextRec struct {
	id       int64
	text     string
	negative bool
}

// findRefuter 在其它 fact 文本里找能推翻 falsifier 的一条。返回 0 表示无。
func findRefuter(selfID int64, falsifier string, all []factTextRec) int64 {
	terms := falsifierTerms(falsifier)
	if len(terms) == 0 {
		return 0
	}
	for _, f := range all {
		if f.id == selfID || f.negative {
			continue
		}
		hit := 0
		for _, term := range terms {
			if strings.Contains(f.text, term) {
				hit++
			}
		}
		// 严格阈值：命中 ≥2 个 term，或 falsifier 只有一个 term 时命中那一个。
		// 单个宽泛词（如 "administrator 认证成功" 里的 administrator）独自出现
		// 不足以翻案——避免"枚举到 administrator 用户"被误当成"认证成功"。
		need := 2
		if len(terms) == 1 {
			need = 1
		}
		if hit >= need {
			return f.id
		}
	}
	return 0
}

// falsifierTerms 从 falsifier 句子里提取可匹配的关键词：按空白/标点切分，
// 保留长度≥2 的中文或≥3 的英文片段，去掉常见虚词。
func falsifierTerms(falsifier string) []string {
	raw := strings.FieldsFunc(strings.ToLower(falsifier), func(r rune) bool {
		return r == ' ' || r == ',' || r == '，' || r == '。' || r == ';' || r == '；' ||
			r == '(' || r == ')' || r == '\'' || r == '"' || r == '/' || r == ':' || r == '：'
	})
	stop := map[string]bool{"the": true, "any": true, "and": true, "任一": true, "一个": true, "出现": true, "成功": true}
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		t = strings.TrimSpace(t)
		if t == "" || stop[t] {
			continue
		}
		runes := []rune(t)
		if len(runes) >= 2 {
			out = append(out, string(runes))
		}
	}
	return out
}

type dependents struct {
	intents []int64
	goals   []int64
}

func (l *AssumptionLedger) dependentsOf(factID int64) dependents {
	var d dependents
	edges, err := l.ts.EdgesTouching([]int64{factID})
	if err != nil {
		return d
	}
	seen := map[int64]bool{}
	for _, e := range edges {
		if e.To != factID || (e.Rel != db.RelDerivedFrom && e.Rel != db.RelSpawns) {
			continue // 只认"依赖"方向：X derived_from fact / X spawns from fact
		}
		if seen[e.From] {
			continue
		}
		seen[e.From] = true
		n, err := l.ts.GetNode(e.From)
		if err != nil || n == nil {
			continue
		}
		switch n.Kind {
		case db.KindIntent:
			d.intents = append(d.intents, n.ID)
		case db.KindGoal:
			d.goals = append(d.goals, n.ID)
		}
	}
	return d
}

// overviewBlock（支柱二注入）：把本轮翻案结果做成 planner 可读的态势块。
func (r ScanResult) OverviewBlock() map[string]any {
	if len(r.Revisions) == 0 && len(r.StaleIntents) == 0 && len(r.StaleGoals) == 0 {
		return nil
	}
	revs := make([]map[string]any, 0, len(r.Revisions))
	for _, v := range r.Revisions {
		revs = append(revs, map[string]any{
			"fact_id": v.FactID, "claim": v.Claim, "falsifier": v.Falsifier, "refuted_by": v.ByFactID,
		})
	}
	return map[string]any{
		"belief_revisions": revs,
		"stale_intents":    r.StaleIntents,
		"stale_goals":      r.StaleGoals,
		"note":             "以下旧否定结论已被新证据推翻并自动降级；依赖它们的意图/目标标为 stale——禁止再当作封路依据，优先重审。",
	}
}

// DriftDetector（支柱三）：检测"假设固化"——最近 K 个 intent 大量 exhausted/blocked、
// 无新 finding、且都派生自同一条否定 fact 时，要求 planner 强制重审。
type DriftDetector struct {
	Window int // 检查最近多少个终态意图，默认 8
}

// DriftSignal 注入 planner 态势。
type DriftSignal struct {
	Triggered      bool    `json:"triggered"`
	RootFactID     int64   `json:"root_fact_id,omitempty"`
	RootClaim      string  `json:"root_claim,omitempty"`
	ExhaustedCount int     `json:"exhausted_count"`
	WindowCount    int     `json:"window_count"`
	Note           string  `json:"note,omitempty"`
}

func (d DriftDetector) Analyze(ts *db.ExplorationStore) DriftSignal {
	if d.Window <= 0 {
		d.Window = 8
	}
	var sig DriftSignal
	if ts == nil {
		return sig
	}
	intents, err := ts.ListByKind(db.KindIntent, 0)
	if err != nil {
		return sig
	}
	// 取最近的终态意图（列表按 id 降序，见 ListByKind）。
	term := "exhausted"
	counts := map[int64]int{} // 根否定 fact → 命中次数
	exhausted := 0
	windowed := 0
	for _, n := range intents {
		if n.State != term && n.State != "blocked" && n.State != "done" {
			continue
		}
		windowed++
		if windowed > d.Window {
			break
		}
		if n.State == "exhausted" || n.State == "blocked" {
			exhausted++
		}
		// 找它派生自哪条否定 fact：边方向 intent --derived_from--> fact，
		// 即 intent 是 From、被依赖的 fact 是 To。
		edges, _ := ts.EdgesTouching([]int64{n.ID})
		for _, e := range edges {
			if e.From != n.ID || e.Rel != db.RelDerivedFrom {
				continue
			}
			fn, err := ts.GetNode(e.To)
			if err != nil || fn == nil || fn.Kind != db.KindFact || fn.State != db.StateFactConfirmed {
				continue
			}
			var p map[string]any
			if json.Unmarshal(fn.Payload, &p) == nil && isNegativeClaim(p) {
				counts[fn.ID]++
			}
		}
	}
	sig.ExhaustedCount = exhausted
	sig.WindowCount = windowed
	// 命中条件：窗口内至少 3 条 exhausted/blocked，且存在一条否定 fact 被 ≥2 个终态意图派生。
	// 不要求窗口填满——同源否定假设被反复耗尽本身就是强信号，与总数无关。
	if exhausted < 3 {
		return sig
	}
	for fid, c := range counts {
		if c < 2 {
			continue
		}
		fn, _ := ts.GetNode(fid)
		var p map[string]any
		if fn != nil && json.Unmarshal(fn.Payload, &p) == nil {
			sig.Triggered = true
			sig.RootFactID = fid
			sig.RootClaim, _ = p["summary"].(string)
			sig.Note = "连续多个意图在同一否定结论上耗尽且无新进展：强制重新审视该根假设（node_detail 看 evidence，派一条最小验证意图证实或推翻），禁止继续派生依赖它的新方向。"
			break
		}
	}
	return sig
}

func (s DriftSignal) OverviewBlock() map[string]any {
	if !s.Triggered {
		return nil
	}
	return map[string]any{
		"triggered": s.Triggered, "root_fact_id": s.RootFactID, "root_claim": s.RootClaim,
		"exhausted_count": s.ExhaustedCount, "window_count": s.WindowCount, "note": s.Note,
	}
}
