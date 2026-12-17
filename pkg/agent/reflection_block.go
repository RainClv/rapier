package agent

import (
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// reflectionPhaseOf 取意图的 phase；取不到就空串（经验层按 phase 匹配，匹配不到
// 时用最近的通用教训补足，不引入 embedding）。P14-2 的 SimHash 同簇只做确定性
// 排序/判重，不是语义相似度，也不升级任何结论的证据等级。
func reflectionPhaseOf(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	return strings.TrimSpace(p.Phase)
}

// pickReflections 同 phase 优先，其余按最近补齐，最多 limit 条。
// 注意确定性：同层内维持 DB 返回的 id 倒序，不打乱、不打分。
func pickReflections(all []db.IntentReflection, phase string, limit int) []db.IntentReflection {
	if limit <= 0 || len(all) == 0 {
		return nil
	}
	out := make([]db.IntentReflection, 0, limit)
	seen := map[int64]bool{}
	phase = strings.TrimSpace(phase)
	if phase != "" {
		for _, r := range all {
			if r.Phase == phase && !seen[r.ID] {
				out = append(out, r)
				seen[r.ID] = true
				if len(out) == limit {
					return out
				}
			}
		}
	}
	for _, r := range all {
		if !seen[r.ID] {
			out = append(out, r)
			if len(out) == limit {
				break
			}
		}
	}
	return out
}

// renderReflectionBlock 是 worker 启动时的"上次教训"块：只讲上次试过什么、结论
// 是什么，明确不升级 verification。它属于目标侧/历史派生的可降级参考，随 worker 的
// 启动 user 简报下发并包 kind="derived" 边界（见 worker.execute 的 launchBrief）。
func renderReflectionBlock(ts *db.ExplorationStore, intent *db.Node, limit int) string {
	if ts == nil {
		return ""
	}
	all, err := ts.RecentReflections(limit * 3)
	if err != nil || len(all) == 0 {
		return ""
	}
	picked := pickReflections(all, reflectionPhaseOf(intent), limit)
	if len(picked) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【上次同方向教训（代码从终态意图确定性提取，仅作参考）】：\n")
	for _, r := range picked {
		b.WriteString("- ")
		b.WriteString(r.Lesson)
		b.WriteString("\n")
	}
	b.WriteString("这些是历史结论，不是证据：不要据此把 finding 标成 verified，也不要原样重打同一个死胡同——先确认前提变了没有。")
	if pass := renderPassExampleBlock(all, intent, 3); pass != "" {
		b.WriteString(pass)
	}
	return b.String()
}

// intentSummaryOf 取意图 summary 作同簇排序的种子串。
func intentSummaryOf(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	return strings.TrimSpace(p.Summary)
}

func isPassReflection(r db.IntentReflection) bool {
	if r.State != "done" || strings.TrimSpace(r.Lesson) == "" {
		return false
	}
	// 写时已确定性判定的结构化结论优先；空串=存量/无法判定，回退关键词猜测。
	if r.Outcome != "" {
		return r.Outcome == db.OutcomePass
	}
	s := strings.ToLower(r.Lesson)
	// 「未通过」也含「通过」，必须先排否定式，否则死胡同会被当 PASS 先例。
	for _, neg := range []string{"未通过", "不通过", "未成立", "未复现", "未拿到", "失败"} {
		if strings.Contains(s, neg) {
			return false
		}
	}
	for _, m := range []string{"pass", "通过", "成立", "复现", "成功", "拿到"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// renderPassExampleBlock（P14-2）：从终态教训里挑 PASS 先例，按 SimHash 与当前意图
// summary 的汉明距离取最近 Top3。先例是历史结论，不是证据，也不替 planner 派单。
func renderPassExampleBlock(all []db.IntentReflection, intent *db.Node, limit int) string {
	seed := intentSummaryOf(intent)
	if seed == "" || len(all) == 0 || limit <= 0 {
		return ""
	}
	pass, texts := []db.IntentReflection{}, []string{}
	for _, r := range all {
		if !isPassReflection(r) {
			continue
		}
		pass = append(pass, r)
		texts = append(texts, r.Lesson)
	}
	if len(pass) == 0 {
		return ""
	}
	order := nearRank(seed, texts, limit)
	var b strings.Builder
	b.WriteString("\n\n【同簇 PASS 先例 Top3（SimHash 同簇排序，历史结论不是证据）】：\n")
	for _, i := range order {
		b.WriteString("- ")
		b.WriteString(pass[i].Lesson)
		b.WriteString("\n")
	}
	b.WriteString("先例只说明上次这条方向走得通；前提变了就重验，不得据此标 verified 或跳过验证步骤。")
	return b.String()
}

// plannerReflectionSummaries 给态势 JSON 用的精简形态（id 便于 node_detail 回查）。
func plannerReflectionSummaries(ts *db.ExplorationStore, limit int) []map[string]any {
	if ts == nil {
		return nil
	}
	all, err := ts.RecentReflections(limit)
	if err != nil || len(all) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(all))
	for _, r := range all {
		out = append(out, map[string]any{
			"intent_id": r.IntentID,
			"phase":     r.Phase,
			"state":     r.State,
			"lesson":    r.Lesson,
		})
	}
	return out
}
