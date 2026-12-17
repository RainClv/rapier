package db

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Outcome 是终态经验的结构化结论：pass / fail / ""（未知）。
// 从结论正文按确定性规则判定，不调 LLM、不改变 lesson 原文。
const (
	OutcomePass    = "pass"
	OutcomeFail    = "fail"
	OutcomeUnknown = ""
)

// passMarkers / failMarkers 是结论方向的强特征词。先排 fail，避免"未通过"含
// "通过"被误判为 pass（与 agent 侧历史关键词表一致，但这里在写时定案一次）。
var (
	passMarkers = []string{"pass", "通过", "成立", "复现", "成功", "拿到", "打通"}
	failMarkers = []string{"未通过", "不通过", "未成立", "未复现", "未拿到", "失败", "无分叉", "统一响应", "不成立"}
)

// ReflectOutcome 从结论文本确定性判定方向。命中任一强否定词即 fail；否则命中
// 强肯定词为 pass；都没有则空串（未知，读侧回退猜测）。
func ReflectOutcome(conclusion string) string {
	s := strings.ToLower(strings.TrimSpace(conclusion))
	if s == "" {
		return OutcomeUnknown
	}
	for _, neg := range failMarkers {
		if strings.Contains(s, neg) {
			return OutcomeFail
		}
	}
	for _, pos := range passMarkers {
		if strings.Contains(s, pos) {
			return OutcomePass
		}
	}
	return OutcomeUnknown
}

// IntentReflection 是意图终态留下的一条可复用经验。它只陈述"上次试过什么、
// 得出什么结论"，永远不升级 finding 的 verification —— 模型自述不构成证据。
type IntentReflection struct {
	ID        int64     `json:"id"`
	IntentID  int64     `json:"intent_id"`
	Phase     string    `json:"phase"`
	State     string    `json:"state"`
	Lesson    string    `json:"lesson"`
	Outcome   string    `json:"outcome,omitempty"` // pass / fail / ""（未知，存量/无法判定）
	CreatedAt time.Time `json:"created_at"`
}

// compactReflectionText 把模型正文压成单行、去掉 markdown 装饰，按 rune 截断。
func compactReflectionText(s string, maxRunes int) string {
	s = strings.NewReplacer("**", "", "`", "", "\r", " ", "\n", " ", "\t", " ").Replace(s)
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return string(r)
}

// conclusionFromResult 从上一次 result 的正文里取"关键结论"段；取不到就退回
// "最终总结"。这里只做字符串定位，不调用 LLM、不改写语义。
func conclusionFromResult(detail string, maxRunes int) string {
	if detail = strings.TrimSpace(detail); detail == "" {
		return ""
	}
	for _, marker := range []string{"**关键结论**", "关键结论", "**最终总结**", "最终总结"} {
		i := strings.Index(detail, marker)
		if i < 0 {
			continue
		}
		rest := detail[i+len(marker):]
		if j := strings.Index(rest, "："); j >= 0 && j < 12 {
			rest = rest[j+1:]
		} else if j := strings.Index(rest, ":"); j >= 0 && j < 12 {
			rest = rest[j+1:]
		}
		if end := strings.IndexAny(rest, "\n\r"); end >= 0 {
			rest = rest[:end]
		}
		if text := compactReflectionText(rest, maxRunes); text != "" {
			return text
		}
	}
	return ""
}

// ReflectionPhase 从意图 payload 取 phase，供经验层的同方向匹配使用。
func ReflectionPhase(payload json.RawMessage) string {
	var p struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal(payload, &p)
	return strings.TrimSpace(p.Phase)
}

// ReflectionText 从意图 payload 与最后一次 result 正文拼 lesson。
// state 只接受 done / exhausted —— blocked 绝大多数是 LLM 配额故障，写进经验
// 只会把"积分不足"当成打法教训传给下一轮，所以在调用侧就跳过。
func ReflectionText(payload json.RawMessage, state, lastResult string) string {
	var p struct {
		Phase   string `json:"phase"`
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(payload, &p)
	phase := compactReflectionText(p.Phase, 32)
	summary := compactReflectionText(p.Summary, 100)
	if summary == "" {
		summary = "(无摘要)"
	}
	conclusion := conclusionFromResult(lastResult, 180)
	if conclusion == "" {
		conclusion = "未留下文字结论（正文用 get_worker_output 查）"
	}
	prefix := "【已试·未升级为 verified】"
	if state == "exhausted" {
		prefix = "【未走完·未升级为 verified】"
	}
	return prefix + "[" + phase + "] " + summary + " → " + conclusion
}

// LastResultDetail 返回该意图最后一次 result 正文；没有则空串。
func (s *ExplorationStore) LastResultDetail(intentID int64) string {
	var detail string
	err := s.db.QueryRowContext(context.Background(), `
SELECT COALESCE(detail,'') FROM activity
WHERE node_id=$1 AND exploration_id=$2 AND kind='result'
ORDER BY id DESC LIMIT 1`, intentID, s.expID).Scan(&detail)
	if err != nil {
		return ""
	}
	return detail
}

// RecordIntentReflection 幂等写入一条终态经验（重开意图不会覆盖旧 lesson）。
// outcome 由写侧确定性判定后传入（pass/fail/未知空串），读侧优先用它，避免读时猜词漂移。
func (s *ExplorationStore) RecordIntentReflection(intentID int64, phase, state, lesson, outcome string) error {
	_, err := s.db.ExecContext(context.Background(), `
INSERT INTO intent_reflections(exploration_id, intent_id, phase, state, lesson, outcome)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (exploration_id, intent_id) DO NOTHING`, s.expID, intentID, phase, state, lesson, outcome)
	return err
}

// RecentReflectionsAcrossTasks 跨 exploration 读取最近 N 条终态经验，供离线提示词
// 优化（cmd/promptopt）从真实任务反馈蒸馏反馈用例。只读、按 id 倒序；与
// ExplorationStore.RecentReflections（单任务内）用途不同，故挂在 DB 上。
// 教训一律是「线索不是证据」，调用方须按此口径使用，不得升级 verification。
func (d *DB) RecentReflectionsAcrossTasks(limit int) ([]IntentReflection, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(context.Background(), `
SELECT id, intent_id, phase, state, lesson, outcome, created_at
FROM intent_reflections
ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IntentReflection, 0, limit)
	for rows.Next() {
		var r IntentReflection
		if err := rows.Scan(&r.ID, &r.IntentID, &r.Phase, &r.State, &r.Lesson, &r.Outcome, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecentReflections 按 id 倒序取最近 N 条终态经验。
func (s *ExplorationStore) RecentReflections(limit int) ([]IntentReflection, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(context.Background(), `
SELECT id, intent_id, phase, state, lesson, outcome, created_at
FROM intent_reflections WHERE exploration_id=$1
ORDER BY id DESC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]IntentReflection, 0, limit)
	for rows.Next() {
		var r IntentReflection
		if err := rows.Scan(&r.ID, &r.IntentID, &r.Phase, &r.State, &r.Lesson, &r.Outcome, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
