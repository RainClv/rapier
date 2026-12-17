package db

import (
	"context"
	"strings"
)

// 方法学清单与技术覆盖记账。
//
// 背景（P1-10，来自 Xalgorix 的 22 phase + PentesterFlow 的覆盖率跟踪）：
// RAPIER 原本只有「资产覆盖度」——task_scope 内的资产被 fact 碰过的比例。
// 那个口径回答"这个资产碰过没有"，回答不了"这类手法试过没有"：一个任务可以把
// 范围内每个站点都 curl 一遍，资产覆盖度很好看，却从没试过上传、越权、反序列化。
// 两个口径互补，缺一个都会给出虚假的完成感。
//
// 覆盖判定只看【事实】：意图派了但没结论不算覆盖，与「证据门槛」原则一致
// （见 agent/fact_trust：只有 observed 才升格为 confirmed）。
// 事实的 phase 由所属意图继承，worker 不需要认识这张表。

// MethodologyPhase 是清单里的一项技术（表 methodology_phases 的一行）。
type MethodologyPhase struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Group  string `json:"group"`  // recon / auth / inject / logic
	Weight int    `json:"weight"` // 未覆盖时的提示权重，越大越先提示
	Sort   int    `json:"sort"`
}

// PhaseUsage 是「清单项 + 本探索里挂在该项下的事实数与意图数」。
// Facts==0 即未覆盖（该技术在本任务里还没有任何结论）。
//
// Intents 与 Facts 的差值是「派过、但没拿到结论」的信号：它区分了「这方向没试过」
// 和「试过了没打穿」。没有这个数，planner 只能看到 covered/uncovered，会把已经派过
// 三五次的方向当成空白方向再派一遍，预算烧在同一处。0 值表示该 phase 从未被派过。
type PhaseUsage struct {
	MethodologyPhase
	Facts   int `json:"facts"`
	Intents int `json:"intents"`
}

// ListMethodologyPhases returns the enabled technique catalog in display order.
// It is a global table (not per-task): the checklist is methodology, not state.
func (d *DB) ListMethodologyPhases() ([]MethodologyPhase, error) {
	rows, err := d.Query(`
SELECT id, label, grp, weight, sort
FROM methodology_phases
WHERE enabled
ORDER BY sort, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MethodologyPhase{}
	for rows.Next() {
		var p MethodologyPhase
		if err := rows.Scan(&p.ID, &p.Label, &p.Group, &p.Weight, &p.Sort); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TechniqueCoverage joins the catalog against this exploration's facts, returning
// one row per enabled technique with its fact count (0 = never concluded) and its
// intent count (0 = never dispatched), plus the exploration's total live fact count.
//
// facts == 0 && intents > 0 is the "dispatched but inconclusive" case: the planner
// needs it to avoid re-dispatching the same hopeless direction forever.
//
// The total matters for a specific reason: facts written before the phase tag
// existed carry no phase, so a task with a rich history still reports covered=0.
// Without the total, the caller cannot tell "nothing tried yet" apart from
// "plenty tried, none labelled" — and the first reading would make the planner
// redo work it already did. The caller uses it to soften the hint (legacy mode).
//
// Only fact nodes count, and only confirmed/candidate: an `origin` root fact has
// no phase, and a `dismissed` fact was explicitly retracted — letting a retracted
// conclusion inflate coverage would recreate exactly the "looks done" illusion
// this metric exists to prevent.
//
// The LEFT JOIN keeps uncovered techniques in the result (that's the point), so
// the row count always equals the enabled catalog size.
func (s *ExplorationStore) TechniqueCoverage() ([]PhaseUsage, int, error) {
	rows, err := s.db.Query(`
SELECT p.id, p.label, p.grp, p.weight, p.sort,
       COUNT(n.id)::int AS facts,
       (SELECT COUNT(*)::int FROM exploration_nodes i
         WHERE i.exploration_id = $1
           AND i.kind = 'intent'
           AND i.payload->>'phase' = p.id) AS intents,
       (SELECT COUNT(*)::int FROM exploration_nodes t
         WHERE t.exploration_id = $1
           AND t.kind = 'fact'
           AND t.state IN ('confirmed','candidate')) AS total_facts
FROM methodology_phases p
LEFT JOIN exploration_nodes n
       ON n.exploration_id = $1
      AND n.kind = 'fact'
      AND n.state IN ('confirmed','candidate')
      AND n.payload->>'phase' = p.id
WHERE p.enabled
GROUP BY p.id, p.label, p.grp, p.weight, p.sort
ORDER BY p.sort, p.id`, s.expID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []PhaseUsage{}
	total := 0
	for rows.Next() {
		var u PhaseUsage
		if err := rows.Scan(&u.ID, &u.Label, &u.Group, &u.Weight, &u.Sort, &u.Facts, &u.Intents, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// PhaseTriedSummary 汇总某 phase 在本探索里"已试过什么"：派过的意图摘要 +
// 终态经验（intent_reflections）。供 checklist「attempted 催办」携带已试方向，
// 让 planner 换测点而不是原样重派。
//
// 只读、有界：摘要最多 limit 条、每条按 rune 截断。意图摘要走 payload->>'summary'，
// 与 AddIntent 的写入口径一致；终态经验走 reflections.lesson（已经过压缩）。
// 两者都不升级 verification——这里只是线索，不是证据。
func (s *ExplorationStore) PhaseTriedSummary(phaseID string, limit int) (intents []string, lessons []string, err error) {
	if limit <= 0 {
		limit = 5
	}
	intents = []string{}
	lessons = []string{}

	row, e := s.db.QueryContext(context.Background(), `
SELECT COALESCE(payload->>'summary','') FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND payload->>'phase'=$2
  AND COALESCE(payload->>'summary','') <> ''
ORDER BY id DESC LIMIT $3`, s.expID, phaseID, limit)
	if e != nil {
		return nil, nil, e
	}
	for row.Next() {
		var sm string
		if e := row.Scan(&sm); e == nil {
			if r := []rune(strings.TrimSpace(sm)); len(r) > 100 {
				sm = string(r[:100]) + "…"
			}
			intents = append(intents, sm)
		}
	}
	row.Close()

	row, e = s.db.QueryContext(context.Background(), `
SELECT lesson FROM intent_reflections
WHERE exploration_id=$1 AND phase=$2 AND COALESCE(lesson,'') <> ''
ORDER BY id DESC LIMIT $3`, s.expID, phaseID, limit)
	if e != nil {
		return intents, nil, e
	}
	for row.Next() {
		var lesson string
		if e := row.Scan(&lesson); e == nil {
			// lesson 由 compactReflectionText 压过，这里只做兜底截断。
			if r := []rune(strings.TrimSpace(lesson)); len(r) > 180 {
				lesson = string(r[:180]) + "…"
			}
			lessons = append(lessons, lesson)
		}
	}
	row.Close()

	return intents, lessons, row.Err()
}

// PhaseIDsWithWeightAtLeast 返回 weight >= min 的已启用 phase id，供"高价值缺口"
// 的收敛提示使用。运营调权重后即时生效，不写死在代码里。
func (d *DB) PhaseIDsWithWeightAtLeast(minWeight int) (map[string]string, error) {
	rows, err := d.Query(`
SELECT id, label FROM methodology_phases WHERE enabled AND weight >= $1 ORDER BY sort, id`, minWeight)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, label string
		if err := rows.Scan(&id, &label); err != nil {
			return nil, err
		}
		out[id] = label
	}
	return out, rows.Err()
}
