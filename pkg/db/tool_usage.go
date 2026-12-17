package db

import "sort"

// ToolUsage is one catalog tool invocation. It stores attribution dimensions only:
// tool arguments and results are deliberately excluded from the ledger.
type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
}

// InsertToolUsage appends one ledger row. Runtime callers treat metering as
// best-effort so a statistics failure never interrupts the tool itself.
func (d *DB) InsertToolUsage(u *ToolUsage) error {
	_, err := d.Exec(`
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''))`,
		u.ToolKey, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID)
	return err
}

// ToolUsageCounts returns invocation totals keyed by catalog tool key. Entries
// without calls are absent; API callers merge the result into the tools catalog.
func (d *DB) ToolUsageCounts() (map[string]int, error) {
	rows, err := d.Query(`
SELECT tool_key, COUNT(*)
FROM tool_usage
GROUP BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if err := rows.Scan(&key, &calls); err != nil {
			return nil, err
		}
		out[key] = calls
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	return out, nil
}

// ZeroCallCandidate 是一个在观测窗口内没有任何调用的已绑定工具。
// StableDays 表示该候选跨了多少个"有调用记录的自然日"仍为零——它不是删除建议，
// 只供健康度面板显示；删除必须由人工结合更长时间窗与可重算脚本决定。
type ZeroCallCandidate struct {
	ToolKey    string `json:"tool_key"`
	Calls      int    `json:"calls"`
	StableDays int    `json:"stable_days"`
}

// ZeroCallCandidates 从 usage 计数与工具目录算出零调用候选清单，纯函数、不连库。
//
// 设计纪律（见 reversibility-first 与 .audit/rapier-plan-decisions.tsv）：
//   - 只列 counts 里完全缺失或为 0 的 catalog 工具；有任意调用即不是候选；
//   - stableDays 由调用方传入（基于带时间戳的账本在更长窗口上算），本函数不臆造时间；
//   - 结果按 tool_key 排序保证可复算；调用方必须把它标为"只读观测、非删除依据"。
//
// 历史教训：83→0 来自空账本、59→53 在 23 分钟内漂移、28 无法复现——都是拿瞬时
// 快照当决策依据。本函数刻意不提供任何 remove/delete 语义，避免旧错误重演。
func ZeroCallCandidates(counts map[string]int, catalogKeys []string, stableDays int) []ZeroCallCandidate {
	out := make([]ZeroCallCandidate, 0)
	for _, key := range catalogKeys {
		if key == "" || counts[key] > 0 {
			continue
		}
		out = append(out, ZeroCallCandidate{ToolKey: key, Calls: 0, StableDays: stableDays})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ToolKey < out[j].ToolKey })
	return out
}
