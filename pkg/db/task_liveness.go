package db

// 任务活性分析：从 activity 表判断一个在途任务是否在"空转"——
// 一直在探索（Bash/http_request/搜索），却长时间没有任何写回（record_fact/report_finding/
// insert_assets/postex_*）。这类任务会耗尽预算而不产出，需要主动可见。
// 只读分析，不改任何状态。

import "time"

// writebackTools 是"把结论落库"的工具集合。读取/探索类工具不算写回。
var writebackTools = map[string]bool{
	"record_fact": true, "report_finding": true, "insert_assets": true,
	"postex_session_register": true, "postex_cmd_record": true,
	"postex_credential_store": true, "postex_foothold_register": true,
	"postex_loot_record": true, "postex_webshell_register": true,
}

// TaskLiveness 是任务的活性摘要。
type TaskLiveness struct {
	ToolCallsRecent  int        `json:"tool_calls_recent"`   // 近窗口内 tool_use 总数
	WritebacksRecent int        `json:"writebacks_recent"`   // 其中写回类调用数
	LastWritebackAt  *time.Time `json:"last_writeback_at"`   // 最近一次写回时间（可能很早）
	IdleRatio        float64    `json:"idle_ratio"`          // 1 - writebacks/tools，越接近 1 越空转
	Spinning         bool       `json:"spinning"`            // 判定为空转
	Note             string     `json:"note"`
}

// AnalyzeTaskLiveness 统计任务近 window 分钟的活性。
// spinning 判据：窗口内至少 10 次工具调用、写回数 0、且最近一次写回早于窗口起点。
func (d *DB) AnalyzeTaskLiveness(explorationID int64, window time.Duration) (*TaskLiveness, error) {
	if window <= 0 {
		window = 30 * time.Minute
	}
	since := time.Now().Add(-window)
	out := &TaskLiveness{}
	// 近窗口工具调用总数。
	if err := d.QueryRow(`
SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='tool_use' AND created_at >= $2`,
		explorationID, since).Scan(&out.ToolCallsRecent); err != nil {
		return nil, err
	}
	// 近窗口写回数。
	if err := d.QueryRow(`
SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='tool_use' AND tool = ANY($2::text[]) AND created_at >= $3`,
		explorationID, writebackToolList(), since).Scan(&out.WritebacksRecent); err != nil {
		return nil, err
	}
	// 最近一次写回（不限窗口）。
	var last *time.Time
	if err := d.QueryRow(`
SELECT max(created_at) FROM activity WHERE exploration_id=$1 AND kind='tool_use' AND tool = ANY($2::text[])`,
		explorationID, writebackToolList()).Scan(&last); err != nil {
		return nil, err
	}
	out.LastWritebackAt = last
	if out.ToolCallsRecent > 0 {
		out.IdleRatio = 1 - float64(out.WritebacksRecent)/float64(out.ToolCallsRecent)
	}
	lastBeforeWindow := last == nil || last.Before(since)
	out.Spinning = out.ToolCallsRecent >= 10 && out.WritebacksRecent == 0 && lastBeforeWindow
	if out.Spinning {
		out.Note = "近 30 分钟内持续调用工具但零写回，疑在空转（未把结论落库）"
	}
	return out, nil
}

// writebackToolList 返回写回工具名的 PG text[] 字面量（供 = ANY($n) 使用）。
func writebackToolList() string {
	names := make([]string, 0, len(writebackTools))
	for k := range writebackTools {
		names = append(names, k)
	}
	// 工具名是内置常量、无引号/逗号，直接拼数组字面量安全。
	s := "{"
	for i, n := range names {
		if i > 0 {
			s += ","
		}
		s += n
	}
	return s + "}"
}
