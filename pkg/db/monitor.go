package db

import "time"

// 监测页的聚合数据源。所有查询只读，不写引擎任何状态。
//
// 设计原则：五段流水线的每一段都从"事实表"计数，不维护额外的水位或缓存。
//   - 同步 synced   = external_tasks 行数（平台拉取到的外部任务）
//   - 放行 admitted = 已绑定 task_id 的外部任务（能通过闸门并下发，必然已放行）
//   - 下发 dispatched = 已绑定且 task 处于已启动过的状态
//   - 挖掘 mining   = 关联到外部任务的 findings
//   - 报告 reported = 上述 findings 中已带证据正文的（report_finding 就地落库）
//
// 一家平台一个故障域：per-source 计数让前端能下钻，也能一眼看出"同步进来 N 个、
// 只放行 M 个"这类全链路视角才看得见的瓶颈。

// MonitorSource 是一家平台在监测页的展示形态：配置 + 同步健康 + 三段计数。
type MonitorSource struct {
	ID              int64
	Name            string
	DisplayName     string
	BaseURL         string
	Adapter         string
	PollIntervalSec int
	Enabled         bool
	LastSyncAt      *time.Time
	LastError       string // 真故障
	LastNote        string // 待补配置等状态说明，不是故障
	ExternalTasks   int64  // 同步进来的外部任务数
	Dispatched      int64  // 已绑定 RAPIER task 的数
	Findings        int64  // 关联到该来源任务的发现数
}

// MonitorPipeline 是五段流水线的全局计数。
type MonitorPipeline struct {
	Synced     int64
	Admitted   int64
	Dispatched int64
	Mining     int64
	Reported   int64
}

// MonitorOverview 是监测页首屏一次拉全的快照。
type MonitorOverview struct {
	Sources  []MonitorSource
	Pipeline MonitorPipeline
	Cursor   int64 // 全局 activity 游标，SSE 由此起播
}

// MonitorOverview 聚合监测页首屏数据。sources 为空时返回非 nil 空切片，便于前端直接渲染。
func (d *DB) MonitorOverview() (MonitorOverview, error) {
	var out MonitorOverview
	out.Sources = []MonitorSource{}

	rows, err := d.Query(`
SELECT s.id, s.name, s.display_name, s.base_url, s.adapter, s.poll_interval_sec,
       s.enabled, s.last_sync_at, s.last_error, s.last_note,
       COUNT(et.id) AS external_tasks,
       COUNT(et.task_id) AS dispatched
FROM src_sources s
LEFT JOIN external_tasks et ON et.source_id = s.id
GROUP BY s.id
ORDER BY s.name`)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var m MonitorSource
		if err := rows.Scan(&m.ID, &m.Name, &m.DisplayName, &m.BaseURL, &m.Adapter,
			&m.PollIntervalSec, &m.Enabled, &m.LastSyncAt, &m.LastError, &m.LastNote,
			&m.ExternalTasks, &m.Dispatched); err != nil {
			rows.Close()
			return out, err
		}
		out.Sources = append(out.Sources, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()

	// 每家 findings 数：单独聚合，避免与 external_tasks 形成笛卡尔积。
	frows, err := d.Query(`
SELECT et.source_id, COUNT(*)
FROM findings f
JOIN external_tasks et ON et.task_id = f.task_id
GROUP BY et.source_id`)
	if err != nil {
		return out, err
	}
	findingsBySource := map[int64]int64{}
	for frows.Next() {
		var sid, n int64
		if err := frows.Scan(&sid, &n); err == nil {
			findingsBySource[sid] = n
		}
	}
	frows.Close()
	if err := frows.Err(); err != nil {
		return out, err
	}
	for i := range out.Sources {
		out.Sources[i].Findings = findingsBySource[out.Sources[i].ID]
	}

	// 五段全局计数 + 全局游标，单条查询。
	err = d.QueryRow(`
SELECT
  (SELECT COUNT(*) FROM external_tasks) AS synced,
  (SELECT COUNT(*) FROM external_tasks WHERE task_id IS NOT NULL) AS admitted,
  (SELECT COUNT(*) FROM external_tasks et JOIN tasks t ON t.id=et.task_id
     WHERE t.status IN ('created','running','paused','done','failed','timeout')) AS dispatched,
  (SELECT COUNT(*) FROM findings f JOIN external_tasks et ON et.task_id=f.task_id) AS mining,
  (SELECT COUNT(*) FROM findings f JOIN external_tasks et ON et.task_id=f.task_id
     WHERE f.evidence <> '') AS reported,
  (SELECT COALESCE(MAX(id),0) FROM activity) AS cursor`).Scan(
		&out.Pipeline.Synced, &out.Pipeline.Admitted, &out.Pipeline.Dispatched,
		&out.Pipeline.Mining, &out.Pipeline.Reported, &out.Cursor)
	return out, err
}

// ExternalTaskSources 返回给定任务与 SRC 平台源的映射（task_id → source_id）。
// 由平台下发链路创建的任务在 external_tasks 里有 task_id 回填；手动建的任务没有，
// 查不到就不在映射里，前端按「不属于任何平台」处理。
func (d *DB) ExternalTaskSources(taskIDs []int64) (map[int64]int64, error) {
	out := make(map[int64]int64, len(taskIDs))
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT task_id, source_id FROM external_tasks
WHERE task_id = ANY($1::bigint[])`, taskIDs)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, sourceID int64
		if err := rows.Scan(&taskID, &sourceID); err != nil {
			return out, err
		}
		out[taskID] = sourceID
	}
	return out, rows.Err()
}
