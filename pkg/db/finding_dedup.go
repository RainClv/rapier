package db

// 跨任务 finding 去重聚合（v4 P2）：同 endpoint + 同类型 + 同证据指纹 → 一组。
// 只做只读聚合视图，不自动合并 finding——自动合并会破坏双图血缘与"只增不删"纪律；
// 分组结果供人复核后决定是否标记 duplicate。证据指纹取该 finding 绑定的流量快照
// snapshot_id 有序集合的稳定 md5，比按字符串标题去重更准。

// FindingDuplicateGroup 是一组疑似重复的 finding。
type FindingDuplicateGroup struct {
	Key          string            `json:"key"` // 聚合键（vulnclass|endpoint|evidence_hash）
	VulnClass    string            `json:"vulnclass"`
	Endpoint     string            `json:"endpoint"` // 资产 id 文本
	EvidenceHash string            `json:"evidence_hash"`
	Count        int               `json:"count"`
	Findings     []DuplicateMember `json:"findings"`
}

// DuplicateMember 是组内一条 finding。
type DuplicateMember struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
}

// FindCrossTaskDuplicates 返回至少两条以上的疑似重复组（跨任务）。
func (d *DB) FindCrossTaskDuplicates() ([]FindingDuplicateGroup, error) {
	rows, err := d.Query(`
WITH enriched AS (
  SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.status,
         COALESCE((
           SELECT string_agg(snapshot_id, ',' ORDER BY snapshot_id)
           FROM finding_traffic_bindings b WHERE b.finding_id=f.id
         ),'') AS ev,
         COALESCE((
           SELECT elem::text FROM jsonb_array_elements_text(f.asset_ids) elem LIMIT 1
         ),'') AS endpoint
  FROM findings f WHERE f.task_id IS NOT NULL
), keyed AS (
  SELECT *, md5(lower(vulnclass)||'|'||endpoint||'|'||md5(ev)) AS dup_key
  FROM enriched WHERE ev <> '' AND endpoint <> ''
)
SELECT dup_key, vulnclass, endpoint, md5(ev), count(*)
FROM keyed GROUP BY dup_key, vulnclass, endpoint, md5(ev)
HAVING count(*) > 1
ORDER BY count(*) DESC, dup_key LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var groups []FindingDuplicateGroup
	for rows.Next() {
		var g FindingDuplicateGroup
		if err := rows.Scan(&g.Key, &g.VulnClass, &g.Endpoint, &g.EvidenceHash, &g.Count); err != nil {
			return nil, err
		}
		// 取组内成员（最多 20，防大组撑爆响应）。
		members, merr := d.queryDuplicateMembers(g.Key, g.VulnClass, g.Endpoint, g.EvidenceHash)
		if merr != nil {
			return nil, merr
		}
		g.Findings = members
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

func (d *DB) queryDuplicateMembers(dupKey, vulnclass, endpoint, evHash string) ([]DuplicateMember, error) {
	rows, err := d.Query(`
WITH enriched AS (
  SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.status,
         COALESCE((SELECT string_agg(snapshot_id, ',' ORDER BY snapshot_id)
                   FROM finding_traffic_bindings b WHERE b.finding_id=f.id),'') AS ev,
         COALESCE((SELECT elem::text FROM jsonb_array_elements_text(f.asset_ids) elem LIMIT 1),'') AS endpoint
  FROM findings f WHERE f.task_id IS NOT NULL
)
SELECT id, task_id, name, severity, status FROM enriched
WHERE md5(lower(vulnclass)||'|'||endpoint||'|'||md5(ev))=$1
ORDER BY id LIMIT 20`, dupKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DuplicateMember
	for rows.Next() {
		var m DuplicateMember
		if err := rows.Scan(&m.ID, &m.TaskID, &m.Name, &m.Severity, &m.Status); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
