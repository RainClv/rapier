package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// 目标身份与任务-目标绑定地基。端点级基线 diff 已移除；
// 四分类 DiffKind 语义由 asset_branch.go 的资产树 diff 继续使用。

// Target 是目标级身份。
type Target struct {
	ID          int64
	Key         string
	DisplayName string
	Kind        string
	Scope       json.RawMessage
	AuthzWindow json.RawMessage
}

// DiffKind 是四分类结果（NEW/CHANGED/STALE/UNCHANGED）。
// asset_branch.go 的 DiffAssetBranches 与 server 的绑定关系沿用此类型。
type DiffKind string

const (
	DiffNew       DiffKind = "NEW"
	DiffChanged   DiffKind = "CHANGED"
	DiffStale     DiffKind = "STALE"
	DiffUnchanged DiffKind = "UNCHANGED"
)

// DiffEntry 是保留给绑定摘要兼容的一条 diff 结果（最小集）。
type DiffEntry struct {
	SurfaceKey  string   `json:"surface_key"`
	Kind        DiffKind `json:"kind"`
	Fingerprint string   `json:"fingerprint"`
	OldFP       string   `json:"old_fingerprint,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// BaselineDiff 仅保留 GetTaskTarget/BindTaskTarget 签名兼容的空壳；
// 字段维持四分组 JSON 形状以便旧 diff_summary 反序列化，不再有函数产出内容。
type BaselineDiff struct {
	New       []DiffEntry `json:"new"`
	Changed   []DiffEntry `json:"changed"`
	Stale     []DiffEntry `json:"stale"`
	Unchanged []DiffEntry `json:"unchanged"`
}

// rowScanner 供同包各快照扫描函数共用（asset_branch.go）。
type rowScanner interface{ Scan(...any) error }

// --- DB 读写 -------------------------------------------------------------

func (d *DB) GetOrCreateTarget(key, displayName, kind string) (*Target, error) {
	if kind == "" {
		kind = "web"
	}
	var t Target
	var scope, window []byte
	err := d.QueryRow(`
INSERT INTO targets(key, display_name, kind) VALUES ($1,$2,$3)
ON CONFLICT (key) DO UPDATE SET display_name=EXCLUDED.display_name
RETURNING id, key, display_name, kind, scope, authz_window`, key, displayName, kind,
	).Scan(&t.ID, &t.Key, &t.DisplayName, &t.Kind, &scope, &window)
	if err != nil {
		return nil, err
	}
	t.Scope = scope
	t.AuthzWindow = window
	return &t, nil
}

func (d *DB) ListTargets() ([]Target, error) {
	rows, err := d.Query(`SELECT id,key,display_name,kind,scope,COALESCE(authz_window,'{}'::jsonb) FROM targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Target
	for rows.Next() {
		var t Target
		var scope, window []byte
		if err := rows.Scan(&t.ID, &t.Key, &t.DisplayName, &t.Kind, &scope, &window); err != nil {
			return nil, err
		}
		t.Scope, t.AuthzWindow = scope, window
		out = append(out, t)
	}
	return out, rows.Err()
}

// BindTaskTarget 把任务绑定到目标，并写入 diff 摘要与基线版本。
func (d *DB) BindTaskTarget(taskID, targetID int64, version int, relation DiffKind, diff BaselineDiff) error {
	summary, _ := json.Marshal(diff)
	if version <= 0 {
		version = 1
	}
	_, err := d.Exec(`
INSERT INTO target_tasks (task_id,target_id,baseline_version,relation_type,diff_summary)
VALUES ($1,$2,$3,$4,$5)
ON CONFLICT (task_id) DO UPDATE SET target_id=EXCLUDED.target_id, baseline_version=EXCLUDED.baseline_version,
  relation_type=EXCLUDED.relation_type, diff_summary=EXCLUDED.diff_summary`,
		taskID, targetID, version, string(relation), summary)
	return err
}

// GetTaskTarget 取任务绑定的目标与 diff 摘要；未绑定返回 ok=false。
func (d *DB) GetTaskTarget(taskID int64) (targetID int64, version int, diff BaselineDiff, ok bool, err error) {
	var raw []byte
	err = d.QueryRow(`SELECT target_id,baseline_version,diff_summary FROM target_tasks WHERE task_id=$1`, taskID).
		Scan(&targetID, &version, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, BaselineDiff{}, false, nil
	}
	if err != nil {
		return 0, 0, BaselineDiff{}, false, err
	}
	_ = json.Unmarshal(raw, &diff)
	return targetID, version, diff, true, nil
}

// GetTarget 按 id 取目标身份；未找到返回 nil。报告层用来显示继承枝的目标名。
func (d *DB) GetTarget(id int64) *Target {
	if d == nil || id <= 0 {
		return nil
	}
	var t Target
	var scope, window []byte
	err := d.QueryRow(`SELECT id,key,display_name,kind,scope,COALESCE(authz_window,'{}'::jsonb) FROM targets WHERE id=$1`, id).
		Scan(&t.ID, &t.Key, &t.DisplayName, &t.Kind, &scope, &window)
	if err != nil {
		return nil
	}
	t.Scope, t.AuthzWindow = scope, window
	return &t
}
