package db

import (
	"database/sql"
	"errors"
	"time"
)

// 多源 SRC 摄取的持久化层。
//
// 这里只负责"平台注册表"与"任务级去重表"的读写，不含任何抓取/研判逻辑——
// 那些留在 server 层。去重键是 (source_id, external_id)：不同 SRC 面向不同
// 业务、测试目标几乎不重叠，故不做目标规范化或跨家合并（见 schema.sql 注释）。

// SrcSource 是一家 SRC 平台的可配置项。
type SrcSource struct {
	ID              int64
	Name            string
	DisplayName     string
	BaseURL         string
	AuthKeyRef      string // settings KV 的 key 名；凭证本体不进这张表
	Adapter         string // generic 或专用适配器名
	PollIntervalSec int
	Enabled         bool
	LastSyncAt      *time.Time
	LastError       string // 真故障：抓取失败、令牌失效、平台拒单
	LastNote        string // 状态说明：待报备、范围未变、闸门跳过——不是故障
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ExternalTask 是一条外部任务的去重记录 + 到 RAPIER task 的关联。
type ExternalTask struct {
	ID              int64
	SourceID        int64
	ExternalID      string
	TaskID          sql.NullInt64 // NULL = 尚未下发/未关联
	StatusWatermark string
	ContentHash     string
	LastSeenAt      time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// ExternalTaskClaim 是一次"认领"的结果，决定是否要为这条外部任务下发检测。
type ExternalTaskClaim struct {
	Task    ExternalTask
	IsNew   bool // 首次见到该 (source, external_id)
	Changed bool // 已存在但内容/状态变了，可能需要续杯或重启
	HasTask bool // 已经关联了 RAPIER task，调用方通常应跳过下发
	Skipped bool // 状态未变且已有 task：本轮幂等跳过
}

// SaveSrcSource 新增或按 name 更新一家平台配置，返回 ID。
// auth_key_ref 留空时调用方应保持原值不变（"留空不变"约定），本函数不处理该语义。
func (d *DB) SaveSrcSource(s *SrcSource) (int64, error) {
	if s.Name == "" {
		return 0, errors.New("src source name is empty")
	}
	if s.PollIntervalSec <= 0 {
		s.PollIntervalSec = 300
	}
	if s.Adapter == "" {
		s.Adapter = "generic"
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO src_sources(name, display_name, base_url, auth_key_ref, adapter, poll_interval_sec, enabled)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (name) DO UPDATE SET
    display_name=EXCLUDED.display_name,
    base_url=EXCLUDED.base_url,
    auth_key_ref=EXCLUDED.auth_key_ref,
    adapter=EXCLUDED.adapter,
    poll_interval_sec=EXCLUDED.poll_interval_sec,
    enabled=EXCLUDED.enabled,
    updated_at=now()
RETURNING id`, s.Name, s.DisplayName, s.BaseURL, s.AuthKeyRef, s.Adapter, s.PollIntervalSec, s.Enabled).Scan(&id)
	return id, err
}

// GetSrcSource 按名称取一家平台配置。
func (d *DB) GetSrcSource(name string) (*SrcSource, error) {
	s, err := scanSrcSource(d.QueryRow(`
SELECT id,name,display_name,base_url,auth_key_ref,adapter,poll_interval_sec,enabled,last_sync_at,last_error,last_note,created_at,updated_at
FROM src_sources WHERE name=$1`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// AllSrcSources 返回全部平台（含未启用的），按名称排序，供监测/配置页展示。
func (d *DB) AllSrcSources() ([]SrcSource, error) {
	rows, err := d.Query(`
SELECT id,name,display_name,base_url,auth_key_ref,adapter,poll_interval_sec,enabled,last_sync_at,last_error,last_note,created_at,updated_at
FROM src_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SrcSource
	for rows.Next() {
		s, err := scanSrcSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

// GetSrcSourceByID 按主键取一家平台配置；不存在返回 (nil, nil)。
func (d *DB) GetSrcSourceByID(id int64) (*SrcSource, error) {
	s, err := scanSrcSource(d.QueryRow(`
SELECT id,name,display_name,base_url,auth_key_ref,adapter,poll_interval_sec,enabled,last_sync_at,last_error,last_note,created_at,updated_at
FROM src_sources WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// EnabledSrcSources 返回所有启用的平台，按名称排序，供调度循环逐家独立推进。
func (d *DB) EnabledSrcSources() ([]SrcSource, error) {
	rows, err := d.Query(`
SELECT id,name,display_name,base_url,auth_key_ref,adapter,poll_interval_sec,enabled,last_sync_at,last_error,last_note,created_at,updated_at
FROM src_sources WHERE enabled ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SrcSource
	for rows.Next() {
		s, err := scanSrcSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

// DeleteSrcSource 删除一家平台；external_tasks 由外键 ON DELETE CASCADE 连带清理。
func (d *DB) DeleteSrcSource(id int64) error {
	_, err := d.Exec(`DELETE FROM src_sources WHERE id=$1`, id)
	return err
}

// UpdateSrcSourceSync 记录一次同步结果：errText 写 last_error，note 写 last_note。
//
// 两者必须分开：last_error 是"去看日志"的信号，last_note 是"去看配置"的说明。
// 早先只有一个字段，于是"这台平台还没报备过"也被渲染成红色的「有异常」，
// 用户看到的故障和真正需要补的东西完全是两件事。
func (d *DB) UpdateSrcSourceSync(id int64, errText, note string) error {
	_, err := d.Exec(`UPDATE src_sources SET last_sync_at=now(), last_error=$2, last_note=$3, updated_at=now() WHERE id=$1`, id, errText, note)
	return err
}

// ClaimExternalTask 是全自动轮询的幂等核心。
//
// 三种结果：首次见到 IsNew；再次见到且状态/内容未变 Skipped；变了 Changed。
// HasTask 单独返回——"内容变了但已下发过"仍需调用方判断，不能盲目重建 task。
//
// 用事务而非"先查后写"：INSERT ... ON CONFLICT DO NOTHING 让数据库唯一约束裁定
// 并发的两轮 ticker（不会各自 INSERT 出两行），RowsAffected 精确区分首次与已存在；
// 已存在时 FOR UPDATE 锁住该行再比对水位，避免两个事务同时判定"变化"而重复更新。
// 注意：不能用 RETURNING (xmax=0) 判首次——实测在 ON CONFLICT 语句里新行的 xmax
// 也被置为非零，会把首次插入误判成 Changed（单测实证过，勿回退到那个写法）。
func (d *DB) ClaimExternalTask(sourceID int64, externalID, status, contentHash string) (ExternalTaskClaim, error) {
	var c ExternalTaskClaim
	tx, err := d.Begin()
	if err != nil {
		return c, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`
INSERT INTO external_tasks(source_id, external_id, status_watermark, content_hash)
VALUES ($1,$2,$3,$4)
ON CONFLICT (source_id, external_id) DO NOTHING`, sourceID, externalID, status, contentHash)
	if err != nil {
		return c, err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return c, err
	}

	if inserted > 0 {
		got, err := scanExternalTask(tx.QueryRow(`
SELECT id,source_id,external_id,task_id,status_watermark,content_hash,last_seen_at,created_at,updated_at
FROM external_tasks WHERE source_id=$1 AND external_id=$2`, sourceID, externalID))
		if err != nil {
			return c, err
		}
		c.Task = got
		c.IsNew = true
	} else {
		got, err := scanExternalTask(tx.QueryRow(`
SELECT id,source_id,external_id,task_id,status_watermark,content_hash,last_seen_at,created_at,updated_at
FROM external_tasks WHERE source_id=$1 AND external_id=$2 FOR UPDATE`, sourceID, externalID))
		if err != nil {
			return c, err
		}
		c.Task = got
		c.HasTask = got.TaskID.Valid
		if got.StatusWatermark != status || got.ContentHash != contentHash {
			c.Changed = true
			if _, err := tx.Exec(`
UPDATE external_tasks SET status_watermark=$1, content_hash=$2, last_seen_at=now(), updated_at=now()
WHERE id=$3`, status, contentHash, got.ID); err != nil {
				return c, err
			}
			c.Task.StatusWatermark = status
			c.Task.ContentHash = contentHash
		} else {
			c.Skipped = true
		}
	}

	if err := tx.Commit(); err != nil {
		return c, err
	}
	return c, nil
}

// GetExternalTask 按复合键取一条去重记录。
func (d *DB) GetExternalTask(sourceID int64, externalID string) (ExternalTask, error) {
	return scanExternalTask(d.QueryRow(`
SELECT id, source_id, external_id, task_id, status_watermark, content_hash, last_seen_at, created_at, updated_at
FROM external_tasks WHERE source_id=$1 AND external_id=$2`, sourceID, externalID))
}

// BindExternalTaskTask 把一条外部任务关联到 RAPIER task（下发成功后调用）。
func (d *DB) BindExternalTaskTask(id int64, taskID int64) error {
	_, err := d.Exec(`UPDATE external_tasks SET task_id=$2, updated_at=now() WHERE id=$1`, id, taskID)
	return err
}

// UnbindExternalTaskTask 断开关联（任务被删除/重开时调用），去重记录本身保留。
func (d *DB) UnbindExternalTaskTask(id int64) error {
	_, err := d.Exec(`UPDATE external_tasks SET task_id=NULL, updated_at=now() WHERE id=$1`, id)
	return err
}

// scanExternalTask 兼容 *sql.Row 与 *sql.Rows（二者都实现 Scan）。
func scanExternalTask(scanner interface{ Scan(...any) error }) (ExternalTask, error) {
	var t ExternalTask
	err := scanner.Scan(&t.ID, &t.SourceID, &t.ExternalID, &t.TaskID,
		&t.StatusWatermark, &t.ContentHash, &t.LastSeenAt, &t.CreatedAt, &t.UpdatedAt)
	return t, err
}

// scanSrcSource 兼容 *sql.Row 与 *sql.Rows（二者都实现 Scan）。
func scanSrcSource(scanner interface{ Scan(...any) error }) (*SrcSource, error) {
	var s SrcSource
	var lastSync sql.NullTime
	err := scanner.Scan(&s.ID, &s.Name, &s.DisplayName, &s.BaseURL, &s.AuthKeyRef, &s.Adapter,
		&s.PollIntervalSec, &s.Enabled, &lastSync, &s.LastError, &s.LastNote, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if lastSync.Valid {
		t := lastSync.Time
		s.LastSyncAt = &t
	}
	return &s, nil
}
