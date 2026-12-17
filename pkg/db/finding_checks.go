package db

// P19-8：持久化复检台账。
//
// 谁来点复检：人工复测仍只由用户在漏洞详情页发起（finding_retests），规划复核
// 仍只由 planner 派 review 意图——本文件不新增第三种触发者，也不改 verification
// 三态语义。它只把已经发生的复检记下来，供规划器判断「刚核过、别立刻重派」。
// replay_finding_evidence 是只读机械重放，按设计不落台账。

import (
	"database/sql"
	"time"
)

type FindingCheck struct {
	ID        int64     `json:"id"`
	FindingID int64     `json:"finding_id"`
	Source    string    `json:"source"`
	Verdict   string    `json:"verdict"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// RecordFindingCheckTx 在已完成复检的事务里追加一条台账，并打上最近复检时间。
func RecordFindingCheckTx(tx *sql.Tx, findingID int64, source, verdict, note string) error {
	if findingID <= 0 || tx == nil {
		return nil
	}
	if _, err := tx.Exec(`INSERT INTO finding_checks(finding_id,source,verdict,note)
VALUES($1,$2,$3,$4)`, findingID, source, verdict, note); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE findings SET last_checked_at=now(), last_check_source=$2 WHERE id=$1`,
		findingID, source)
	return err
}

// recordFindingCheckDirect 给非事务入口（复核函数走的是 db.Exec）用。
func recordFindingCheckDirect(d *DB, findingID int64, source, verdict, note string) error {
	if findingID <= 0 || d == nil {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	if err := RecordFindingCheckTx(tx, findingID, source, verdict, note); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// RecentFindingChecks 返回某漏洞最近的复检记录（最新在前）。
func (d *DB) RecentFindingChecks(findingID int64, limit int) ([]FindingCheck, error) {
	out := []FindingCheck{}
	if findingID <= 0 || d == nil {
		return out, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := d.Query(`SELECT id,finding_id,source,verdict,note,created_at
FROM finding_checks WHERE finding_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c FindingCheck
		if err := rows.Scan(&c.ID, &c.FindingID, &c.Source, &c.Verdict, &c.Note, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecentFindingChecks 是 AssetStore 侧的同名入口（agent 工具集持有 as 而非 *DB）。
func (s *AssetStore) RecentFindingChecks(findingID int64, limit int) ([]FindingCheck, error) {
	out := []FindingCheck{}
	if s == nil || s.db == nil || findingID <= 0 {
		return out, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id,finding_id,source,verdict,note,created_at
FROM finding_checks WHERE finding_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c FindingCheck
		if err := rows.Scan(&c.ID, &c.FindingID, &c.Source, &c.Verdict, &c.Note, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastFindingCheck 供规划器判断「刚复检过」：没有记录时 ok=false。
func (d *DB) LastFindingCheck(findingID int64) (FindingCheck, bool, error) {
	rows, err := d.RecentFindingChecks(findingID, 1)
	if err != nil || len(rows) == 0 {
		return FindingCheck{}, false, err
	}
	return rows[0], true, nil
}
