package db

import (
	"strconv"
	"time"
)

// SrcAnnouncement 是平台公告的一条快照。
//
// 为什么单独建表而不是塞进 settings：公告需要"哪些是新的"这个判断，
// 而"新"只能靠逐条首次入库时间算——JSON 快照做不了。
type SrcAnnouncement struct {
	ID          int64
	SourceID    int64
	ExtID       string
	Title       string
	URL         string
	Excerpt     string
	RuleHit     bool
	Category    string // announcement=公告 / security=安全动态；历史行回填为 announcement
	FirstSeenAt time.Time
	LastSeenAt  time.Time
}

// UpsertSrcAnnouncement 写入一条公告，返回是否首次见到。
//
// 不用 ON CONFLICT ... RETURNING (xmax=0) 判首次：实测在 upsert 语句里新行的
// xmax 也会被置非零（见 ClaimExternalTask 的注释，同一坑踩过一次）。
// 这里先 EXISTS 再 upsert，两条语句在同一事务里，成本可忽略。
//
// category 不参与 UPDATE：文章归属哪个栏目由首次抓取时的 tab 决定，
// 后续同 tab 重抓不会改变归属，也就不需要覆盖。
func (d *DB) UpsertSrcAnnouncement(sourceID int64, extID, title, url, excerpt string, ruleHit bool, category string) (bool, error) {
	if category == "" {
		category = "announcement"
	}
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists bool
	if err := tx.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM src_announcements WHERE source_id=$1 AND ext_id=$2)`,
		sourceID, extID,
	).Scan(&exists); err != nil {
		return false, err
	}

	if _, err := tx.Exec(`
INSERT INTO src_announcements (source_id, ext_id, title, url, excerpt, rule_hit, category)
VALUES ($1,$2,$3,$4,$5,$6,$7)
ON CONFLICT (source_id, ext_id) DO UPDATE SET
    title        = EXCLUDED.title,
    url          = EXCLUDED.url,
    excerpt      = EXCLUDED.excerpt,
    rule_hit     = EXCLUDED.rule_hit,
    last_seen_at = now()`,
		sourceID, extID, title, url, excerpt, ruleHit, category,
	); err != nil {
		return false, err
	}
	return !exists, tx.Commit()
}

// ListSrcAnnouncements 取某平台的公告，新的在前。
func (d *DB) ListSrcAnnouncements(sourceID int64, limit int) ([]SrcAnnouncement, error) {
	return d.listSrcAnnouncementsWhere(sourceID, "", limit)
}

// ListSrcAnnouncementsByCategory 按栏目取：category 为空等价于 ListSrcAnnouncements。
func (d *DB) ListSrcAnnouncementsByCategory(sourceID int64, category string, limit int) ([]SrcAnnouncement, error) {
	return d.listSrcAnnouncementsWhere(sourceID, category, limit)
}

func (d *DB) listSrcAnnouncementsWhere(sourceID int64, category string, limit int) ([]SrcAnnouncement, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	query := `SELECT id, source_id, ext_id, title, url, excerpt, rule_hit, category, first_seen_at, last_seen_at
FROM src_announcements
WHERE source_id = $1`
	args := []any{sourceID}
	if category != "" {
		query += ` AND category = $2`
		args = append(args, category)
	}
	query += ` ORDER BY first_seen_at DESC, id DESC LIMIT ` + strconv.Itoa(limit)
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SrcAnnouncement, 0, limit)
	for rows.Next() {
		var a SrcAnnouncement
		if err := rows.Scan(&a.ID, &a.SourceID, &a.ExtID, &a.Title, &a.URL, &a.Excerpt,
			&a.RuleHit, &a.Category, &a.FirstSeenAt, &a.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountNewSrcAnnouncements 数"最近 since 内首次见到"的公告条数，用于红点。
func (d *DB) CountNewSrcAnnouncements(sourceID int64, since time.Time) (int64, error) {
	var n int64
	err := d.QueryRow(
		`SELECT COUNT(*) FROM src_announcements WHERE source_id=$1 AND first_seen_at >= $2`,
		sourceID, since,
	).Scan(&n)
	return n, err
}
