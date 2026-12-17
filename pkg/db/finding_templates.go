package db

import (
	"strings"
	"time"
)

// FindingTemplate 是可编辑、跨任务复用的 issue 模板（v4 P1）。
type FindingTemplate struct {
	ID          int64
	Key         string
	Title       string
	VulnClass   string
	Description string
	Impact      string
	Remediation string
	Tags        []string
	Enabled     bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// UpsertFindingTemplate 创建/更新一个模板（按 key 幂等）。
func (d *DB) UpsertFindingTemplate(t FindingTemplate) (*FindingTemplate, error) {
	var out FindingTemplate
	var tags string
	err := d.QueryRow(`
INSERT INTO finding_templates (key,title,vulnclass,description,impact,remediation,tags,enabled)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (key) DO UPDATE SET title=EXCLUDED.title, vulnclass=EXCLUDED.vulnclass,
  description=EXCLUDED.description, impact=EXCLUDED.impact, remediation=EXCLUDED.remediation,
  tags=EXCLUDED.tags, enabled=EXCLUDED.enabled, updated_at=now()
RETURNING id,key,title,vulnclass,description,impact,remediation,tags::text,enabled,created_at,updated_at`,
		t.Key, t.Title, t.VulnClass, t.Description, t.Impact, t.Remediation,
		marshalStringArray(t.Tags), t.Enabled,
	).Scan(&out.ID, &out.Key, &out.Title, &out.VulnClass, &out.Description, &out.Impact,
		&out.Remediation, &tags, &out.Enabled, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		return nil, err
	}
	out.Tags = parseTextArray(tags)
	return &out, nil
}

func (d *DB) ListFindingTemplates(enabledOnly bool) ([]FindingTemplate, error) {
	q := `SELECT id,key,title,vulnclass,description,impact,remediation,tags::text,enabled,created_at,updated_at FROM finding_templates`
	if enabledOnly {
		q += ` WHERE enabled`
	}
	q += ` ORDER BY id`
	rows, err := d.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingTemplate
	for rows.Next() {
		var t FindingTemplate
		var tags string
		if err := rows.Scan(&t.ID, &t.Key, &t.Title, &t.VulnClass, &t.Description, &t.Impact,
			&t.Remediation, &tags, &t.Enabled, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.Tags = parseTextArray(tags)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) DeleteFindingTemplate(id int64) error {
	_, err := d.Exec(`DELETE FROM finding_templates WHERE id=$1`, id)
	return err
}

// MatchFindingTemplate 按 vulnclass 子串匹配一个启用的模板（取最具体：vulnclass 最长的命中）。
// 未命中返回 nil——报告沿用原有结构化段落，不套模板（存量零变化）。
func (d *DB) MatchFindingTemplate(vulnclass string) *FindingTemplate {
	rows, err := d.ListFindingTemplates(true)
	if err != nil {
		return nil
	}
	vc := strings.ToLower(vulnclass)
	var best *FindingTemplate
	for i := range rows {
		t := &rows[i]
		if t.VulnClass != "" && vc != "" && strings.Contains(vc, strings.ToLower(t.VulnClass)) {
			if best == nil || len(t.VulnClass) > len(best.VulnClass) {
				best = t
			}
		}
	}
	return best
}
