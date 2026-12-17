package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// FindingPatchDraft 是一条 finding 的补丁草案元数据（P1-M3）。
// diff 正文落盘在 <task>/patches/<finding_id>.diff；这里只存路径与哈希，
// 保证「可重放、可审阅」，且 patch 与 finding 一一对应。
type FindingPatchDraft struct {
	FindingID    int64
	TaskID       int64
	File         string
	Line         int
	RuleID       string
	CWE          string
	Fingerprint  string
	Remediation  string
	Summary      string
	DiffPath     string
	DiffSHA256   string
	Applicable   bool
	VerifyResult string // '' 未验证 | fixed | inconclusive
	VerifyNote   string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

var ErrPatchNotFound = errors.New("补丁草案不存在")

// SavePatchDraft 写入/更新一条补丁草案。finding_id 是主键，天然一一对应；
// 重复生成同一 finding 的草案会覆盖元数据，但已验证结论不被清空（避免把
// fixed 结果因一次重新生成而抹掉）。
func (d *DB) SavePatchDraft(ctx context.Context, in FindingPatchDraft) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO finding_patch_drafts(
  finding_id, task_id, file, line, rule_id, cwe, fingerprint, remediation, summary,
  diff_path, diff_sha256, applicable, verify_result, verify_note, updated_at)
VALUES($1,NULLIF($2,0),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now())
ON CONFLICT(finding_id) DO UPDATE SET
  task_id      = EXCLUDED.task_id,
  file         = EXCLUDED.file,
  line         = EXCLUDED.line,
  rule_id      = EXCLUDED.rule_id,
  cwe          = EXCLUDED.cwe,
  fingerprint  = EXCLUDED.fingerprint,
  remediation  = EXCLUDED.remediation,
  summary      = EXCLUDED.summary,
  diff_path    = EXCLUDED.diff_path,
  diff_sha256  = EXCLUDED.diff_sha256,
  applicable   = EXCLUDED.applicable,
  -- 已验证结论保留：重新生成草案只换 diff，不抹掉工件派生出的验证历史。
  verify_result = CASE WHEN finding_patch_drafts.verify_result <> ''
                       THEN finding_patch_drafts.verify_result ELSE EXCLUDED.verify_result END,
  verify_note   = CASE WHEN finding_patch_drafts.verify_result <> ''
                       THEN finding_patch_drafts.verify_note ELSE EXCLUDED.verify_note END,
  updated_at   = now()`,
		in.FindingID, in.TaskID, in.File, in.Line, in.RuleID, in.CWE, in.Fingerprint,
		in.Remediation, in.Summary, in.DiffPath, in.DiffSHA256, in.Applicable,
		in.VerifyResult, in.VerifyNote)
	return err
}

// GetPatchDraft 读取一条 finding 的补丁草案。
func (d *DB) GetPatchDraft(ctx context.Context, findingID int64) (*FindingPatchDraft, error) {
	p := &FindingPatchDraft{}
	err := d.QueryRowContext(ctx, `
SELECT finding_id, COALESCE(task_id,0), file, line, rule_id, cwe, fingerprint,
       remediation, summary, diff_path, diff_sha256, applicable,
       verify_result, verify_note, created_at, updated_at
FROM finding_patch_drafts WHERE finding_id=$1`, findingID).Scan(
		&p.FindingID, &p.TaskID, &p.File, &p.Line, &p.RuleID, &p.CWE, &p.Fingerprint,
		&p.Remediation, &p.Summary, &p.DiffPath, &p.DiffSHA256, &p.Applicable,
		&p.VerifyResult, &p.VerifyNote, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPatchNotFound
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// PatchVerifyVerdict 返回一条 finding 的补丁验证结论（工件派生）。
// 无草案 / 无结论 / 读失败都返回空串——调用方把空串当"无此信号"处理。
// 它经 AssetStore 转发，供持有 store 的 agent 判继承洞是否已修复。
func (s *AssetStore) PatchVerifyVerdict(findingID int64) string {
	if s == nil || s.db == nil || findingID <= 0 {
		return ""
	}
	p, err := s.db.GetPatchDraft(context.Background(), findingID)
	if err != nil || p == nil {
		return ""
	}
	return p.VerifyResult
}

// SetPatchVerifyResult 写回补丁验证结论（工件派生，零 LLM 判定）。
// 只允许 fixed / inconclusive；相同结论重复写为幂等成功。
func (d *DB) SetPatchVerifyResult(ctx context.Context, findingID int64, verdict, note string) error {
	if verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("补丁验证结论只接受 fixed 或 inconclusive")
	}
	res, err := d.ExecContext(ctx, `
UPDATE finding_patch_drafts SET verify_result=$2, verify_note=$3, updated_at=now()
WHERE finding_id=$1 AND (verify_result='' OR verify_result=$2)`, findingID, verdict, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("补丁草案不存在，或已有不同验证结论（不可覆盖）")
	}
	return nil
}
