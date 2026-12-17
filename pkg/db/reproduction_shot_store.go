package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ErrReproductionShotNotFound is returned when a reproduction step has no saved
// screenshot.
var ErrReproductionShotNotFound = errors.New("复现步骤截图不存在")

// ReproductionShot is a screenshot attached to one reproduction step. Step-level
// (not binding-level) because a step may carry no recorded traffic at all — TCP
// commands, console output — and still needs a picture in the report.
type ReproductionShot struct {
	StepIndex  int
	RequestSHA string // 填充时的步骤请求指纹，用来判断步骤改写后截图是否过期
	PNG        []byte
	Width      int
	Height     int
	CapturedAt time.Time
}

// ReproductionStepSHA fingerprints a step's RAW request in its normalized form,
// so whitespace-only edits do not flip a screenshot to "stale". Both the write
// path and the staleness check must use this same function.
func ReproductionStepSHA(request string) string {
	sum := sha256.Sum256([]byte(normalizeStepText(request)))
	return hex.EncodeToString(sum[:])
}

func normalizeStepText(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}

// PutReproductionShot upserts the screenshot for one step. The step must exist on
// the finding: the INSERT...SELECT is a no-op otherwise, which surfaces as
// ErrReproductionShotNotFound instead of silently storing an orphan image.
func (d *DB) PutReproductionShot(ctx context.Context, findingID int64, stepIndex int, requestSHA string, png []byte, width, height int) error {
	res, err := d.ExecContext(ctx, `
		INSERT INTO finding_reproduction_shots(finding_id, step_index, request_sha, png, width, height)
		SELECT f.id, s.step_index, $3, $4, $5, $6
		FROM finding_reproduction_steps s
		JOIN findings f ON f.id = s.finding_id
		WHERE s.finding_id = $1 AND s.step_index = $2
		ON CONFLICT (finding_id, step_index)
		DO UPDATE SET request_sha = EXCLUDED.request_sha, png = EXCLUDED.png,
		              width = EXCLUDED.width, height = EXCLUDED.height,
		              captured_at = now()`,
		findingID, stepIndex, requestSHA, png, width, height,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrReproductionShotNotFound
	}
	return nil
}

// GetReproductionShot returns one step's screenshot for HTTP serving.
func (d *DB) GetReproductionShot(ctx context.Context, findingID int64, stepIndex int) (*ReproductionShot, error) {
	var s ReproductionShot
	err := d.QueryRowContext(ctx, `
		SELECT step_index, request_sha, png, width, height, captured_at
		FROM finding_reproduction_shots
		WHERE finding_id = $1 AND step_index = $2`,
		findingID, stepIndex,
	).Scan(&s.StepIndex, &s.RequestSHA, &s.PNG, &s.Width, &s.Height, &s.CapturedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrReproductionShotNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ListReproductionShots returns every step screenshot of a finding keyed by step
// index. Used by the detail page (to render slots) and by the docx export.
func (d *DB) ListReproductionShots(ctx context.Context, findingID int64) (map[int]ReproductionShot, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT step_index, request_sha, png, width, height, captured_at
		FROM finding_reproduction_shots
		WHERE finding_id = $1
		ORDER BY step_index`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int]ReproductionShot)
	for rows.Next() {
		var s ReproductionShot
		if err := rows.Scan(&s.StepIndex, &s.RequestSHA, &s.PNG, &s.Width, &s.Height, &s.CapturedAt); err != nil {
			return nil, err
		}
		out[s.StepIndex] = s
	}
	return out, rows.Err()
}

// DeleteReproductionShot removes one step's screenshot. A missing row is not an
// error: the caller only wants the slot empty afterwards.
func (d *DB) DeleteReproductionShot(ctx context.Context, findingID int64, stepIndex int) error {
	_, err := d.ExecContext(ctx,
		`DELETE FROM finding_reproduction_shots WHERE finding_id = $1 AND step_index = $2`,
		findingID, stepIndex)
	return err
}
