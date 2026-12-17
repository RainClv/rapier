package db

import (
	"context"
	"errors"
)

// ErrTrafficShotNotFound is returned when a finding has no saved screenshot for
// the requested binding.
var ErrTrafficShotNotFound = errors.New("流量证据截图不存在")

// PutTrafficShot upserts the front-end-captured PNG for a traffic binding. The
// binding is validated to belong to findingID so a caller can't attach a shot
// to another finding's traffic. Returns the stored shot id.
func (d *DB) PutTrafficShot(ctx context.Context, findingID, bindingID int64, png []byte, width, height int) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `
		INSERT INTO finding_traffic_shots (binding_id, png, width, height)
		SELECT b.id, $3, $4, $5
		FROM finding_traffic_bindings b
		WHERE b.id = $2 AND b.finding_id = $1
		ON CONFLICT (binding_id)
		DO UPDATE SET png = EXCLUDED.png, width = EXCLUDED.width,
		              height = EXCLUDED.height, captured_at = now()
		RETURNING id`,
		findingID, bindingID, png, width, height,
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// DeleteTrafficShot removes the saved screenshot for one traffic binding. The
// binding must belong to findingID so a caller can't delete another finding's
// shot. A missing row is not an error (idempotent).
func (d *DB) DeleteTrafficShot(ctx context.Context, findingID, bindingID int64) error {
	_, err := d.ExecContext(ctx, `
		DELETE FROM finding_traffic_shots
		WHERE binding_id = $1
		  AND binding_id IN (
		      SELECT b.id FROM finding_traffic_bindings b WHERE b.finding_id = $2
		  )`, bindingID, findingID)
	return err
}

// StoredTrafficShot is a saved screenshot row plus its binding id.
type StoredTrafficShot struct {
	BindingID int64
	PNG       []byte
	Width     int
	Height    int
}

// ListTrafficShots returns every saved screenshot for a finding, keyed by
// binding id. Used by the docx export to prefer real UI screenshots over the
// server-side vector rendering.
func (d *DB) ListTrafficShots(ctx context.Context, findingID int64) (map[int64]StoredTrafficShot, error) {
	rows, err := d.QueryContext(ctx, `
		SELECT s.binding_id, s.png, s.width, s.height
		FROM finding_traffic_shots s
		WHERE s.binding_id IN (
			SELECT b.id FROM finding_traffic_bindings b WHERE b.finding_id = $1
		)`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]StoredTrafficShot)
	for rows.Next() {
		var s StoredTrafficShot
		if err := rows.Scan(&s.BindingID, &s.PNG, &s.Width, &s.Height); err != nil {
			return nil, err
		}
		out[s.BindingID] = s
	}
	return out, rows.Err()
}
