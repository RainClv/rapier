package db

import (
	"context"
	"database/sql"
	"strings"
)

// ReproductionStep is one ordered step of a finding's exploit/reproduction
// chain (P8-1). Unlike the free-form findings.report, these are captured at
// exploit time and can be joined back to a recorded traffic packet.
//
// Report format (RAW): Request/Response carry the full, replayable raw HTTP
// messages (request line + headers + body; status line + headers + body), not a
// prose summary. There is deliberately no "expected result" — only the observed,
// real packet is kept. Each step's recorded traffic (traffic_id) supplies the
// screenshot placed directly under that step.
type ReproductionStep struct {
	ID        int64  `json:"id,string"`
	FindingID int64  `json:"finding_id,string"`
	StepIndex int    `json:"step_index"`
	Request   string `json:"request"`              // RAW 原始请求报文：请求行+头+body，可直接重放
	Response  string `json:"response"`             // RAW 原始响应报文：状态行+头+body
	TrafficID string `json:"traffic_id,omitempty"` // 源流量 ID，报告按它把该步截图插到步骤下方
	CreatedAt string `json:"created_at,omitempty"`
}

// NormalizeReproductionSteps trims whitespace and drops steps with no content
// at all, then renumbers them 1..N so the stored step_index is always dense.
// A step is meaningful if it has any of request/response/traffic_id.
func NormalizeReproductionSteps(steps []ReproductionStep) []ReproductionStep {
	out := make([]ReproductionStep, 0, len(steps))
	for _, s := range steps {
		s.Request = strings.TrimSpace(s.Request)
		s.Response = strings.TrimSpace(s.Response)
		s.TrafficID = strings.TrimSpace(s.TrafficID)
		if s.Request == "" && s.Response == "" && s.TrafficID == "" {
			continue
		}
		out = append(out, s)
	}
	for i := range out {
		out[i].StepIndex = i + 1
	}
	return out
}

// AddReproductionStepsTx inserts the steps for a finding inside the finding's
// own evidence transaction, so a finding and its reproduction chain land atomically.
// Called only from RecordFindingTx; steps are already normalized.
// The legacy `expected` and `why` columns are not written; they are kept in the
// schema only so existing databases upgrade cleanly.
func AddReproductionStepsTx(tx *sql.Tx, findingID int64, steps []ReproductionStep) error {
	for _, s := range steps {
		if _, err := tx.Exec(`INSERT INTO finding_reproduction_steps(finding_id,step_index,request,response,traffic_id)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,step_index) DO UPDATE
SET request=EXCLUDED.request, response=EXCLUDED.response, traffic_id=EXCLUDED.traffic_id`,
			findingID, s.StepIndex, s.Request, s.Response, s.TrafficID); err != nil {
			return err
		}
	}
	return nil
}

// ListReproductionSteps returns a finding's steps in display order.
func (d *DB) ListReproductionSteps(findingID int64) ([]ReproductionStep, error) {
	return listReproductionSteps(d.DB, findingID)
}

// ListReproductionStepsTx is the tx-scoped variant used by the export staging
// transaction, so steps and traffic bindings are read from one consistent snapshot.
func ListReproductionStepsTx(tx *sql.Tx, findingID int64) ([]ReproductionStep, error) {
	return listReproductionSteps(tx, findingID)
}

type stepScanner interface {
	Query(string, ...any) (*sql.Rows, error)
}

func listReproductionSteps(q stepScanner, findingID int64) ([]ReproductionStep, error) {
	rows, err := q.Query(`SELECT id,finding_id,step_index,request,response,traffic_id,created_at
FROM finding_reproduction_steps WHERE finding_id=$1 ORDER BY step_index,id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReproductionStep
	for rows.Next() {
		var s ReproductionStep
		if err := rows.Scan(&s.ID, &s.FindingID, &s.StepIndex, &s.Request, &s.Response, &s.TrafficID, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ReplaceReproductionSteps overwrites a finding's whole reproduction chain in
// one transaction (used by the edit endpoint). Empty input clears the chain.
func (d *DB) ReplaceReproductionSteps(ctx context.Context, findingID int64, steps []ReproductionStep) error {
	steps = NormalizeReproductionSteps(steps)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM finding_reproduction_steps WHERE finding_id=$1`, findingID); err != nil {
		return err
	}
	if err := AddReproductionStepsTx(tx, findingID, steps); err != nil {
		return err
	}
	return tx.Commit()
}
