package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// 审批规则成长性 —— 候选规则表。
//
// 模型兜底每次对「规则没覆盖到」的调用做裁决。同类形态反复出现时，它本来
// 可以长成一条确定性规则：命中即放行，不再调模型。本表记录这些候选形态的
// 观察计数与状态机：
//
//	observing ──样本>=阈值且全部allow且可机械证明──▶ promoted（自动提升）
//	observing ──样本>=阈值但不可机械证明────────▶ pending_review（等人工确认）
//	observing ──出现ask/deny──────────────────▶ rejected（形态不可信，冻结）
//	promoted  ──人工否决同类规则──────────────▶ demoted（回炉观察）
//
// 状态迁移只由 recordGrowthObservation / PromoteGrowthCandidate 等函数驱动，
// 每次迁移都写 governance 事件，可追溯。

const growthCandidateSchema = `
CREATE TABLE IF NOT EXISTS intercept_growth_candidates (
    shape_key    TEXT PRIMARY KEY,
    shape_name   TEXT NOT NULL,
    pattern      TEXT NOT NULL,
    action       TEXT NOT NULL DEFAULT 'allow',
    message      TEXT NOT NULL DEFAULT '',
    auto_promotable BOOLEAN NOT NULL DEFAULT false,
    status       TEXT NOT NULL DEFAULT 'observing',
    samples      INTEGER NOT NULL DEFAULT 0,
    allows       INTEGER NOT NULL DEFAULT 0,
    asks         INTEGER NOT NULL DEFAULT 0,
    denies       INTEGER NOT NULL DEFAULT 0,
    samples_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    rule_id      BIGINT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
`

// EnsureGrowthCandidateTable creates intercept_growth_candidates if absent.
func (d *DB) EnsureGrowthCandidateTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(growthCandidateSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// GrowthCandidate is one row of intercept_growth_candidates.
type GrowthCandidate struct {
	ShapeKey       string    `json:"shape_key"`
	ShapeName      string    `json:"shape_name"`
	Pattern        string    `json:"pattern"`
	Action         string    `json:"action"`
	Message        string    `json:"message"`
	AutoPromotable bool      `json:"auto_promotable"`
	Status         string    `json:"status"`
	Samples        int       `json:"samples"`
	Allows         int       `json:"allows"`
	Asks           int       `json:"asks"`
	Denies         int       `json:"denies"`
	SamplesJSON    []string  `json:"samples_json"`
	RuleID         *int64    `json:"rule_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

const growthCandidateCols = `shape_key, shape_name, pattern, action, message, auto_promotable, status, samples, allows, asks, denies, samples_json, rule_id, created_at, updated_at`

func scanGrowthCandidate(row interface{ Scan(...any) error }) (GrowthCandidate, error) {
	var c GrowthCandidate
	var raw []byte
	err := row.Scan(&c.ShapeKey, &c.ShapeName, &c.Pattern, &c.Action, &c.Message,
		&c.AutoPromotable, &c.Status, &c.Samples, &c.Allows, &c.Asks, &c.Denies, &raw, &c.RuleID, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	_ = json.Unmarshal(raw, &c.SamplesJSON)
	if c.SamplesJSON == nil {
		c.SamplesJSON = []string{}
	}
	// 只保留最近 12 条样例，避免 JSONB 无限增长（写入侧不截断，读取侧统一裁剪）。
	if len(c.SamplesJSON) > 12 {
		c.SamplesJSON = c.SamplesJSON[len(c.SamplesJSON)-12:]
	}
	return c, nil
}

// ListGrowthCandidates returns all candidates, newest activity first.
func (d *DB) ListGrowthCandidates() ([]GrowthCandidate, error) {
	rows, err := d.Query(`SELECT ` + growthCandidateCols + ` FROM intercept_growth_candidates ORDER BY updated_at DESC, shape_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GrowthCandidate{}
	for rows.Next() {
		c, err := scanGrowthCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetGrowthCandidate returns one candidate by shape key (nil when absent).
func (d *DB) GetGrowthCandidate(shapeKey string) (*GrowthCandidate, error) {
	c, err := scanGrowthCandidate(d.QueryRow(`SELECT `+growthCandidateCols+` FROM intercept_growth_candidates WHERE shape_key=$1`, shapeKey))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// GrowthObservation is the input for recording one model verdict against a shape.
type GrowthObservation struct {
	ShapeKey       string
	ShapeName      string
	Pattern        string
	Action         string
	Message        string
	AutoPromotable bool
	Verdict        string // allow | ask | deny
	Sample         string
}

// RecordGrowthObservation folds one model verdict into the candidate row.
// It returns the updated candidate (nil when the shape was already rejected or
// promoted — no further observation is needed).
func (d *DB) RecordGrowthObservation(ctx context.Context, obs GrowthObservation) (*GrowthCandidate, error) {
	// 候选行存在且已终态（rejected/promoted/demoted）时只做计数，不改状态。
	// 用 UPSERT 保证并发下只有一行。
	row := d.QueryRow(`
INSERT INTO intercept_growth_candidates(shape_key, shape_name, pattern, action, message, auto_promotable, status, samples, allows, asks, denies, samples_json)
VALUES ($1,$2,$3,$4,$5,$6,'observing',1,
        CASE WHEN $7='allow' THEN 1 ELSE 0 END,
        CASE WHEN $7='ask' THEN 1 ELSE 0 END,
        CASE WHEN $7='deny' THEN 1 ELSE 0 END,
        $8::jsonb)
ON CONFLICT (shape_key) DO UPDATE SET
    samples = intercept_growth_candidates.samples + 1,
    allows  = intercept_growth_candidates.allows + CASE WHEN $7='allow' THEN 1 ELSE 0 END,
    asks    = intercept_growth_candidates.asks + CASE WHEN $7='ask' THEN 1 ELSE 0 END,
    denies  = intercept_growth_candidates.denies + CASE WHEN $7='deny' THEN 1 ELSE 0 END,
    samples_json = (intercept_growth_candidates.samples_json || $8::jsonb),
    updated_at = now()
RETURNING `+growthCandidateCols,
		obs.ShapeKey, obs.ShapeName, obs.Pattern, obs.Action, obs.Message, obs.AutoPromotable,
		obs.Verdict, jsonStringArray([]string{obs.Sample}))
	c, err := scanGrowthCandidate(row)
	if err != nil {
		return nil, err
	}
	// 任何一次 ask/deny 都让形态失去「恒 allow」资格：直接冻结为 rejected。
	if (obs.Verdict == "ask" || obs.Verdict == "deny") && c.Status == "observing" {
		if _, err := d.Exec(`UPDATE intercept_growth_candidates SET status='rejected', updated_at=now() WHERE shape_key=$1`, obs.ShapeKey); err != nil {
			return nil, err
		}
		c.Status = "rejected"
	}
	return &c, nil
}

// MarkGrowthPromoted links a candidate to the rule created for it.
func (d *DB) MarkGrowthPromoted(shapeKey string, ruleID int64) error {
	_, err := d.Exec(`UPDATE intercept_growth_candidates SET status='promoted', rule_id=$2, updated_at=now() WHERE shape_key=$1`, shapeKey, ruleID)
	return err
}

// MarkGrowthPendingReview moves a candidate to pending_review (needs human OK).
func (d *DB) MarkGrowthPendingReview(shapeKey string) error {
	_, err := d.Exec(`UPDATE intercept_growth_candidates SET status='pending_review', updated_at=now() WHERE shape_key=$1 AND status='observing'`, shapeKey)
	return err
}

// SetGrowthCandidateStatus forces a status transition (human actions: reject / reset / demote).
func (d *DB) SetGrowthCandidateStatus(shapeKey, status string) error {
	_, err := d.Exec(`UPDATE intercept_growth_candidates SET status=$2, updated_at=now() WHERE shape_key=$1`, shapeKey, status)
	return err
}

// jsonStringArray marshals a []string to a JSON array literal for ::jsonb casts.
func jsonStringArray(v []string) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// GrowthSummary is the top-line answer to "how much is left for the model".
type GrowthSummary struct {
	ModelVerdicts   int `json:"model_verdicts"`   // window total model verdicts
	RuleVerdicts    int `json:"rule_verdicts"`    // window total rule verdicts
	GrowthHits      int `json:"growth_hits"`      // window hits by [成长] rules
	FastPathHits    int `json:"fastpath_hits"`    // window read-only fastpath hits
	ModelSharePct   int `json:"model_share_pct"`  // model / (model+rule)
	GrowthSharePct  int `json:"growth_share_pct"` // growth rules / rule
	PromotedRules   int `json:"promoted_rules"`   // [成长] rules currently enabled
	Candidates      int `json:"candidates"`       // candidate rows
	ModelCallsSaved int `json:"model_calls_saved"`
}

// GrowthSummaryFor computes the growth dashboard numbers over the last days.
func (d *DB) GrowthSummaryFor(days int) (GrowthSummary, error) {
	var s GrowthSummary
	if days <= 0 {
		days = 7
	}
	err := d.QueryRow(`
SELECT
  COUNT(*) FILTER (WHERE decision_source='model'),
  COUNT(*) FILTER (WHERE decision_source='rule'),
  COUNT(*) FILTER (WHERE decision_source='rule' AND reason LIKE '[成长放行]%'),
  COUNT(*) FILTER (WHERE reason LIKE '[只读放行]%')
FROM intercept_pending
WHERE created_at >= now() - ($1 * interval '1 day')`, days).
		Scan(&s.ModelVerdicts, &s.RuleVerdicts, &s.GrowthHits, &s.FastPathHits)
	if err != nil {
		return s, err
	}
	total := s.ModelVerdicts + s.RuleVerdicts
	if total > 0 {
		s.ModelSharePct = s.ModelVerdicts * 100 / total
	}
	if s.RuleVerdicts > 0 {
		s.GrowthSharePct = s.GrowthHits * 100 / s.RuleVerdicts
	}
	_ = d.QueryRow(`SELECT COUNT(*) FROM intercept_rules WHERE enabled AND name LIKE '[成长%'`).Scan(&s.PromotedRules)
	_ = d.QueryRow(`SELECT COUNT(*) FROM intercept_growth_candidates`).Scan(&s.Candidates)
	s.ModelCallsSaved = s.GrowthHits
	return s, nil
}

// fmtGrowthPct is a tiny helper for logs.
func fmtGrowthPct(n, d int) string {
	if d <= 0 {
		return "—"
	}
	return fmt.Sprintf("%d%%", n*100/d)
}

// DemoteGrowthByPending 在人工否决一条「[成长] 规则」触发的审批时调用：
// 关闭该规则并把对应候选打回 demoted，等下一轮重新观察。返回被降级的
// 规则 id 与名称；不是成长规则触发的审批时返回 (0, "", nil)。
//
// 语义：成长规则只长 allow。如果它某次给出的放行被人否决，说明形态判据
// 过宽——先关掉，避免继续放行同类调用。
func (d *DB) DemoteGrowthByPending(pendingID int64) (int64, string, error) {
	var ruleID *int64
	var name string
	err := d.QueryRow(`SELECT ip.rule_id, COALESCE(r.name,'') FROM intercept_pending ip
		LEFT JOIN intercept_rules r ON r.id = ip.rule_id WHERE ip.id=$1`, pendingID).Scan(&ruleID, &name)
	if err == sql.ErrNoRows || ruleID == nil {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	if len(name) < len("[成长") || name[:len("[成长")] != "[成长" {
		return 0, "", nil
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false, updated_at=now() WHERE id=$1`, *ruleID); err != nil {
		return 0, "", err
	}
	_, _ = d.Exec(`UPDATE intercept_growth_candidates SET status='demoted', updated_at=now() WHERE rule_id=$1`, *ruleID)
	return *ruleID, name, nil
}

// GrowthDefinition 是宿主传入的最新形态定义（避免 db 包反向依赖 intercept 包）。
type GrowthDefinition struct {
	Key, Name, Pattern, Message string
}

// SyncGrowthDefinitions 把代码里最新的正则/名称/消息同步到已落库的候选与成长规则。
// 已提升的规则按候选的 rule_id 精确匹配（不靠名字猜），只动 status='promoted' 且
// 带 rule_id 的行，绝不碰用户自建规则。
func (d *DB) SyncGrowthDefinitions(defs []GrowthDefinition) (int, int) {
	var candN int
	for _, def := range defs {
		res, err := d.Exec(`UPDATE intercept_growth_candidates
			SET pattern=$2, shape_name=$3, message=$4, updated_at=now()
			WHERE shape_key=$1 AND (pattern IS DISTINCT FROM $2 OR shape_name IS DISTINCT FROM $3 OR message IS DISTINCT FROM $4)`,
			def.Key, def.Pattern, def.Name, def.Message)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				candN++
			}
		}
	}
	res, err := d.Exec(`
UPDATE intercept_rules r
   SET pattern = c.pattern, name = c.shape_name, message = c.message
  FROM intercept_growth_candidates c
 WHERE r.id = c.rule_id
   AND c.status = 'promoted'
   AND (r.pattern IS DISTINCT FROM c.pattern OR r.name IS DISTINCT FROM c.shape_name OR r.message IS DISTINCT FROM c.message)`)
	ruleN := 0
	if err == nil {
		n, _ := res.RowsAffected()
		ruleN = int(n)
	}
	return candN, ruleN
}
