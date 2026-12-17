package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// 模型定价表：把 token 账本换算成钱，是「按金额早停」唯一缺的一块。
//
// 刻意不预置任何单价。单价随供应商调价、代理商折扣、缓存档位而变，写死一份
// "看起来对"的默认表，会让预算在半年后静默失真——而预算的价值恰恰在于"它能
// 停住"，一个错的预算比没有预算更坏。所以表空 = 不计价 = 按金额早停自动关闭，
// 由运营在自己环境里填真实价格（见 docs 里的说明与接口）。
//
// pattern 是模型名的**小写子串**匹配（`claude-sonnet` 命中
// `claude-sonnet-4-5-20250929`）。同一模型可能被多条 pattern 命中，取 sort 最小
// 的那条；sort 相同时取 pattern 更长的（更具体的优先）。
const modelPriceSchema = `
CREATE TABLE IF NOT EXISTS model_prices (
    id                       BIGSERIAL PRIMARY KEY,
    pattern                  TEXT NOT NULL UNIQUE,
    note                     TEXT NOT NULL DEFAULT '',
    input_usd_per_mtok       DOUBLE PRECISION NOT NULL DEFAULT 0,
    output_usd_per_mtok      DOUBLE PRECISION NOT NULL DEFAULT 0,
    cache_read_usd_per_mtok  DOUBLE PRECISION NOT NULL DEFAULT 0,
    cache_write_usd_per_mtok DOUBLE PRECISION NOT NULL DEFAULT 0,
    enabled                  BOOLEAN NOT NULL DEFAULT true,
    sort                     INTEGER NOT NULL DEFAULT 0,
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_model_prices_enabled ON model_prices(enabled, sort);
`

// ModelPrice is one row of the pricing table. Prices are USD per 1M tokens —
// the unit every provider's price sheet uses, so operators can copy numbers in
// without rescaling.
type ModelPrice struct {
	ID            int64   `json:"id"`
	Pattern       string  `json:"pattern"`
	Note          string  `json:"note"`
	InputUSD      float64 `json:"input_usd_per_mtok"`
	OutputUSD     float64 `json:"output_usd_per_mtok"`
	CacheReadUSD  float64 `json:"cache_read_usd_per_mtok"`
	CacheWriteUSD float64 `json:"cache_write_usd_per_mtok"`
	Enabled       bool    `json:"enabled"`
	Sort          int     `json:"sort"`
}

// EnsureModelPriceTable creates the pricing table. Called from the schema
// bootstrap path so a fresh install gets it without a migration step.
func (d *DB) EnsureModelPriceTable() error {
	tx, err := d.migrationPool().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(modelPriceSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// ListModelPrices returns every price row, disabled ones included — the config
// page needs to show what is switched off.
func (d *DB) ListModelPrices() ([]ModelPrice, error) {
	rows, err := d.Query(`
SELECT id, pattern, note, input_usd_per_mtok, output_usd_per_mtok,
       cache_read_usd_per_mtok, cache_write_usd_per_mtok, enabled, sort
FROM model_prices
ORDER BY sort, pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelPrice{}
	for rows.Next() {
		var p ModelPrice
		if err := rows.Scan(&p.ID, &p.Pattern, &p.Note, &p.InputUSD, &p.OutputUSD,
			&p.CacheReadUSD, &p.CacheWriteUSD, &p.Enabled, &p.Sort); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertModelPrice creates or replaces the row for pattern. Pattern is
// normalised to lower-case so matching is case-insensitive by construction.
func (d *DB) UpsertModelPrice(p ModelPrice) (int64, error) {
	pattern := strings.ToLower(strings.TrimSpace(p.Pattern))
	if pattern == "" {
		return 0, errors.New("pattern 不能为空")
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO model_prices(pattern, note, input_usd_per_mtok, output_usd_per_mtok,
                         cache_read_usd_per_mtok, cache_write_usd_per_mtok, enabled, sort)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (pattern) DO UPDATE SET
    note=EXCLUDED.note,
    input_usd_per_mtok=EXCLUDED.input_usd_per_mtok,
    output_usd_per_mtok=EXCLUDED.output_usd_per_mtok,
    cache_read_usd_per_mtok=EXCLUDED.cache_read_usd_per_mtok,
    cache_write_usd_per_mtok=EXCLUDED.cache_write_usd_per_mtok,
    enabled=EXCLUDED.enabled,
    sort=EXCLUDED.sort,
    updated_at=now()
RETURNING id`, pattern, p.Note, p.InputUSD, p.OutputUSD, p.CacheReadUSD, p.CacheWriteUSD, p.Enabled, p.Sort).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// DeleteModelPrice removes one row by id.
func (d *DB) DeleteModelPrice(id int64) error {
	res, err := d.Exec(`DELETE FROM model_prices WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// PriceTable is an in-memory snapshot of model_prices for one run. Pricing is
// looked up on every LLM call, so it must not hit the DB per call; the snapshot
// is rebuilt when a run starts (and when the config page saves).
type PriceTable struct {
	rows []ModelPrice // enabled only, in match-priority order
}

// NewPriceTable builds a snapshot from rows (any order).
func NewPriceTable(rows []ModelPrice) *PriceTable {
	kept := make([]ModelPrice, 0, len(rows))
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		r.Pattern = strings.ToLower(strings.TrimSpace(r.Pattern))
		if r.Pattern == "" {
			continue
		}
		kept = append(kept, r)
	}
	// 优先级：sort 小的先；sort 相同则更长的 pattern 先（更具体）。
	for i := 1; i < len(kept); i++ {
		for j := i; j > 0 && lessPrice(kept[j], kept[j-1]); j-- {
			kept[j], kept[j-1] = kept[j-1], kept[j]
		}
	}
	return &PriceTable{rows: kept}
}

func lessPrice(a, b ModelPrice) bool {
	if a.Sort != b.Sort {
		return a.Sort < b.Sort
	}
	return len(a.Pattern) > len(b.Pattern)
}

// Empty reports whether nothing is priced, i.e. cost cannot be estimated at all.
func (t *PriceTable) Empty() bool { return t == nil || len(t.rows) == 0 }

// Lookup returns the price row matching a model name, or ok=false when the
// model is unpriced (unknown model, or the table has no matching pattern).
func (t *PriceTable) Lookup(model string) (ModelPrice, bool) {
	if t == nil {
		return ModelPrice{}, false
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return ModelPrice{}, false
	}
	for _, r := range t.rows {
		if strings.Contains(m, r.Pattern) {
			return r, true
		}
	}
	return ModelPrice{}, false
}

// Cost returns the USD cost of one call's token counts. ok=false when the model
// is unpriced — callers must treat that as "budget unknown", never as zero, or a
// misconfigured price table would silently let a task spend without limit.
func (t *PriceTable) Cost(model string, input, output, cacheRead, cacheWrite int) (float64, bool) {
	p, ok := t.Lookup(model)
	if !ok {
		return 0, false
	}
	const perM = 1_000_000.0
	usd := float64(input)*p.InputUSD/perM +
		float64(output)*p.OutputUSD/perM +
		float64(cacheRead)*p.CacheReadUSD/perM +
		float64(cacheWrite)*p.CacheWriteUSD/perM
	return usd, true
}

// CostOfStats prices a token-aggregate slice (as returned by TokenByModel).
// unpriced counts the models that had no price row, so callers can tell the user
// "this number is a lower bound" instead of presenting a wrong figure.
func (t *PriceTable) CostOfStats(stats []ModelTokenStat) (usd float64, unpriced []string) {
	for _, s := range stats {
		c, ok := t.Cost(s.Model, s.InputTokens, s.OutputTokens, s.CacheReadTokens, s.CacheWriteTokens)
		if !ok {
			unpriced = append(unpriced, s.Model)
			continue
		}
		usd += c
	}
	return usd, unpriced
}

// ModelPriceTable loads the current pricing snapshot. Best-effort callers fall
// back to an empty table (budget disabled) on error.
func (d *DB) ModelPriceTable(ctx context.Context) (*PriceTable, error) {
	if d == nil {
		return NewPriceTable(nil), nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, pattern, note, input_usd_per_mtok, output_usd_per_mtok,
       cache_read_usd_per_mtok, cache_write_usd_per_mtok, enabled, sort
FROM model_prices WHERE enabled ORDER BY sort, pattern`)
	if err != nil {
		return nil, fmt.Errorf("读取模型定价: %w", err)
	}
	defer rows.Close()
	var out []ModelPrice
	for rows.Next() {
		var p ModelPrice
		if err := rows.Scan(&p.ID, &p.Pattern, &p.Note, &p.InputUSD, &p.OutputUSD,
			&p.CacheReadUSD, &p.CacheWriteUSD, &p.Enabled, &p.Sort); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return NewPriceTable(out), nil
}
