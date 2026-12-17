package agent

// P19-9：把同源交叉矩阵压成每轮态势字段。
//
// 只给有数据的格子与 top 行：全量 43 列 × 全资产类型每轮重发是纯浪费，
// 静态列头由 catalog.phases 提供，这里只带列数和命中格。

import (
	"sort"

	"github.com/RainClv/rapier/pkg/db"
)

const (
	coverageMatrixMaxRows  = 8
	coverageMatrixMaxCells = 6
)

// coverageMatrixBlock 按 facts+findings 降序取每行 top 格，输出稳定可读的精简视图。
func coverageMatrixBlock(m *db.CoverageMatrix) map[string]any {
	if m == nil || len(m.Rows) == 0 {
		return nil
	}
	rows := make([]map[string]any, 0, coverageMatrixMaxRows)
	for _, r := range m.Rows {
		if r.Total == 0 && r.Tested == 0 && len(r.Cells) == 0 {
			continue
		}
		cells := append([]db.CoverageMatrixCell(nil), r.Cells...)
		sort.SliceStable(cells, func(i, j int) bool {
			wi := cells[i].Facts + cells[i].Findings
			w := cells[j].Facts + cells[j].Findings
			if wi != w {
				return wi > w
			}
			return cells[i].Phase < cells[j].Phase
		})
		if len(cells) > coverageMatrixMaxCells {
			cells = cells[:coverageMatrixMaxCells]
		}
		outCells := make([]map[string]any, 0, len(cells))
		for _, c := range cells {
			cell := map[string]any{
				"phase": c.Phase, "assets": c.Assets,
				"facts": c.Facts, "findings": c.Findings,
			}
			if len(c.VulnClasses) > 0 {
				cell["vulnclasses"] = c.VulnClasses
			}
			outCells = append(outCells, cell)
		}
		rows = append(rows, map[string]any{
			"asset_type": r.AssetType, "total": r.Total,
			"tested": r.Tested, "cells": outCells,
		})
		if len(rows) >= coverageMatrixMaxRows {
			break
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return map[string]any{
		"phase_columns": len(m.Phases),
		"rows":          rows,
		"unphased":      m.Unphased,
		"note":          m.Note,
	}
}
