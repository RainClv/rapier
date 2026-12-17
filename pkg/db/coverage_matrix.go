package db

// P19-9：资产 × 手法 × 漏洞的交叉矩阵。
//
// 与 P2-5 的关系：P2-5 做的是端点级三元组（端点 × 参数 × vuln-class），本矩阵是
// 它的超集——把同样的三个账本维度（contextCoverageCTE 的 scope/tested、资产的
// type、fact 的 payload.phase、finding 的 vulnclass）从端点扩到全部资产类型，
// 不新增记账点。「四处同源」的目标在这里收口：coverage / endpoints / methodology /
// probe 各自独立算过，本矩阵统一从 anchors 这一份账本取数，作为交叉核对基线。
//
// 不判断「测过算不算有效」：某格有 fact 无 phase 原样记入 unphased，不替模型猜。

import (
	"encoding/json"
)

const coverageMatrixNote = "同源交叉基线：与 endpoints(P2-5) 共用 contextCoverageCTE + exploration_anchors 账本；列为方法论 phase，行为资产类型；仅交叉核对，不替 coverage/methodology/probe 下结论；无 phase 的 fact 记入 unphased，不等于没测"

type CoverageMatrixCell struct {
	Phase       string   `json:"phase"`
	Assets      int      `json:"assets"`
	Facts       int      `json:"facts"`
	Findings    int      `json:"findings"`
	VulnClasses []string `json:"vulnclasses,omitempty"`
}

type CoverageMatrixRow struct {
	AssetType string               `json:"asset_type"`
	Total     int                  `json:"total"`
	Tested    int                  `json:"tested"`
	Cells     []CoverageMatrixCell `json:"cells"`
}

type CoverageMatrix struct {
	Phases   []string            `json:"phases"`
	Rows     []CoverageMatrixRow `json:"rows"`
	Unphased int                 `json:"unphased"`
	Note     string              `json:"note"`
}

// CoverageMatrixCross 从任务上下文的同源账本构造交叉矩阵。taskID<=0 返回空矩阵。
func (s *AssetStore) CoverageMatrixCross(taskID int64) (*CoverageMatrix, error) {
	out := &CoverageMatrix{Rows: []CoverageMatrixRow{}, Phases: []string{}, Note: coverageMatrixNote}
	if taskID <= 0 || s == nil || s.db == nil {
		return out, nil
	}

	rowRows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT type, count(*)::int,
       count(*) FILTER (WHERE id IN (SELECT asset_id FROM tested))::int
FROM target GROUP BY type ORDER BY type`, taskID)
	if err != nil {
		return nil, err
	}
	for rowRows.Next() {
		var r CoverageMatrixRow
		if err := rowRows.Scan(&r.AssetType, &r.Total, &r.Tested); err != nil {
			rowRows.Close()
			return nil, err
		}
		r.Cells = []CoverageMatrixCell{}
		out.Rows = append(out.Rows, r)
	}
	if err := rowRows.Close(); err != nil {
		return nil, err
	}
	if len(out.Rows) == 0 {
		return out, nil
	}
	byType := map[string]int{}
	for i, r := range out.Rows {
		byType[r.AssetType] = i
	}

	cellRows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.type,
       COALESCE(en.payload->>'phase','') AS phase,
       count(DISTINCT a.id) FILTER (WHERE en.kind='fact')::int AS assets,
       count(*) FILTER (WHERE en.kind='fact')::int AS facts,
       count(*) FILTER (WHERE en.kind='finding')::int AS findings,
       to_jsonb(COALESCE(array_remove(array_agg(DISTINCT
         CASE WHEN en.kind='finding' THEN NULLIF(en.payload->>'vulnclass','') END),
         NULL), '{}'::text[]))::text AS vulns_json
FROM target a
JOIN exploration_anchors ea ON ea.asset_id=a.id
JOIN exploration_nodes en ON en.id=ea.node_id
GROUP BY 1,2 ORDER BY 1,2`, taskID)
	if err != nil {
		return nil, err
	}
	defer cellRows.Close()
	for cellRows.Next() {
		var typ, phase, vulnsJSON string
		var assets, facts, findings int
		if err := cellRows.Scan(&typ, &phase, &assets, &facts, &findings, &vulnsJSON); err != nil {
			return nil, err
		}
		if phase == "" {
			out.Unphased += facts
			continue
		}
		i, ok := byType[typ]
		if !ok {
			continue
		}
		cell := CoverageMatrixCell{Phase: phase, Assets: assets, Facts: facts, Findings: findings}
		if vulnsJSON != "" && vulnsJSON != "[]" {
			var classes []string
			if err := json.Unmarshal([]byte(vulnsJSON), &classes); err == nil {
				cell.VulnClasses = classes
			}
		}
		out.Rows[i].Cells = append(out.Rows[i].Cells, cell)
	}
	if err := cellRows.Err(); err != nil {
		return nil, err
	}

	phases, err := s.db.ListMethodologyPhases()
	if err != nil {
		return nil, err
	}
	for _, p := range phases {
		out.Phases = append(out.Phases, p.ID)
	}
	return out, nil
}
