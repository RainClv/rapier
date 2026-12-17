package server

import (
	"net/http"
	"sort"

	"github.com/RainClv/rapier/pkg/db"
)

// 控制平面的人类投影（总纲 6.1）：人看到的应与引擎决策同源，只是聚合粒度不同。
// 不是把 frontier 4 维 cell 全表铺给人——那比模型视图还重——而是：
//   - 按手法类/身份维度聚合的盲区摘要
//   - 下一步建议（与 planner 本轮看到的 cell 同源，取信息增益最高的几条）
//   - 收敛状态（三条件）
//   - 人工介入点（对每个可介入维度给出 hint/steer 的落点）

// FrontierBlindSpot 是一个聚合后的盲区分组。
type FrontierBlindSpot struct {
	Dimension    string  `json:"dimension"` // 手法类或身份角色
	Kind         string  `json:"kind"`      // technique / identity / param
	UnknownCount int     `json:"unknown_count"`
	SampleCells  []int64 `json:"sample_cells"` // 代表性 cell id（最多 3 个，供介入）
	TopAssets    []int64 `json:"top_assets"`   // 涉及最多的资产 id
	Advisory     string  `json:"advisory"`     // 为什么这是盲区
}

// FrontierProjectionDTO 是前端拿到的控制平面人类视图。
type FrontierProjectionDTO struct {
	Enabled            bool                `json:"enabled"` // 仅 coverage 模式为 true
	Converged          bool                `json:"converged"`
	ConvergeReason     string              `json:"converge_reason,omitempty"` // 未收敛理由；收敛时为空
	Tolerance          int                 `json:"tolerance"`                 // 未决 cell 容差（默认 0）
	UnknownCount       int                 `json:"unknown_count"`
	TotalCells         int                 `json:"total_cells"`
	NegatedNoProof     int                 `json:"negated_no_proof"` // 收敛防线
	BlindSpots         []FrontierBlindSpot `json:"blind_spots"`
	NextSuggestions    []int64             `json:"next_suggestions"`    // 与 planner 同源的 cell id（≤5）
	InterventionPoints []int64             `json:"intervention_points"` // 可介入的 cell id
}

// taskFrontierView 返回任务的控制平面人类投影。reach 模式返回 enabled=false，
// 前端据此隐藏「探索前沿」卡片——存量任务零变化。
func (s *Server) taskFrontierView(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	out := FrontierProjectionDTO{BlindSpots: []FrontierBlindSpot{}, NextSuggestions: []int64{}, InterventionPoints: []int64{}}
	if t.ObjectiveMode != "coverage" {
		out.Enabled = false
		writeJSON(w, 200, out)
		return
	}
	out.Enabled = true
	pg := s.m.pg
	f, err := pg.QueryFrontier(t.ExpID, 5) // 与 planner 最小投影同源的 5 条
	if err != nil {
		writeErr(w, 500, "frontier 查询失败: "+err.Error())
		return
	}
	out.UnknownCount = f.UnknownCount
	out.TotalCells = f.TotalCells
	out.NegatedNoProof = f.NegatedNoProof
	// 与引擎 SetConvergenceGate 同源：共用纯判据 + 全局容差， negated_no_proof 为硬防线。
	// 并叠加方法学硬缺口门——此前这里只看两条件，会出现「前端显示已收敛、引擎仍在跑」的口径差。
	out.Tolerance = pg.CoverageUnknownTolerance()
	converged, reason := db.ConvergenceDecision(f.UnknownCount, f.NegatedNoProof, out.Tolerance)
	if converged {
		if gap := s.convergenceMethodologyBlock(t.Store); gap != "" {
			converged, reason = false, gap
		}
	}
	out.Converged = converged
	out.ConvergeReason = reason

	// 下一步建议 = planner 本轮会看到的 cell（同源，按 confidence 排序的前 5 条）。
	for _, c := range f.UnknownCells {
		out.NextSuggestions = append(out.NextSuggestions, c.ID)
	}

	// 按 technique_class 聚合盲区（不按 4 维 cell 平铺）。
	byTech := map[string]*FrontierBlindSpot{}
	assetsByTech := map[string]map[int64]bool{}
	for _, c := range f.UnknownCells {
		key := c.TechniqueClass
		if key == "" {
			key = "any"
		}
		bs := byTech[key]
		if bs == nil {
			bs = &FrontierBlindSpot{Dimension: key, Kind: "technique", Advisory: "该手法维度仍有未决 cell"}
			byTech[key] = bs
			assetsByTech[key] = map[int64]bool{}
		}
		bs.UnknownCount++
		if len(bs.SampleCells) < 3 {
			bs.SampleCells = append(bs.SampleCells, c.ID)
		}
		if c.AssetID > 0 {
			assetsByTech[key][c.AssetID] = true
		}
	}
	for key, bs := range byTech {
		for a := range assetsByTech[key] {
			bs.TopAssets = append(bs.TopAssets, a)
		}
		sort.Slice(bs.TopAssets, func(i, j int) bool { return bs.TopAssets[i] < bs.TopAssets[j] })
		if len(bs.TopAssets) > 5 {
			bs.TopAssets = bs.TopAssets[:5]
		}
		out.BlindSpots = append(out.BlindSpots, *bs)
	}
	sort.Slice(out.BlindSpots, func(i, j int) bool {
		return out.BlindSpots[i].UnknownCount > out.BlindSpots[j].UnknownCount
	})

	// 介入点 = 每个盲区分组的代表 cell（人可对这些 cell 下 hint/steer）。
	for _, bs := range out.BlindSpots {
		out.InterventionPoints = append(out.InterventionPoints, bs.SampleCells...)
	}

	writeJSON(w, 200, out)
}
