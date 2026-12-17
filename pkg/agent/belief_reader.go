package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// BeliefReader 由 host 注入，让 planner 在 coverage 模式读到探索前沿。
// 与 BeliefRecorder 对称：agent 不碰 DB，只读 host 给的结构化快照。
// nil = 非 coverage 模式，planner 走现有 graphOverviewData 全量态势。
type BeliefReader interface {
	Frontier(ctx context.Context, explorationID int64, limit int) ([]BeliefCellView, error)
}

// BeliefCellView 是 agent 侧的 cell 视图（与 db.BeliefCell 解耦）。
type BeliefCellView struct {
	ID             int64
	AssetID        int64
	IdentityRole   string
	ParamDim       string
	TechniqueClass string
	Verdict        string
	Confidence     float64
}

// renderFrontierProjection 把 frontier 渲染成给 planner 的最小投影。
//
// 关键纪律（总纲 4.1 + 6.1）：只给 3-5 条高信息增益 cell，不铺全表——
// 否则就用控制平面制造了新的黑板认知负担，重蹈文章批评的覆辙。
// 排序在 host 侧已按 confidence/information gain 做好，这里只渲染。
func renderFrontierProjection(cells []BeliefCellView, negatedNoProof, total int) string {
	if len(cells) == 0 && negatedNoProof == 0 {
		return "\n\n【探索前沿】当前无未决 cell——coverage 模式可判收敛。"
	}
	var b strings.Builder
	b.WriteString("\n\n【探索前沿（coverage 模式：本轮请从这些 cell 里派意图，每条 add_intent 带上 cell_id）】\n")
	for _, c := range cells {
		fmt.Fprintf(&b, "- cell #%d: 资产=%d identity=%s param=%s technique=%s verdict=%s confidence=%.2f\n",
			c.ID, c.AssetID, c.IdentityRole, c.ParamDim, c.TechniqueClass, c.Verdict, c.Confidence)
	}
	b.WriteString(fmt.Sprintf("未决 cell: %d / 总 %d", len(cells), total))
	if negatedNoProof > 0 {
		b.WriteString(fmt.Sprintf("；注意：%d 条 negated 判定缺工件，收敛前需复核补证", negatedNoProof))
	}
	b.WriteString("\n用 add_intent 的 cell_id 字段锚定你要消解的 cell；收场时 worker 写回会更新它。")
	return b.String()
}

// sortBeliefViews 供测试与 host 复用：按 confidence 降序、id 升序稳定排序。
func sortBeliefViews(cells []BeliefCellView) {
	sort.SliceStable(cells, func(i, j int) bool {
		if cells[i].Confidence != cells[j].Confidence {
			return cells[i].Confidence > cells[j].Confidence
		}
		return cells[i].ID < cells[j].ID
	})
}
