package server

import (
	"context"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// pgBeliefRecorder 把 agent 的 BeliefUpdate 适配到 db.UpsertBeliefCell。
// 只在 coverage 模式任务上注入（由 taskAgent 创建处决定）；reach 模式不注入，
// agent 侧 recorder=nil 时零开销、零写入。
type pgBeliefRecorder struct {
	pg *db.DB
}

// 返回具体类型，使其同时实现 BeliefRecorder（写）与 BeliefReader（读）。
func newBeliefRecorder(pg *db.DB) *pgBeliefRecorder {
	return &pgBeliefRecorder{pg: pg}
}

func (r *pgBeliefRecorder) Upsert(_ context.Context, u agent.BeliefUpdate) error {
	_, err := r.pg.UpsertBeliefCell(db.UpsertBeliefInput{
		ExplorationID:  u.ExplorationID,
		TaskID:         u.TaskID,
		AssetID:        u.AssetID,
		IdentityRole:   u.IdentityRole,
		ParamDim:       u.ParamDim,
		TechniqueClass: u.TechniqueClass,
		Verdict:        u.Verdict,
		Confidence:     u.Confidence,
		Conditions:     u.Conditions,
		EvidenceNodeID: u.EvidenceNodeID,
		NeedsProof:     u.Verdict == "negated" && u.EvidenceNodeID == 0,
		UpdatedBy:      u.UpdatedBy,
	})
	return err
}

// Frontier 把 db 的 frontier 查询适配成 agent 的 cell 视图（只读前 limit 条）。
func (r *pgBeliefRecorder) Frontier(_ context.Context, explorationID int64, limit int) ([]agent.BeliefCellView, error) {
	f, err := r.pg.QueryFrontier(explorationID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]agent.BeliefCellView, 0, len(f.UnknownCells))
	for _, c := range f.UnknownCells {
		out = append(out, agent.BeliefCellView{
			ID: c.ID, AssetID: c.AssetID, IdentityRole: c.IdentityRole,
			ParamDim: c.ParamDim, TechniqueClass: c.TechniqueClass,
			Verdict: c.Verdict, Confidence: c.Confidence,
		})
	}
	return out, nil
}
