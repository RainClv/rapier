package agent

import (
	"context"
)

// BeliefRecorder 由 host 注入；agent 在 fact/finding 写回与判据工具产出后，
// 同步上报一个认知更新。它是控制平面（Belief/Frontier）的写入口。
//
// 设计纪律（同 FindingRecorder）：
//   - agent 层只产出结构化的认知更新，不碰 DB、不知道 belief_cells 表存在。
//   - 是否启用由 host 决定：只有 coverage 模式任务才注入；reach 模式 nil = 零开销。
//   - 上报是 best-effort：失败只记日志，绝不阻断 fact/finding 主写回。
type BeliefRecorder interface {
	Upsert(ctx context.Context, u BeliefUpdate) error
}

// BeliefUpdate 是一条认知更新。四维 key = 资产 × 身份 × 参数维度 × 手法类。
type BeliefUpdate struct {
	ExplorationID  int64
	TaskID         int64
	AssetID        int64
	IdentityRole   string
	ParamDim       string
	TechniqueClass string
	Verdict        string // unknown/confirmed/negated/uncertain
	Confidence     float64
	Conditions     map[string]string
	EvidenceNodeID int64
	UpdatedBy      int64 // intent node id
}

func (t *ToolSet) SetBeliefRecorder(r BeliefRecorder)   { t.beliefRecorder = r }
func (w *Worker) SetBeliefRecorder(r BeliefRecorder)    { w.beliefRecorder = r }
func (p *Planner) SetBeliefRecorder(r BeliefRecorder)   { p.beliefRecorder = r }
func (m *MainAgent) SetBeliefRecorder(r BeliefRecorder) { m.beliefRecorder = r }

// SetBeliefReader 注入控制平面读入口。只有 coverage 模式的 planner 需要；
// reach 模式保持 nil，Plan 走原有 graphOverviewData 全量态势，行为零变化。
func (p *Planner) SetBeliefReader(r BeliefReader) { p.beliefReader = r }

// SetConvergenceGate 注入 coverage 模式的停机判据闸门。只有 coverage 模式的
// planner 需要；reach 模式保持 nil，Plan 走原有 goal_met 判定。
func (p *Planner) SetConvergenceGate(gate func() (bool, string)) { p.convergenceGate = gate }
