package agent

import (
	"context"

	"github.com/RainClv/rapier/pkg/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }

// P1-M2 白盒审计配置转发：Planner/MainAgent 每次 run 新建 ToolSet，配置存在
// agent 实例上，构造 tool 时再注入，保证改配置无需重启任务。
func (p *Planner) SetCodeAuditConfig(cfg CodeAuditConfigProvider)   { p.codeAuditConfig = cfg }
func (m *MainAgent) SetCodeAuditConfig(cfg CodeAuditConfigProvider) { m.codeAuditConfig = cfg }
