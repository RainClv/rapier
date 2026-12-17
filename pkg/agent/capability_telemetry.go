package agent

import (
	"context"
	"encoding/json"
	"log"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// CapabilitySnapshot 是一次 agent run 装配后的能力面快照——模型实际看到多少工具、
// 多少 schema 字节、多少常驻技能。它是"少于无自适应校准"的数据源：A/B 两组
// （裸奔 vs 带能力面）的成绩要跟这些数字一起进报告，才能判断减负是否真的有效。
//
// 为什么放 agent 包而不是 bench：agent 是执行层，不能反向依赖评测包。这里只定义
// 轻量结构与可注入 sink，由 host（server）接线到 bench 报告或 run_events。
type CapabilitySnapshot struct {
	AgentKey      string `json:"agent_key"`
	OfferedTools  int    `json:"offered_tools"`
	SchemaBytes   int    `json:"schema_bytes"`
	DeferredTools int    `json:"deferred_tools"`
	ListedSkills  int    `json:"listed_skills"`
}

// CapabilitySink 由 host 注入，接收每次 run 的能力面快照。nil = 不采集，行为不变。
// 与 RunEventSink 同一纪律：best-effort，上报失败绝不影响主流程。
var CapabilitySink func(ctx context.Context, snap CapabilitySnapshot)

// reportCapability 在装配完成后调用。sink 的 panic 被吞掉——计数器坏了不能拖垮 agent。
func reportCapability(ctx context.Context, snap CapabilitySnapshot) {
	if CapabilitySink == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[capability] sink panicked: %v", r)
		}
	}()
	CapabilitySink(ctx, snap)
}

// snapshotCapability 从已装配工具列表计算快照。deferred 工具的 schema 不进字段列表
// （模型只看到名字），与 harness 的实际下发一致。listedSkills 由 Skill meta-tool 的
// 清单数推导——这里用工具 Prompt 的体积估算是不准的，改由调用方从 def 里取。
func snapshotCapability(agentKey string, tools []actool.CoreTool, deferred map[string]bool, listedSkills int) CapabilitySnapshot {
	s := CapabilitySnapshot{AgentKey: agentKey, DeferredTools: len(deferred), ListedSkills: listedSkills}
	for _, t := range tools {
		if t == nil {
			continue
		}
		s.OfferedTools++
		if deferred != nil && deferred[t.Name()] {
			continue
		}
		b, err := json.Marshal(t.InputSchema())
		if err == nil {
			s.SchemaBytes += len(b)
		}
	}
	return s
}
