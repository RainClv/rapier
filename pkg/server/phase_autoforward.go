package server

import (
	"log"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// autoAdvanceTaskPhase 按意图手法自动推进任务的工作流阶段。
//
// 背景：workflow_phase（recon→scan→exploit→postex→verify→report）管「现在允许
// 做什么」，意图 payload 里的 phase（sqli/cmdi/…）管「这条意图用什么手法」——两者
// 正交。阶段门控（server/phase_gate.go）只约束工具调用，不约束意图派发，于是
// planner 可以无视阶段直接派高阶手法：实测 scan 阶段的任务派出了 sqli /
// request-smuggling 意图，exploit 阶段的任务派出了 cmdi / path-traversal 意图。
// 阶段标签与实际行为脱节，UI 上看着像「没走流程」。
//
// 这里是「阶段追上行为」：planner 派出某类手法意图时，把阶段推进到该手法所属的
// 流程阶段。只前进不回退——回退会让阶段倒退、清理类动作失去入口。
//
// 三条纪律：
//  1. 不拦任何动作。阶段推进是事后追认，不是门控；任务不会因此停下。
//  2. 未启用门控的任务（workflow_phase 为空）完全不动——存量行为零变化。
//  3. 推进失败不阻断意图写入：阶段是记账，写不进去不该让整条意图丢失。
func (s *Server) autoAdvanceTaskPhase(t *Task, intentPhase string) (bool, db.WorkflowPhase) {
	if t == nil {
		return false, db.WorkflowNone
	}
	current := db.NormalizeWorkflowPhase(string(t.WorkflowPhase))
	if current == db.WorkflowNone {
		return false, db.WorkflowNone // 未启用阶段门控：不动
	}
	target := agent.WorkflowPhaseForMethod(intentPhase)
	if target == db.WorkflowNone {
		return false, db.WorkflowNone // 未知手法：不猜
	}
	curOrder := agent.WorkflowPhaseOrder(current)
	tgtOrder := agent.WorkflowPhaseOrder(target)
	if tgtOrder <= curOrder {
		return false, db.WorkflowNone // 已在该阶段或更后：不回退
	}
	if err := s.setWorkflowPhase(t, target); err != nil {
		log.Printf("[phase] task %s 阶段自动推进失败（%s→%s）: %v", t.ID, current, target, err)
		return false, db.WorkflowNone
	}
	return true, target
}
