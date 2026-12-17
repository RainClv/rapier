package server

import (
	"log"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// failureBreakdownForTask 把本任务的 run_events 终态账本 + Guard 归因折成 5 类
// 失败分布，供 planner 的 graph_overview 使用（W1）。
//
// 只读现有账本，不新建表、不写库。best-effort：任何查询失败都返回 nil，
// 态势里就不出现该块——诊断数据缺失绝不能影响任务正常推进。
//
// Guard 归因不进这里：它是任务级计数，已经由 guard_attributions 块单独呈现，
// 折进逐轮分类会按行数重复放大（见 agent.AggregateFailureBreakdown）。
//
// evidenceGap 刻意不在这里算：它属于结果性问题，planner 已有 findings_unverified
// 字段可直接判断，重复注入只会污染上下文。
func (s *Server) failureBreakdownForTask(t *Task) func() map[string]int {
	return func() map[string]int {
		if s == nil || s.m == nil || s.m.pg == nil || t == nil || t.ID == "" {
			return nil
		}
		rows, err := s.m.pg.RunEventDetailCountsForTask(t.ID, db.RunEventTerminalReason)
		if err != nil || len(rows) == 0 {
			return nil
		}
		terminals := make([]agent.FailureDetailCount, 0, len(rows))
		for _, r := range rows {
			terminals = append(terminals, agent.FailureDetailCount{Detail: r.Kind, Count: r.Count})
		}
		fb := agent.AggregateFailureBreakdown(terminals, false)
		if len(fb) == 0 {
			log.Printf("[failure-breakdown] task %s 终态账本非空但分类为空", t.ID)
			return nil
		}
		return fb
	}
}
