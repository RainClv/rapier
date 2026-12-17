package server

import (
	"fmt"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 方法学覆盖进入 coverage 模式的收敛判据。
//
// 为什么需要：frontier 收敛（unknown=0 且 negated_no_proof=0）只回答"cell 都定了"，
// 它与 methodology 覆盖是正交指标。一个任务可以把范围内每个资产 curl 一遍、frontier
// 收敛得很好看，却从没派过一次注入/越权意图——高价值手法一次没碰也照样收官，正是
// db/methodology.go 开头描述的"虚假完成感"。收敛门此前不看这一维。
//
// 判据刻意收紧为【硬缺口】：weight >= highValueWeight 且 facts==0 且 intents==0。
//   - facts>0   → 已有结论，算覆盖；
//   - intents>0 → 派过意图（哪怕没打穿/被环境挡住），算"此面已尝试"，不再阻塞。
//
// 只用 intents>0 作豁免，而不是引入"标不适用"字段：派过一次本身就说明规划者评估过
// 这个方向_worker 也真的去碰过；若确实不适用，worker 会留下 negated/dismissed 结论
// （facts>0），同样放行。这样既堵住"从未碰过就收官"，又不会让难测方向造成死循环——
// 它们最多被派一次就被豁免。运营调高权重即时生效，不写死 phase id 白名单。

// hardMethodologyGaps 返回本探索里"高价值且从未派过意图"的 phase id。
// usage 来自 TechniqueCoverage（facts/intents 已算好）；phases 提供 weight。
func hardMethodologyGaps(phases []db.MethodologyPhase, usage map[string]db.PhaseUsage) []string {
	gaps := make([]string, 0)
	for _, p := range phases {
		if p.Weight < highValueWeight {
			continue
		}
		u := usage[p.ID]
		if u.Facts == 0 && u.Intents == 0 {
			gaps = append(gaps, p.ID)
		}
	}
	return gaps
}

// methodologyGateReason 把硬缺口渲染成收敛门的可读理由；无缺口返回空串。
// 上限展示 6 个，其余用 +N 收拢——理由进 planner 提示，不能太长。
func methodologyGateReason(gaps []string) string {
	if len(gaps) == 0 {
		return ""
	}
	shown := gaps
	more := 0
	if len(shown) > 6 {
		more = len(shown) - 6
		shown = shown[:6]
	}
	reason := fmt.Sprintf("方法学覆盖仍有 %d 项高价值手法从未派过意图：%s", len(gaps), strings.Join(shown, "、"))
	if more > 0 {
		reason += fmt.Sprintf(" 另 +%d 项", more)
	}
	reason += "——这些方向一次没碰过， frontier 收敛不代表测全了；先派意图验证或确认不适用，再收官。"
	return reason
}

// convergenceMethodologyBlock 是收敛门闭包可调用的一体化查询：读目录 + 覆盖，
// 返回硬缺口理由。查询失败时保守返回空串（不阻塞收敛）——覆盖提示是软增强，
// 不能反过来变成单点故障把任务卡死。
func (s *Server) convergenceMethodologyBlock(expStore *db.ExplorationStore) string {
	if expStore == nil {
		return ""
	}
	phases, err := s.m.pg.ListMethodologyPhases()
	if err != nil {
		return ""
	}
	usage, err := phaseUsage(expStore)
	if err != nil {
		return ""
	}
	return methodologyGateReason(hardMethodologyGaps(phases, usage))
}
