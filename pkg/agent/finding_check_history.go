package agent

// P19-8：复检台账的只读查询面。
// 不新增触发者、不改 verification 三态、不写库——只回答「谁在什么时候点过复检」。

import (
	"context"
	"encoding/json"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

func (t *ToolSet) findingCheckHistory() actool.CoreTool {
	return readTool("finding_check_history",
		"查漏洞的持久化复检台账（只读）：{source,verdict,note,created_at}，source=retest 表示用户在漏洞详情页发起的人工复测，source=review 表示 planner 派 review 意图的规划复核。用它判断「这条洞刚复检过，别立刻重派」；机械重放 replay_finding_evidence 是只读的，不落台账。历史记录不是证据：不改 verification、不替 report_finding 升格，也不等于漏洞现在仍存在。finding_id 用 finding_list 里的 id。",
		obj(map[string]any{
			"finding_id": intp("漏洞 id（findings.id）"),
			"limit":      intp("最近条数，默认 10，上限 50"),
		}, "finding_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
				Limit     int   `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id 必填且须为正数"), nil
			}
			if t.as == nil {
				return actool.Errorf("资产库未接入，无法查复检台账"), nil
			}
			checks, err := t.as.RecentFindingChecks(a.FindingID, a.Limit)
			if err != nil {
				return actool.Errorf("复检台账读取失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"finding_id": a.FindingID,
				"count":      len(checks),
				"checks":     checks,
				"note":       "历史记录不是证据：不改 verification、不替 report_finding 升格；replay_finding_evidence 不落台账",
			})
		})
}
