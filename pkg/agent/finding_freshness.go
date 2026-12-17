package agent

// 继承 finding 的陈旧度判定：把复检台账（finding_checks）与补丁验证结论
// （finding_patch_drafts.verify_result）里"这条洞现在还在不在"的真实信号接到
// 态势注入点。不按"发现至今多久"做通用 TTL —— finding 没有 observed_at，造
// 时间戳只会污染来源数据。
//
// 判据优先级（高到低）：
//   - 补丁验证 fixed（工件派生，已确认修好）→ stale，压过一切台账裁决
//   - 台账 fixed                          → stale（洞已修，从方向里排除）
//   - 台账 reproduced 且在窗内             → fresh（可作原语候选，仍不替本任务证据）
//   - 台账 reproduced 但超窗               → needs_retest（背书过期）
//   - inconclusive / 无记录                → needs_retest（默认姿态：须本任务实测复核）

import (
	"time"
)

// findingRetestFreshWindow 是一次成功复测能为结论背书的有效期。
const findingRetestFreshWindow = 14 * 24 * time.Hour

const (
	findingFresh    = "fresh"
	findingStale    = "stale"
	findingNeedTest = "needs_retest"
)

// classifyFindingFreshness 是纯函数：now / patchFixed 由调用方注入，便于确定性测试。
// hasCheck=false 表示台账无记录。
func classifyFindingFreshness(verdict string, checkedAt, now time.Time, hasCheck, patchFixed bool) (string, map[string]any) {
	if patchFixed {
		return findingStale, map[string]any{
			"stale_reason":   "patch_fixed",
			"freshness_note": "补丁已验证修复（工件派生），从方向里排除",
		}
	}
	if !hasCheck {
		return findingNeedTest, map[string]any{
			"needs_retest":   true,
			"freshness_note": "继承结论无复测台账，视为历史线索，须本任务实测复核",
		}
	}
	meta := map[string]any{"last_check_at": checkedAt.UTC().Format(time.RFC3339)}
	switch verdict {
	case "fixed":
		meta["stale_reason"] = "fixed"
		return findingStale, meta
	case "reproduced", "confirmed":
		if now.Sub(checkedAt) > findingRetestFreshWindow {
			meta["needs_retest"] = true
			meta["freshness_note"] = "复测背书已过期，须重新复核"
			return findingNeedTest, meta
		}
		return findingFresh, meta
	default: // inconclusive 及任何未知值：最近一次没复现出来，保守处理
		meta["needs_retest"] = true
		meta["freshness_note"] = "最近复核未复现或结论未定，须本任务实测"
		return findingNeedTest, meta
	}
}

func applyFindingFreshness(entry map[string]any, fresh string, meta map[string]any) {
	entry["freshness"] = fresh
	for k, v := range meta {
		entry[k] = v
	}
}

// findingFreshnessFor 聚合台账最近裁决 + 补丁验证结论，产出 (freshness, meta)。
// AssetStore 不可用 / 读失败 / 无记录都按"无信号"处理，不阻断态势渲染。
func (t *ToolSet) findingFreshnessFor(findingID int64) (string, map[string]any) {
	patchFixed := false
	var verdict string
	var checkedAt time.Time
	hasCheck := false
	if t.as != nil && findingID > 0 {
		patchFixed = t.as.PatchVerifyVerdict(findingID) == "fixed"
		checks, err := t.as.RecentFindingChecks(findingID, 1)
		if err == nil && len(checks) > 0 {
			verdict, checkedAt, hasCheck = checks[0].Verdict, checks[0].CreatedAt, true
		}
	}
	return classifyFindingFreshness(verdict, checkedAt, time.Now(), hasCheck, patchFixed)
}

// annotateFindingFreshness 给一条继承 finding 的紧凑视图打上陈旧度字段。
func (t *ToolSet) annotateFindingFreshness(entry map[string]any, findingID int64) {
	fresh, meta := t.findingFreshnessFor(findingID)
	applyFindingFreshness(entry, fresh, meta)
}
