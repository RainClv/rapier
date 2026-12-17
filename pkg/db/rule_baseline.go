package db

// 规则基线 + 版本化：把三套规则的当前状态拍成不可篡改基线入治理链，
// 每次变更即一个新版本。回滚 = 把某历史快照重新写入规则表（本身也是一次治理事件）。

import (
	"context"
	"encoding/json"
	"fmt"
)

// RuleBaseline 是一次规则基线的快照内容。
type RuleBaseline struct {
	Scope    string          `json:"scope"`
	Rules    json.RawMessage `json:"rules"`
	Count    int             `json:"count"`
	Captured string          `json:"captured_by"`
}

// CaptureRuleBaseline 拍一条规则基线入治理链。scope: command/asset。
// task 级规则随任务级联，基线只做快照不纳入回滚。
func (d *DB) CaptureRuleBaseline(ctx context.Context, scope, actor string) (*GovernanceEvent, error) {
	var rules any
	var count int
	switch scope {
	case GovScopeCommand:
		list, err := d.ListInterceptRules()
		if err != nil {
			return nil, err
		}
		rules, count = list, len(list)
	case GovScopeAsset:
		list, err := d.ListAssetInterceptRules()
		if err != nil {
			return nil, err
		}
		rules, count = list, len(list)
	default:
		return nil, fmt.Errorf("不支持的 scope: %s", scope)
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	base := RuleBaseline{Scope: scope, Rules: raw, Count: count, Captured: actor}
	meta, _ := json.Marshal(base)
	ev := &GovernanceEvent{
		Kind: GovBaselineCapture, Scope: scope, Ref: "baseline:" + scope,
		Actor: actor, After: meta, Detail: fmt.Sprintf("规则基线 %d 条", count),
	}
	if err := d.AppendGovernanceEvent(ctx, ev); err != nil {
		return nil, err
	}
	return ev, nil
}

// LatestRuleBaseline 取某 scope 最近一次基线（从治理链倒查）。
func (d *DB) LatestRuleBaseline(scope string) (*GovernanceEvent, error) {
	events, err := d.ListGovernanceEvents(1000, scope, GovBaselineCapture)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, nil
	}
	return &events[0], nil
}

// RuleVersion 是规则版本序列里的一项（基线或变更事件）。
type RuleVersion struct {
	EventID int64           `json:"event_id"`
	Ts      string          `json:"ts"`
	Kind    string          `json:"kind"`
	Actor   string          `json:"actor"`
	Before  json.RawMessage `json:"before,omitempty"`
	After   json.RawMessage `json:"after,omitempty"`
	Detail  string          `json:"detail,omitempty"`
}

// ListRuleVersions 从治理链提取某 scope 的规则版本序列（正序，id 即版本号）。
func (d *DB) ListRuleVersions(scope string) ([]RuleVersion, error) {
	events, err := d.ListGovernanceEvents(1000, scope, "")
	if err != nil {
		return nil, err
	}
	out := make([]RuleVersion, 0)
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Kind != GovBaselineCapture &&
			e.Kind != GovRuleCreated && e.Kind != GovRuleUpdated &&
			e.Kind != GovRuleDeleted && e.Kind != GovRuleToggled {
			continue
		}
		out = append(out, RuleVersion{
			EventID: e.ID, Ts: e.Ts.Format("2006-01-02 15:04:05"),
			Kind: e.Kind, Actor: e.Actor,
			Before: e.Before, After: e.After, Detail: e.Detail,
		})
	}
	return out, nil
}
