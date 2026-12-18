package agent

import (
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// filterFindingWorkflowTools runs after ToolResolve and enforces the post-auto-binding
// tool contract: reporters never see the traffic-probe tools, and the finding/hint
// tools lose any traffic-binding params that an old DB schema still advertises.
// Manual binding, code-layer auto-binding and the evidence readers are untouched.
func filterFindingWorkflowTools(agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get") {
			continue
		}
		switch tool.Name() {
		case "report_finding", "add_hint", "add_task_hint":
			tool = DecorateTool(tool, tool.Description(), schemaWithoutTraffic(tool.InputSchema()))
		}
		out = append(out, tool)
	}
	return out
}

// schemaWithoutTraffic 返回剥掉流量自动绑定参数的新 schema，原 schema 不变。
// 只复制会被修改的 map/slice，语义等价于原先的 JSON 深拷贝。
func schemaWithoutTraffic(schema map[string]any) map[string]any {
	out := make(map[string]any, len(schema))
	for k, v := range schema {
		out[k] = v
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		np := make(map[string]any, len(props))
		for k, v := range props {
			if k == "traffic_refs" || k == "evidence_hint_id" {
				continue
			}
			if k == "hints" {
				if hm, ok := v.(map[string]any); ok {
					v = schemaWithoutTraffic(hm)
				}
			}
			np[k] = v
		}
		out["properties"] = np
	}
	if required, ok := schema["required"].([]any); ok {
		kept := make([]any, 0, len(required))
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		out["required"] = kept
	}
	if items, ok := schema["items"].(map[string]any); ok {
		out["items"] = schemaWithoutTraffic(items)
	}
	return out
}

// HintSchema is the shared parameter schema for add_hint (in-task) and
// add_task_hint (cross-task workflow). The host tool adds only its task_id
// field; every other field and the nested batch item stay identical so the two
// entry points can't drift apart when batching changes.
//
// 流量引用入参随 Agent 自动绑定一起移除：证据改由代码层 Store.Record 从
// evidence 与意图关联号确定性补齐，零 token、不依赖模型。
func HintSchema() map[string]any {
	return obj(map[string]any{
		"hints":     map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}})},
		"text":      str("[单条] 提示内容，如'重点挖认证后接口'"),
		"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
	})
}
