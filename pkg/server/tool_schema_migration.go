package server

import (
	"encoding/json"
	"log"
)

// seedAddIntentCellIDSchema 一次性迁移：老库的 add_intent schema 缺 cell_id 字段
// （代码里已加但 SeedToolDeferred 是 first-insert only），导致模型传 cell_id 时
// 提示"schema 里没有"而困惑。这里只补这一个字段，不覆盖 UI 对其它字段的编辑。
func (s *Server) seedAddIntentCellIDSchema() {
	const flag = "schema_add_intent_cell_id_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	pg := s.m.pg
	var raw string
	if err := pg.QueryRow(`SELECT schema FROM tools WHERE key='add_intent'`).Scan(&raw); err != nil {
		return // 新库由 seed 写入最新 schema，无需迁移
	}
	var schema map[string]any
	if err := json.Unmarshal([]byte(raw), &schema); err != nil {
		return
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return
	}
	if _, exists := props["cell_id"]; exists {
		return // 已含该字段（新库或已迁移）
	}
	// cell_id 定义与 agent/tools.go 里 addIntent 的 schema 同源（避免为新迁移
	// 暴露 agent 内部构造）。
	props["cell_id"] = map[string]any{
		"type":        "integer",
		"description": "[coverage 模式专用，可选] 本方向要消解的探索前沿 cell id（取自态势里的 frontier 投影）。",
	}
	patched, err := json.Marshal(schema)
	if err != nil {
		return
	}
	if _, err := pg.Exec(`UPDATE tools SET schema=$1::jsonb WHERE key='add_intent'`, string(patched)); err != nil {
		log.Printf("[tools] add_intent schema 补 cell_id 失败: %v", err)
		return
	}
	log.Printf("[tools] add_intent schema 已补 cell_id（一次性迁移）")
}
