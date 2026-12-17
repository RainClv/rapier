package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 模型定价与金额预算的配置接口。
//
// 定价刻意不预置默认值（见 db/model_prices.go 的说明），所以必须有一个可编辑
// 入口，否则「按金额早停」永远是关着的。这组接口只做两件事：列/改单价、读一次
// 当前预算值（预算本身走 /api/settings 的扁平键，不重复定义）。

// taskBudgetUSD is the settings-payload view of the engine's budget resolver.
// Engine 未就绪（配置阶段）时回 0，与「未配置」同义。
func (s *Server) taskBudgetUSD() float64 {
	if s == nil || s.engine == nil {
		return 0
	}
	return s.engine.taskBudgetUSD()
}

// taskTokenLimit is the settings-payload view of the token budget resolver.
func (s *Server) taskTokenLimit() int64 {
	if s == nil || s.engine == nil {
		return 0
	}
	return s.engine.taskTokenLimit()
}

// GET /api/settings/model-prices → {prices:[…], budget_usd:0}
func (s *Server) listModelPrices(w http.ResponseWriter, r *http.Request) {
	prices, err := s.m.pg.ListModelPrices()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	budget := 0.0
	if v, ok, err := s.m.pg.GetSetting(settingTaskBudgetUSD); err == nil && ok {
		if f, perr := strconv.ParseFloat(strings.TrimSpace(v), 64); perr == nil && f > 0 {
			budget = f
		}
	}
	writeJSON(w, 200, map[string]any{"prices": prices, "budget_usd": budget})
}

// PUT /api/settings/model-prices → 单条 upsert（按 pattern 去重）。
func (s *Server) upsertModelPrice(w http.ResponseWriter, r *http.Request) {
	var req db.ModelPrice
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.Pattern == "" {
		writeErr(w, 400, "pattern 不能为空（按模型名的小写子串匹配，如 claude-sonnet）")
		return
	}
	if req.InputUSD < 0 || req.OutputUSD < 0 || req.CacheReadUSD < 0 || req.CacheWriteUSD < 0 {
		writeErr(w, 400, "单价不能为负数（单位：美元 / 100 万 token）")
		return
	}
	id, err := s.m.pg.UpsertModelPrice(req)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 立刻作废引擎里的定价快照：改完价格后，下一次 run 就该按新价算。
	if s.engine != nil {
		s.engine.InvalidatePrices()
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// DELETE /api/settings/model-prices/{id}
func (s *Server) deleteModelPrice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := s.m.pg.DeleteModelPrice(id); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	if s.engine != nil {
		s.engine.InvalidatePrices()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
