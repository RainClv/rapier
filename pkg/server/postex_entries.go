package server

import (
	"net/http"
	"sort"

	"github.com/RainClv/rapier/pkg/agent"
)

// 入口画像：把「记录代理实测到的端点面」暴露成只读接口。
//
// 数据源与 planner 完全同源（observedEndpointsForTask → traffic.EndpointSurface），
// 所以页面上看到的入口与模型判断该往哪派用的是同一份事实——不存在「UI 一套、
// 模型一套」的漂移。
//
// 这里只做两件增量：给每个入口补上 probe 判定的可打手法，并标注是否已登记成资产。
// 不新增任何判定逻辑：probe 用的是 agent 包内同一套 probeSpecs。

// postexEntryDTO 是入口画像的一行。
type postexEntryDTO struct {
	Method      string   `json:"method"`
	Template    string   `json:"template"`
	ReqCT       string   `json:"req_ct"`
	RespCT      string   `json:"resp_ct"`
	Params      []string `json:"params"`
	Hits        int      `json:"hits"`
	ProbePhases []string `json:"probe_phases"`
	AssetID     int64    `json:"asset_id"`
	// HasSurface 表示这个入口「能打」：有查询参数或有非空请求体。
	// 与 observedEndpointBlock 的排序判据一致，前端据此把可打入口排在前面。
	HasSurface bool `json:"has_surface"`
}

// taskPostexEntries GET /api/tasks/{id}/postex/entries
//
// 返回本任务资产面上被记录代理观测到的端点，按「能打」优先、命中次数降序。
// 这是后渗透攻击链链首的数据源：链从真实入口开始，而不是从模型猜的起点开始。
func (s *Server) taskPostexEntries(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	rows := s.observedEndpointsForTask(t)
	items := make([]postexEntryDTO, 0, len(rows))
	for _, e := range rows {
		items = append(items, postexEntryDTO{
			Method:      e.Method,
			Template:    e.Template,
			ReqCT:       e.ReqCT,
			RespCT:      e.RespCT,
			Params:      e.Params,
			Hits:        e.Hits,
			ProbePhases: agent.ProbedPhases([]agent.ObservedEndpoint{e}),
			HasSurface:  hasSurface(e),
		})
	}
	// 能打的排前面，其次按命中次数——与 planner 侧注入的排序口径一致。
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].HasSurface != items[j].HasSurface {
			return items[i].HasSurface
		}
		return items[i].Hits > items[j].Hits
	})
	writeJSON(w, 200, map[string]any{
		"items": items,
		// 明确写清这不是全集：没观测到只说明还没访问到，不等于不存在。
		"note": "记录代理实测到的端点面，不是全集；未出现的端点不代表不存在",
	})
}

// hasSurface 判断入口是否有可打的位置：带查询参数，或带非表单类请求体。
func hasSurface(e agent.ObservedEndpoint) bool {
	if len(e.Params) > 0 {
		return true
	}
	ct := e.ReqCT
	// 有请求体的入口才谈得上注入/上传面；纯 GET 且无参数只是访问记录。
	return ct != "" && ct != "application/x-www-form-urlencoded"
}
