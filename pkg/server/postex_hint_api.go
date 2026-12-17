package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 入口画像的「从该入口发起测试」：把一条锚定端点的 hint 写进探索图，
// 唤醒 planner 下一轮优先派它。
//
// 这里**不直接向目标发任何请求**——与清理按钮同纪律：平台给建议，操作者决定执行。
// 写入走 ExplorationStore.AddNodeIdempotent，用入口签名做 dedupe key，
// 同一入口重复点不会刷出重复的 hint（也就不会触发重复规划）。
func (s *Server) taskPostexHintFromEntry(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除,无法写入提示")
		return
	}
	defer s.engine.decInflight(t.ID)

	var req struct {
		Method   string   `json:"method"`
		Template string   `json:"template"`
		Params   []string `json:"params"`
		Phases   []string `json:"phases"`
		AssetID  int64    `json:"asset_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	template := strings.TrimSpace(req.Template)
	if method == "" || template == "" {
		writeErr(w, 400, "method 与 template 必填")
		return
	}

	// 锚定资产：入口画像接口给出的 asset_id（已登记为 endpoint 资产时非零）。
	// planner 读到的就是「这个具体资产上的这个入口」；查不到就只写文字。
	var anchors []int64
	if req.AssetID > 0 {
		anchors = append(anchors, req.AssetID)
	}

	phases := strings.Join(req.Phases, "、")
	params := strings.Join(req.Params, ", ")
	text := fmt.Sprintf("后渗透入口画像：优先从 %s %s 发起测试", method, template)
	if params != "" {
		text += "（参数：" + params + "）"
	}
	if phases != "" {
		text += "；本端点面上已观测到可打手法：" + phases
	}
	text += "。这是从真实流量观测到的入口，不是推测；请按最小验证纪律推进并留证。"

	// dedupe key 由入口签名决定，重放同一入口复用既有 hint。
	key := "postex-entry:" + method + " " + template
	payload := map[string]any{"text": text, "source": "postex_entry"}
	id, created, err := t.Store.AddNodeIdempotent(db.KindHint, payload, 0, "active", "human", anchors, key)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		t.NotifyHint([]string{text})
		s.reviveTask(t)
	}
	writeJSON(w, 200, map[string]any{"id": id, "created": created, "text": text})
}
