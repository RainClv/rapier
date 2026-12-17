package server

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 目标注册与自动绑定。目标的端点级基线 diff 已移除；跨任务增量复用由资产树
// 分枝快照承担（见 asset_branch_api.go），两者共用同一份 targets/target_tasks 绑定。

func (s *Server) registerTargetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/targets", s.targetList)
	mux.HandleFunc("POST /api/targets", s.targetCreate)
}

func (s *Server) targetList(w http.ResponseWriter, _ *http.Request) {
	items, err := s.m.pg.ListTargets()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, t := range items {
		out = append(out, map[string]any{
			"id": t.ID, "key": t.Key, "display_name": t.DisplayName, "kind": t.Kind,
		})
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

func (s *Server) targetCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key         string `json:"key"`
		DisplayName string `json:"display_name"`
		Kind        string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Key == "" {
		writeErr(w, 400, "key 必填")
		return
	}
	if req.DisplayName == "" {
		req.DisplayName = req.Key
	}
	t, err := s.m.pg.GetOrCreateTarget(req.Key, req.DisplayName, req.Kind)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "key": t.Key, "display_name": t.DisplayName, "kind": t.Kind})
}

// autoBindTargetOnCreate 在任务创建后按描述/目标里的 URL 自动匹配目标并绑定。
// 找不到 URL 就静默返回——没绑定目标的任务不会做资产树增量复用，照旧全量探测。
func (s *Server) autoBindTargetOnCreate(t *Task) {
	if t == nil || s.m.pg == nil {
		return
	}
	if _, _, _, bound, err := s.m.pg.GetTaskTarget(postexTaskID(t)); err == nil && bound {
		return // 已绑定（人工或编排），不覆盖
	}
	key, host := inferTargetKey(t.Description + " " + t.Goal)
	if key == "" {
		return
	}
	tg, err := s.m.pg.GetOrCreateTarget(key, host, "web")
	if err != nil {
		log.Printf("[target] 任务 #%s 自动绑定目标 %q 失败: %v", t.ID, key, err)
		return
	}
	// 只建立绑定关系；增量 diff 交给终态的资产树快照回写，建任务时不算。
	if err := s.m.pg.BindTaskTarget(postexTaskID(t), tg.ID, 1, db.DiffUnchanged, db.BaselineDiff{}); err != nil {
		log.Printf("[target] 任务 #%s 绑定目标 #%d 失败: %v", t.ID, tg.ID, err)
		return
	}
	log.Printf("[target] 任务 #%s 自动绑定目标 %q(#%d)", t.ID, key, tg.ID)
}

// inferTargetKey 从文本里抽第一个 http(s) URL，归一化成稳定 key（scheme://host）。
// 无 URL 时返回空串。
func inferTargetKey(text string) (key, display string) {
	u, err := url.Parse(strings.TrimSpace(findFirstURL(text)))
	if err == nil && u.Host != "" {
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			scheme = "http"
		}
		host := strings.ToLower(u.Host)
		return scheme + "://" + host, host
	}
	return "", ""
}

// findFirstURL 返回文本里第一个 http:// 或 https:// 起始的 token（截到空白/引号/括号）。
func findFirstURL(text string) string {
	for _, scheme := range []string{"https://", "http://"} {
		if i := strings.Index(strings.ToLower(text), scheme); i >= 0 {
			rest := text[i:]
			if end := strings.IndexAny(rest, " \t\r\n\"'<>])},，。；;"); end > 0 {
				rest = rest[:end]
			}
			return strings.TrimRight(rest, ".,;:)]}")
		}
	}
	return ""
}
