package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Webshell 登记簿 API（schema §P2）：任务详情页「后渗透」Tab 的 webshell 管理数据源。
// 风格对齐其他 postex 端点：任务存在 + 能力开启检查；只改平台账本，不在目标机发包/删文件。
//
// 纪律：password_ref 是口令引用或备注，不返回/接受真实凭据本体（前端明确提示）。

// badRequest 让 mutate 闭包能把 4xx 与 500 区分开。
type badRequest struct{ msg string }

func (e *badRequest) Error() string { return e.msg }

func webshellJSON(w http.ResponseWriter, x any) {
	writeJSON(w, 200, x)
}

// taskPostexWebshells GET /api/tasks/{id}/postex/webshells
func (s *Server) taskPostexWebshells(w http.ResponseWriter, r *http.Request) {
	s.postexList(w, r, func(t *Task) (any, error) {
		rows, err := s.m.pg.ListPostexWebshells(postexTaskID(t), true)
		if err != nil {
			return nil, err
		}
		items := make([]map[string]any, 0, len(rows))
		for _, x := range rows {
			items = append(items, map[string]any{
				"id": x.ID, "task_id": x.TaskID, "source_intent_id": nullIntJSON(x.SourceIntentID),
				"url": x.URL, "path": x.Path, "shell_type": x.ShellType,
				"password_ref": x.PasswordRef, "state": x.State, "note": x.Note,
				"last_verified_at": nullTimeJSON(x.LastVerifiedAt),
				"created_at":       x.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
				"updated_at":       x.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"),
			})
		}
		return map[string]any{"items": items}, nil
	})
}

// taskPostexWebshellCreate POST /api/tasks/{id}/postex/webshells
func (s *Server) taskPostexWebshellCreate(w http.ResponseWriter, r *http.Request) {
	s.postexMutate(w, r, func(t *Task) (any, error) {
		var req struct {
			URL         string `json:"url"`
			Path        string `json:"path"`
			ShellType   string `json:"shell_type"`
			PasswordRef string `json:"password_ref"`
			State       string `json:"state"`
			Note        string `json:"note"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		req.URL = strings.TrimSpace(req.URL)
		if req.URL == "" {
			return nil, &badRequest{"url 必填"}
		}
		w, err := s.m.pg.CreatePostexWebshell(postexTaskID(t), sql.NullInt64{}, req.URL, req.Path, req.ShellType, req.PasswordRef, req.State, req.Note)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": w.ID, "url": w.URL, "state": w.State}, nil
	})
}

// taskPostexWebshellState PATCH /api/tasks/{id}/postex/webshells/{wid}/state
func (s *Server) taskPostexWebshellState(w http.ResponseWriter, r *http.Request) {
	wid, _ := strconv.ParseInt(r.PathValue("wid"), 10, 64)
	if wid <= 0 {
		writeErr(w, 400, "无效的 webshell id")
		return
	}
	s.postexMutate(w, r, func(t *Task) (any, error) {
		var req struct {
			State string `json:"state"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		verified := req.State == "active"
		if err := s.m.pg.UpdatePostexWebshellState(wid, req.State, verified); err != nil {
			return nil, err
		}
		return map[string]any{"id": wid, "state": req.State}, nil
	})
}

// taskPostexWebshellUpdate PUT /api/tasks/{id}/postex/webshells/{wid}
func (s *Server) taskPostexWebshellUpdate(w http.ResponseWriter, r *http.Request) {
	wid, _ := strconv.ParseInt(r.PathValue("wid"), 10, 64)
	if wid <= 0 {
		writeErr(w, 400, "无效的 webshell id")
		return
	}
	s.postexMutate(w, r, func(t *Task) (any, error) {
		var req struct {
			URL         string `json:"url"`
			Path        string `json:"path"`
			ShellType   string `json:"shell_type"`
			PasswordRef string `json:"password_ref"`
			Note        string `json:"note"`
		}
		if err := decode(r, &req); err != nil {
			return nil, err
		}
		if strings.TrimSpace(req.URL) == "" {
			return nil, &badRequest{"url 必填"}
		}
		if err := s.m.pg.UpdatePostexWebshell(wid, req.URL, req.Path, req.ShellType, req.PasswordRef, req.Note); err != nil {
			return nil, err
		}
		return map[string]any{"id": wid, "updated": true}, nil
	})
}

// taskPostexWebshellDelete DELETE /api/tasks/{id}/postex/webshells/{wid}
func (s *Server) taskPostexWebshellDelete(w http.ResponseWriter, r *http.Request) {
	wid, _ := strconv.ParseInt(r.PathValue("wid"), 10, 64)
	if wid <= 0 {
		writeErr(w, 400, "无效的 webshell id")
		return
	}
	s.postexMutate(w, r, func(t *Task) (any, error) {
		if err := s.m.pg.DeletePostexWebshell(wid); err != nil {
			return nil, err
		}
		return map[string]any{"id": wid, "deleted": true}, nil
	})
}

// postexMutate 是写端点的公共外壳：任务存在 + 能力开启检查，与 postexList 同口径。
func (s *Server) postexMutate(w http.ResponseWriter, r *http.Request, fn func(*Task) (any, error)) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeErr(w, 403, "后渗透能力未启用")
		return
	}
	out, err := fn(t)
	if err != nil {
		var br *badRequest
		if errors.As(err, &br) {
			writeErr(w, 400, br.msg)
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	webshellJSON(w, out)
}
