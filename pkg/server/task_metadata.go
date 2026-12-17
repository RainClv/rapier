package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RainClv/rapier/pkg/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name   *string `json:"name"`
		Pinned *bool   `json:"pinned"`
	}
	if err := decode(r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil {
		writeErr(w, http.StatusBadRequest, "至少需要提供 name 或 pinned")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "任务名称不能为空")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("任务名称最多 %d 个字符", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	task, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{Name: request.Name, Pinned: request.Pinned})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}

// setTaskAuthzWindow 更新任务的授权时间窗（G3）。续期 = 把 authz_window_end 往后推；
// 两端都传 null = 清除（不限）。它是授权过期/未生效后的恢复入口，同步内存态使
// worker 下一轮工具调用立即按新边界判定。
func (s *Server) setTaskAuthzWindow(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var request struct {
		AuthzWindowStart *time.Time `json:"authz_window_start"`
		AuthzWindowEnd   *time.Time `json:"authz_window_end"`
	}
	if err := decode(r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.m.SetTaskAuthzWindow(taskID, request.AuthzWindowStart, request.AuthzWindowEnd); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 治理链：授权窗口变更入链（强制判定本身在 engine.go 的 PreToolUse 链已有）。
	if s.m.pg != nil {
		after, _ := json.Marshal(map[string]any{
			"authz_window_start": request.AuthzWindowStart,
			"authz_window_end":   request.AuthzWindowEnd,
		})
		ev := &db.GovernanceEvent{
			Kind: db.GovWindowSet, Scope: db.GovScopeTask, Ref: "task#" + taskID,
			Actor: ruleChangeActor(r), After: after, Detail: "设置/续期/清除授权窗口",
		}
		if err := s.m.pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
			log.Printf("[governance] 授权窗口变更入链失败 task=%s: %v", taskID, err)
		}
	}
	task, _ := s.m.Task(taskID)
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}
