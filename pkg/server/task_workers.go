package server

// P17-2：任务级 worker_count 热更新。
//
// 两条路径共用同一个 ResizeWorkers 闸门：
//  1. 用户显式改值 → 写库 + 同步内存 + 立即 resize（running 任务当场生效）；
//  2. scheduler 每 tick reconcile → 对已启动的非终态任务校准实际池大小。
//
// 后者同时覆盖「全局 workers 改了但任务仍在跑」和「上次 resize 失败」两种
// 情况，避免热更新只在请求成功的理想路径上生效。

import (
	"errors"
	"fmt"
	"log"
	"net/http"
)

const taskWorkersMax = 32

// updateTaskWorkers 是 PUT /api/exploration/tasks/{id}/workers。
// worker_count=0 表示清除覆盖、跟随全局设置。
func (s *Server) updateTaskWorkers(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var req struct {
		WorkerCount *int `json:"worker_count"`
	}
	if err := decode(r, &req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if req.WorkerCount == nil {
		writeErr(w, http.StatusBadRequest, "worker_count 必填（0=跟随全局）")
		return
	}
	n := *req.WorkerCount
	if n < 0 || n > taskWorkersMax {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("worker_count 必须在 0..%d", taskWorkersMax))
		return
	}
	if err := s.m.SetTaskWorkers(id, n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	applied := 0
	warning := ""
	status := s.m.TaskStatus(id)
	switch {
	case isTerminalStatus(status):
		warning = "任务已终态；新值在下一次启动时生效"
	case s.engine == nil:
		warning = "引擎未就绪；reconcile 会在下一轮补齐"
	default:
		want := s.m.TaskWorkers(id)
		got, err := s.engine.ResizeWorkers(id, want)
		if err != nil {
			// 配置已落库，不能因为一次 resize 失败就回滚或返回 5xx——
			// 否则客户端重试会重复写；由下一 tick reconcile 自愈。
			warning = err.Error()
		} else {
			applied = got
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":      id,
		"worker_count": n,
		"effective":    s.m.TaskWorkers(id),
		"applied":      applied,
		"warning":      warning,
	})
}

// reconcileTaskWorkers 校准运行中任务的实际工作单元数。只处理已启动、
// 非终态、非删除中的任务；未启动的任务由 Engine.Run 读库里的新值。
func (s *Server) reconcileTaskWorkers() {
	if s.engine == nil {
		return
	}
	for _, t := range s.m.List() {
		state := t.lifecycleSnapshot()
		if isTerminalStatus(state.Status) || s.engine.IsDeleting(t.ID) {
			continue
		}
		if _, started := s.engine.started.Load(t.ID); !started {
			continue
		}
		want := s.m.TaskWorkers(t.ID)
		if s.engine.WorkerPoolSize(t.ID) == want {
			continue
		}
		applied, err := s.engine.ResizeWorkers(t.ID, want)
		if err != nil {
			log.Printf("[workers] reconcile %s 失败：%v", t.ID, err)
			continue
		}
		if applied != want {
			log.Printf("[workers] reconcile %s 未完全生效：want=%d applied=%d", t.ID, want, applied)
		}
	}
}
