package server

import (
	"encoding/json"
	"log"
	"net/http"
)

// 管理员恢复任务：显式解除「用户暂停」粘性 + 复活终态 + 重置运行时钟。
//
// 为什么需要这个独立入口：
//
//  1. 控制面 resume（POST /api/tasks/{id}/control action=resume）要求任务
//     **非终态**——一个撞了 timeout 的任务走它会被 409 拒掉。
//  2. 内部复活路径（reviveTask / rerunIntent / 目标变更）都走 admitTask，
//     而 admitTask 在 lifecycle.Paused=true 时返回 ErrTaskPausedByUser——
//     「用户暂停是粘性的」是刻意的设计：内部唤醒路径不得静默解除用户的暂停。
//
// 但「超时收尾后想继续跑」是另一类操作：它同时需要解终态与解暂停，且**必须是
// 人的显式决定**。所以给它独立的管理员入口，而不是让内部路径开后门。
//
// 语义（与 ApplyTaskAdmission 对齐）：
//   - status: 终态（done/failed/timeout）→ running；否则保持
//   - paused=false, pause_reason=''（解除用户暂停粘性）
//   - 重置 first_run_at / deadline_at：下一轮重新领满 timeout 预算
//   - queued 交给并发上限裁决（超限则排队，不丢任务）
//
// 不做的事：不动探索图（已写回的 fact/finding/asset 保留）、不重跑已终态意图、
// 不改目标（目标增删走 /api/tasks/{id}/goals）。
func (s *Server) adminResumeTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法恢复")
		return
	}
	defer s.engine.decInflight(t.ID)

	// 意图重开可选：把某条 blocked/exhausted 意图置回 open 一并重跑。
	// 不指定则保持现状——已 open 的意图本来就会被 worker 领走。
	var req struct {
		IntentID int64 `json:"intent_id"`
	}
	if r.Body != nil && r.ContentLength > 0 {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	lifecycle := t.lifecycleSnapshot()
	wasTerminal := isTerminalStatus(lifecycle.Status)
	if req.IntentID > 0 {
		before, err := t.Store.GetNode(req.IntentID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		reopened, err := t.Store.ReopenIntent(req.IntentID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !reopened {
			writeErr(w, 409, "该意图不是可重跑状态（仅 blocked/exhausted/stopped 可重跑）")
			return
		}
		defer func() {
			// 准入失败时把意图放回去，别留下「已重开但没跑」的悬空态。
			if restoreErr := restoreRerunIntent(t, before); restoreErr != nil {
				log.Printf("[admin-resume] task %s 意图 #%d 回滚失败: %v", t.ID, req.IntentID, restoreErr)
			}
		}()
	}

	// 解除用户暂停粘性：本接口是管理员显式操作，用户暂停不再阻止准入。
	// SetTaskPaused(false) 同时清 DB 的 paused/pause_reason 与内存态。
	if lifecycle.Paused {
		if err := s.m.SetTaskPaused(t.ID, false); err != nil {
			writeErr(w, 500, "解除暂停失败: "+err.Error())
			return
		}
		s.engine.Resume(t)
	}

	queued, err := s.admitTask(t, "resume")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 终态复活需要清掉超时协调器的闸门，否则 worker 会一直跳过。
	if wasTerminal && lifecycle.Status == "timeout" {
		s.engine.resetTimeoutRevival(t.ID)
	}
	log.Printf("[admin-resume] task %s 已恢复（原状态=%s，排队=%v）", t.ID, lifecycle.Status, queued)
	writeJSON(w, 200, map[string]any{
		"id": t.ID, "status": "running", "queued": queued,
		"was_terminal": wasTerminal, "reopened_intent": req.IntentID,
	})
}
