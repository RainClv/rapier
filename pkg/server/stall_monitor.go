package server

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// 运维可见性（系统体检发现的核心缺口）：
//
// 此前 taskStalled 命中后只唤醒 planner 监督轮——不改状态、不落事件、不告警，
// 于是僵尸任务能僵数小时仍显示 running（实测 #26 空闲 32062s）。本文件把
// "停滞"从内部信号升级为可观测事实：落 run_events、发 on_task_stall 通知、
// 超阈值自动转 paused(stalled) 释放并发槽。

const (
	// stallAutoPauseIdleSec：停滞持续超过该秒数才自动暂停，避免瞬时抖动误伤。
	stallAutoPauseIdleSec = 600
	// stallAutoPauseHits：连续命中次数门槛（与 engine 的 stallHits 独立计数）。
	stallAutoPauseHits = 3
)

// handleTaskStalled 是 Engine.onTaskStalled 的 Server 侧实现。
// 每次判定命中都会调用（idleSeconds = 距最后实质活动秒数）。
func (s *Server) handleTaskStalled(t *Task, idleSeconds int) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return
	}
	// 1) 落 run_events：让"卡死"变成可聚合的数字，而不是只能翻日志。
	if err := s.m.pg.InsertRunEvent(&db.RunEvent{
		TaskID: t.ID,
		Worker: "system",
		Kind:   db.RunEventTaskStalled,
		Detail: fmt.Sprintf("idle_seconds=%d", idleSeconds),
	}); err != nil {
		log.Printf("[stall] task %s run_event 落库失败: %v", t.ID, err)
	}
	// 2) 通知由 Scheduler.fireTaskStalls 统一投递（watermark 去重，避免每心跳重复）。
	// 3) 自动暂停：持续停滞超阈值 → paused(stalled)，释放并发槽，UI 可见。
	if idleSeconds >= stallAutoPauseIdleSec {
		s.autoPauseStalledTask(t, idleSeconds)
	}
}

// autoPauseStalledTask 把持续停滞的任务置为 paused(stalled)，释放并发槽。
// 与 llm_exhausted 同构：落库失败则回滚 engine 暂停，避免内存/持久态分叉。
func (s *Server) autoPauseStalledTask(t *Task, idleSeconds int) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) || lifecycle.Paused || lifecycle.Queued {
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	defer s.engine.decInflight(t.ID)
	wasEnginePaused := s.engine.IsPaused(t.ID)
	s.engine.Pause(t.ID, agent.AbortPausedByOrchestrator)
	if err := s.m.ApplyTaskPause(t.ID, db.PauseReasonStalled); err != nil {
		if !wasEnginePaused {
			s.engine.Resume(t)
		}
		log.Printf("[stall] task %s 自动暂停落库失败: %v", t.ID, err)
		return
	}
	s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
	s.engine.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("任务停滞 %d 秒，已自动暂停（恢复后可从断点继续）", idleSeconds),
		Detail:  "有 running 意图但长时间无实质活动。检查 worker 是否卡在某个工具调用或隧道上；恢复任务后会重新领单。",
	})
	log.Printf("[stall] task %s 停滞 %ds 已自动暂停", t.ID, idleSeconds)
	go s.reconcileConcurrency()
}

// healthSnapshot 是 /api/health 的响应：一眼看全局，不用现写脚本查库。
type healthSnapshot struct {
	Now            time.Time        `json:"now"`
	Tasks          healthTasks      `json:"tasks"`
	LLM            healthLLM        `json:"llm"`
	RunEvents      map[string]int   `json:"run_events_24h"`
	Instrumentation healthInstr     `json:"instrumentation"`
}

type healthTasks struct {
	Running      int              `json:"running"`       // status=running 且未暂停（真正在跑）
	Paused       int              `json:"paused"`        // status=running 但 paused=true
	Stalled      int              `json:"stalled"`       // 空闲 >300s 仍 running
	Zombie       int              `json:"zombie"`        // 空闲 >3600s 仍 running
	StalledList  []map[string]any `json:"stalled_list,omitempty"`
	ActivityHour int              `json:"activity_last_hour"`
}

type healthLLM struct {
	OpenBreakers []map[string]any `json:"open_breakers,omitempty"`
}

type healthInstr struct {
	// Suspicious 为 true 表示"埋点可能坏了"：24h 内既无 compression 也无
	// terminal_reason，说明连基础事件都没上报，而不是系统恰好健康。
	Suspicious bool     `json:"suspicious"`
	Reason     string   `json:"reason,omitempty"`
	Missing    []string `json:"missing_kinds,omitempty"`
}

// pgHealth 聚合健康快照。全部只读，失败降级为空而非报错（health 端点本身要可用）。
func (s *Server) pgHealth(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "数据库未就绪")
		return
	}
	snap := healthSnapshot{Now: time.Now(), RunEvents: map[string]int{}}

	// 任务：running 计数 + 停滞/僵尸（按 updated_at 空闲时长）。
	rows, err := s.m.pg.Query(`SELECT id, description, paused, EXTRACT(EPOCH FROM (now()-updated_at))::int
FROM tasks WHERE deleted_at IS NULL AND archived_at IS NULL AND status='running' ORDER BY updated_at ASC`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id int64
			var desc string
			var paused bool
			var idle int
			if rows.Scan(&id, &desc, &paused, &idle) != nil {
				continue
			}
			// 用户/系统暂停的任务 status 仍是 running，但不是"在跑"，也不算僵尸。
			if paused {
				snap.Tasks.Paused++
				continue
			}
			snap.Tasks.Running++
			if idle > 300 {
				snap.Tasks.Stalled++
				if idle > 3600 {
					snap.Tasks.Zombie++
				}
				if len(snap.Tasks.StalledList) < 20 {
					snap.Tasks.StalledList = append(snap.Tasks.StalledList, map[string]any{
						"id": id, "description": trunc(desc, 80), "idle_seconds": idle,
					})
				}
			}
		}
	}
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE created_at>now()-interval '1 hour'`).Scan(&snap.Tasks.ActivityHour)

	// LLM：当前处于熔断窗口内的 profile。
	lh, err := s.m.pg.Query(`SELECT profile_id, fails, trips, open_until FROM llm_profile_health WHERE open_until>now()`)
	if err == nil {
		defer lh.Close()
		for lh.Next() {
			var pid int64
			var fails, trips int
			var open interface{}
			if lh.Scan(&pid, &fails, &trips, &open) != nil {
				continue
			}
			snap.LLM.OpenBreakers = append(snap.LLM.OpenBreakers, map[string]any{
				"profile_id": pid, "fails": fails, "trips": trips, "open_until": open,
			})
		}
	}

	// run_events 24h 分布。
	re, err := s.m.pg.Query(`SELECT kind, count(*) FROM run_events WHERE ts>now()-interval '24 hours' GROUP BY kind`)
	if err == nil {
		defer re.Close()
		for re.Next() {
			var k string
			var n int
			if re.Scan(&k, &n) == nil {
				snap.RunEvents[k] = n
			}
		}
	}

	// 埋点自检：区分"健康所以 0 事件"与"埋点坏了所以 0 事件"。
	snap.Instrumentation = checkInstrumentation(snap.RunEvents)

	writeJSON(w, 200, snap)
}

// checkInstrumentation 判定埋点是否可信。
// compression / terminal_reason 是每轮规划与每次收尾都会产生的基线事件；
// 若 24h 内有实际活动却两者全 0，说明上报链路坏了，而不是系统恰好健康。
func checkInstrumentation(events map[string]int) healthInstr {
	baseline := []string{db.RunEventCompression, db.RunEventTerminalReason}
	var missing []string
	total := 0
	for _, k := range baseline {
		if events[k] == 0 {
			missing = append(missing, k)
		}
	}
	for _, n := range events {
		total += n
	}
	if len(missing) == len(baseline) && total == 0 {
		return healthInstr{
			Suspicious: true,
			Reason:     "24h 内无任何基线事件（compression/terminal_reason）；若确有任务在跑，说明埋点上报链路可能中断",
			Missing:    missing,
		}
	}
	return healthInstr{}
}
