package server

import (
	"log"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// 任务级 LLM 断供的完整处置：熔断只负责"不再发起新的 LLM 调用"，但任务在
// 生命周期上仍是 running，会一直占着并发槽、在列表里显示"运行中"却什么都没做。
// 这里把熔断升级为真正的暂停（paused + pause_reason=llm_exhausted），并在额度
// 或凭据恢复后自动继续。用户手动暂停（paused_by_user）是粘性的，永不被自动恢复。

// autoPauseTaskForLLMExhausted 是 Engine.breakLLM 的落库钩子：永久性 LLM 故障
// 熔断任务后，把任务置为暂停并释放并发槽。失败现场由熔断方写入活动流，这里只
// 补一条"已暂停"的可操作提示。
func (s *Server) autoPauseTaskForLLMExhausted(t *Task, reason string) {
	if s == nil || s.m == nil || s.engine == nil || t == nil {
		return
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// 与准入/控制面共用同一把锁：重新解析句柄，删除屏障生效期间不做任何写入。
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
	s.engine.Pause(t.ID, agent.AbortPausedByLLMExhausted)
	if err := s.m.ApplyTaskPause(t.ID, db.PauseReasonLLMExhausted); err != nil {
		// 落库失败（终态竞态/删除）时不保留 engine 暂停，避免与持久化状态分叉。
		if !wasEnginePaused {
			s.engine.Resume(t)
		}
		log.Printf("[llm-break] task %s 自动暂停落库失败: %v", t.ID, err)
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "LLM 调用永久失败，已停止本任务的自动规划与执行（修复 LLM 配置后可恢复）",
			Detail:  reason})
		return
	}
	// 主 Agent 是独立可取消的运行：任务暂停时同步中止当前这轮对话。
	s.cancelTaskChat(t.ID, agent.AbortChatPausedWithTask)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "LLM 额度或凭据已耗尽，任务自动暂停（额度恢复或修改 LLM 配置后自动继续）",
		Detail:  reason})
	log.Printf("[llm-break] task %s 已自动暂停（%s）", t.ID, db.PauseReasonLLMExhausted)
	go s.reconcileConcurrency()
}

// resumeLLMPausedTasks 是自动暂停的自愈扫描：熔断 TTL 到期（llmBreakFor 自清）
// 且任务能解析出 LLM 时，把因额度耗尽暂停的任务重新送回准入。若额度仍未恢复，
// 一次请求后会再次熔断并暂停，因此每个 TTL 窗口最多产生一次探测请求。
func (s *Server) resumeLLMPausedTasks() {
	if s == nil || s.m == nil || s.engine == nil {
		return
	}
	for _, t := range s.m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Paused || lifecycle.PauseReason != db.PauseReasonLLMExhausted || isTerminalStatus(lifecycle.Status) {
			continue
		}
		if !s.engine.ReadyFor(t) {
			continue // 配置仍不可解析：等配置变更事件再唤醒
		}
		if _, broken := s.engine.llmBreakFor(t.ID); broken {
			continue // 熔断窗口内：别再打供应商
		}
		s.resumeTaskAfterLLMRecovery(t)
	}
}

// resumeTaskAfterLLMRecovery 唤醒一个 LLM 通道已恢复的任务：自动暂停的走完整
// 准入（清 paused、按并发上限直接启动或排队），其余情况只 Notify 让引擎继续。
func (s *Server) resumeTaskAfterLLMRecovery(t *Task) {
	s.resumeTaskAfterLLMRecoveryWith(t, "LLM 通道已恢复，任务已自动继续")
}

// resumeTaskAfterLLMRecoveryWith 允许调用方给出更具体的恢复说明（配额探活带
// 配置 id 与重开的意图数），summary 为空表示不额外写活动行。
func (s *Server) resumeTaskAfterLLMRecoveryWith(t *Task, summary string) {
	if t == nil || s.engine == nil {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if isTerminalStatus(lifecycle.Status) {
		return // 终态任务不因额度恢复被拉回运行
	}
	// 手动暂停是粘性的，LLM 恢复不得碰它：既不发「已自动继续」的假消息，
	// 也不清熔断/Notify。配额探活成功或配置变更都可能走到这里，若对
	// paused_by_user 的任务 emit+Notify，UI 上会看到「任务已自动继续」，
	// 表现为手动暂停被系统拉起。人工暂停的恢复只认控制面显式 resume。
	if lifecycle.Paused && lifecycle.PauseReason != db.PauseReasonLLMExhausted {
		return
	}
	s.engine.clearLLMBreak(t.ID)
	emit := func(text string) {
		if text == "" {
			return
		}
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: text})
	}
	if !lifecycle.Paused {
		// 未暂停的任务：LLM 恢复只是一次唤醒，不写「自动继续」——它本来就在跑。
		t.Notify()
		return
	}
	if _, err := s.admitPausedTask(t); err != nil {
		log.Printf("[llm-recover] task %s 自动继续失败: %v", t.ID, err)
		s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: "LLM 已恢复，但任务自动继续失败，请手动恢复任务",
			Detail:  err.Error()})
		return
	}
	emit(summary)
	log.Printf("[llm-recover] task %s 已自动继续", t.ID)
}
