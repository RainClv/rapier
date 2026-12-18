package server

import (
	"fmt"
	"log"
	"path/filepath"
	"strconv"

	"github.com/RainClv/rapier/internal/norma/transcript"
	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// 回灌器（设计文档 M4 / §10.1 / §10.3 / §11.1 / §11.7）：
// 扫描目标计划里子任务的状态变化 → enqueue 里程碑事件 → 注入会话 transcript。
// 状态机全持久化在 conversation_goals / goal_events，内存无状态，重启自然续接。
//
// 两条铁律（审查结论）：
//   - 事件必须进 transcript（模型上下文），写 conversation_activities 只给 UI 看。
//   - 注入 ≠ 触发推理：这里只落盘消息；用户发下一句或 P3 触发时 auto 自然读到。
//
// 由 Scheduler 每 tick（5s）驱动，成本低（只扫 active 目标）。

// scanGoalTaskMilestones 扫描推进中目标的子任务，检测终态里程碑并 enqueue。
func (s *Server) scanGoalTaskMilestones() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	goals, err := s.m.pg.ListActiveGoals()
	if err != nil {
		log.Printf("[goal-bridge] list active goals: %v", err)
		return
	}
	for _, g := range goals {
		for _, st := range g.Plan {
			if st.TaskID <= 0 {
				continue
			}
			t, ok := s.m.Task(strconv.FormatInt(st.TaskID, 10))
			if !ok {
				continue
			}
			lc := t.lifecycleSnapshot()
			if !isTerminalStatus(lc.Status) {
				continue
			}
			// 只回灌里程碑：终态。event_key 稳定，Enqueue 内部去重。
			key := fmt.Sprintf("g%d-t%d-terminal", g.ID, st.TaskID)
			payload := fmt.Sprintf("子任务 #%d「%s」已结束，终态=%s", st.TaskID, st.Description, lc.Status)
			created, err := s.m.pg.EnqueueGoalEvent(g.ID, g.ConversationID, st.TaskID, "task_terminal", key, payload)
			if err != nil {
				log.Printf("[goal-bridge] enqueue goal %d event: %v", g.ID, err)
				continue
			}
			if created {
				log.Printf("[goal-bridge] goal %d 子任务 #%d 终态事件已入队: %s", g.ID, st.TaskID, lc.Status)
			}
		}
		// 依赖自动唤醒强形式（§M5）：下游子任务的依赖全部终态且自身尚未 spawn 时，
		// enqueue 一个 downstream_ready 事件；仅"首次新插入"才触发 auto 一轮。
		s.enqueueReadyDownstream(g)
	}
}

// enqueueReadyDownstream 为每个依赖已满足、尚未 spawn 的下游子任务落一个一次性事件，
// 并对首次落库的下游触发 auto 会话跑一轮（auto 读 goal_status 后 spawn 下游）。
// 去重键含下游下标 → 每个下游只唤醒一次；总唤醒次数另有上限防环。
func (s *Server) enqueueReadyDownstream(g *db.ConversationGoal) {
	for _, st := range g.Plan {
		if st.TaskID > 0 || len(st.DependsOn) == 0 {
			continue // 已 spawn 或无依赖（无依赖子任务由用户首轮直接派）
		}
		allDone := true
		for _, depIdx := range st.DependsOn {
			if depIdx < 0 || depIdx >= len(g.Plan) {
				allDone = false
				break
			}
			dep := g.Plan[depIdx]
			if dep.TaskID <= 0 {
				allDone = false
				break
			}
			t, ok := s.m.Task(strconv.FormatInt(dep.TaskID, 10))
			if !ok || !isTerminalStatus(t.lifecycleSnapshot().Status) {
				allDone = false
				break
			}
		}
		if !allDone {
			continue
		}
		key := fmt.Sprintf("downstream_ready_%d", st.Index)
		payload := fmt.Sprintf("下游子任务 #%d「%s」的前置已全部完成，请检查 goal_status 并 spawn 它", st.Index, st.Description)
		created, err := s.m.pg.EnqueueGoalEvent(g.ID, g.ConversationID, 0, "downstream_ready", key, payload)
		if err != nil || !created {
			continue
		}
		// 循环防护：auto_round 事件总数封顶；超限只记事件不唤醒。
		const maxAutoRounds = 20
		n, _ := s.m.pg.CountGoalEventsByKind(g.ID, "auto_round")
		if n >= maxAutoRounds {
			log.Printf("[goal-bridge] goal %d auto 唤醒已达上限 %d，跳过", g.ID, maxAutoRounds)
			continue
		}
		_, _ = s.m.pg.EnqueueGoalEvent(g.ID, g.ConversationID, 0, "auto_round",
			fmt.Sprintf("auto_round_%d", n+1), "依赖就绪触发 auto 一轮")
		s.wakeGoalAutoRound(g, payload)
	}
}

// wakeGoalAutoRound 在指定会话空闲时投递一条触发消息并同步跑一轮 auto。
// 复用 chatBusy 单飞：会话正忙则不重复触发（当前轮会读到注入事件）。
func (s *Server) wakeGoalAutoRound(g *db.ConversationGoal, payload string) {
	if s.chatAgentRef() == nil || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	conv, err := s.m.pg.GetConversation(g.ConversationID)
	if err != nil || conv == nil {
		return
	}
	busyKey := s.convBusyKey(conv.ID)
	// 检查与置位必须在同一把 chatMu 内完成：scheduler 每 tick 都会调到这里，
	// 若只检查不置位，runConversation 又不会代为置位（置位只在 HTTP handler 等
	// 同步路径），则同一会话会被反复触发 auto 轮，且用户手动发消息也会因
	// busy=false 放行，造成同会话两轮 LLM 并发写 transcript / 执行工具。
	s.chatMu.Lock()
	if s.chatBusy[busyKey] {
		s.chatMu.Unlock()
		return // 会话正在跑，当前轮会读到 downstream_ready 事件
	}
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	msg := "[system_trigger] " + payload + "\n请用 goal_status 查看目标状态，spawn 已就绪的下游子任务（不要重复 spawn 已存在的 task_id）。"
	// 触发消息作为 user 活动落库，供 transcript resume 前的展示与审计；实际上下文
	// 由 runConversationSync → ChatAgent.Chat 的这一轮 user 输入携带。
	if _, err := s.m.pg.AppendConvActivity(conv.ID, db.Activity{
		Worker: "auto", Kind: "user", Summary: firstLine(msg, 200), Detail: msg,
	}); err != nil {
		log.Printf("[goal-bridge] append trigger msg: %v", err)
	}
	// 异步跑（不能阻塞 scheduler tick）；runConversation 内部 conversationRunContext
	// 会建 cancel 并登记 chatCancel，且按 convID 注入 intercept context。
	// 触发消息作为这一轮的 user 输入（第 4 参数）。
	s.runConversation(conv, msg, busyKey, msg)
}

// injectPendingGoalEvents 把未注入事件写进会话 transcript，并双写一条 UI 活动流。
func (s *Server) injectPendingGoalEvents() {
	if s.m == nil || s.m.pg == nil || s.chatAgentRef() == nil {
		return
	}
	goals, err := s.m.pg.ListActiveGoals()
	if err != nil {
		return
	}
	for _, g := range goals {
		pending, err := s.m.pg.PendingGoalEvents(g.ID, 50)
		if err != nil || len(pending) == 0 {
			continue
		}
		// 会话 id 与 ChatAgent 一致：convBusyKey 返回 "conv-<id>"。
		sessionID := s.convBusyKey(g.ConversationID)
		// 与 ChatAgent 共用同一 transcript 目录；单条 message 追加是原子的。
		txStore := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
		injected := make([]int64, 0, len(pending))
		for _, ev := range pending {
			// ① 模型上下文：写 transcript（关键路径，失败则不标记注入，下轮重试）。
			if err := agent.AppendInjectedEvent(txStore, sessionID, fmt.Sprintf("g%d-e%d", g.ID, ev.ID), ev.Payload); err != nil {
				log.Printf("[goal-bridge] inject event %d to transcript: %v", ev.ID, err)
				continue
			}
			// ② UI 展示：写 conversation_activities（用户能实时看到，模型不读它）。
			if _, err := s.m.pg.AppendConvActivity(g.ConversationID, db.Activity{
				Worker: "system", Kind: "system_event", Summary: ev.Payload,
			}); err != nil {
				log.Printf("[goal-bridge] append UI activity for event %d: %v", ev.ID, err)
			}
			injected = append(injected, ev.ID)
		}
		if err := s.m.pg.MarkGoalEventsInjected(g.ID, injected); err != nil {
			log.Printf("[goal-bridge] mark injected goal %d: %v", g.ID, err)
		}
	}
}
