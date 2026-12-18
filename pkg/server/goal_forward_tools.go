package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// M7 转发工具：让唯一会话里一句话就能触发报告重生成 / 漏洞复测 / 运行中意图纠偏。
// 三者都转发到既有入口，不复制业务逻辑；前置条件不满足时返回可读错误。
func goalForwardTools(s *Server) []actool.CoreTool {
	return []actool.CoreTool{
		s.toolSteerTaskWork(),
		s.toolRegenerateReport(),
		s.toolRetestFinding(),
	}
}

// steer_task_work：对某任务正在运行的意图实时纠偏，转发到 engine.SteerWork。
func (s *Server) toolSteerTaskWork() actool.CoreTool {
	return wrTool("steer_task_work",
		"对某任务正在运行的意图(work)实时纠偏：不打断、不丢已有进展，worker 下一步动作前生效。先用 get_worker_output 看它在干嘛；方向整个错了改用 add_intent 另下新意图。",
		objSchema(map[string]any{
			"task_id":   strParam("任务 id"),
			"intent_id": map[string]any{"type": "integer", "description": "要纠偏的意图 node id"},
			"message":   strParam("纠偏指令（别再走 X、聚焦 Y）"),
		}, "task_id", "intent_id", "message"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID   string `json:"task_id"`
				IntentID int64  `json:"intent_id"`
				Message  string `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			if _, ok := s.m.Task(a.TaskID); !ok {
				return actool.Errorf("task 不存在: " + a.TaskID), nil
			}
			if a.IntentID <= 0 || a.Message == "" {
				return actool.Errorf("intent_id 和 message 为必填"), nil
			}
			if s.engine == nil {
				return actool.Errorf("引擎未就绪"), nil
			}
			if err := s.engine.SteerWork(a.IntentID, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 #%d 注入纠偏：%s", a.IntentID, a.Message)), nil
		})
}

// regenerate_report：触发漏洞报告重生成，复用 launchReportRegen 与 prerequisites。
func (s *Server) toolRegenerateReport() actool.CoreTool {
	return wrTool("regenerate_report",
		"触发某漏洞的报告重新生成（异步，建一个 reporter 会话）。用于会话里一句话重出报告。",
		objSchema(map[string]any{
			"finding_id": strParam("漏洞 finding id"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID string `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			id, err := strconv.ParseInt(a.FindingID, 10, 64)
			if err != nil || id <= 0 {
				return actool.Errorf("finding_id 无效"), nil
			}
			pg := s.m.pg
			f, err := pg.GetFinding(id)
			if err != nil || f == nil || f.NodeID == nil {
				return actool.Errorf("漏洞不存在或缺少节点 id"), nil
			}
			if convID := s.reportRegenInFlight(id); convID > 0 {
				return jsonResult(map[string]any{"already_running": true, "conversation_id": convID})
			}
			reporter, code, msg := s.reportRegenPrerequisites(pg)
			if reporter == nil {
				return actool.Errorf(fmt.Sprintf("报告前置不满足(%d): %s", code, msg)), nil
			}
			convID, err := s.launchReportRegen(pg, f, reporter)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"already_running": false, "conversation_id": convID, "finding_id": id})
		})
}

// retest_finding：触发漏洞复测，复用 CreateFindingRetest 与既有单飞。
func (s *Server) toolRetestFinding() actool.CoreTool {
	return wrTool("retest_finding",
		"发起漏洞复测（异步，建一个 retester 会话）。notes 是给复测者的说明。",
		objSchema(map[string]any{
			"finding_id": strParam("漏洞 finding id"),
			"notes":      strParam("复测说明"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID string `json:"finding_id"`
				Notes     string `json:"notes"`
			}
			_ = json.Unmarshal(in, &a)
			id, err := strconv.ParseInt(a.FindingID, 10, 64)
			if err != nil || id <= 0 {
				return actool.Errorf("finding_id 无效"), nil
			}
			pg := s.m.pg
			// 前置：retester agent 启用且可用。
			rt, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
			if err != nil || rt == nil || !rt.Enabled {
				return actool.Errorf("复测 Agent 不存在或未启用"), nil
			}
			if s.resolveChatAgent(&db.Conversation{AgentKey: rt.Key}) == nil {
				return actool.Errorf(s.chatUnavailableReason()), nil
			}
			retest, conv, created, err := pg.CreateFindingRetest(ctx, id, a.Notes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if created {
				busyKey := s.convBusyKey(conv.ID)
				s.chatMu.Lock()
				s.chatBusy[busyKey] = true
				s.chatMu.Unlock()
				s.runConversation(conv, retest.InitialMessage(), busyKey)
			}
			return jsonResult(map[string]any{"conversation_id": conv.ID, "created": created, "retest_id": retest.ID})
		})
}
