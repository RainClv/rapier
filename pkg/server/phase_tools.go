package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// V2.3.0：阶段状态机的 agent 可见面。四个工具刻意做成「planer/主控可操作、
// worker 只读不到」——worker 只是执行者，不能自己换阶段绕过门控。
// 阶段本身持久化在 tasks.workflow_phase，进程内 task 同步更新，下一轮立即生效。

func (s *Server) phaseTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolSetTaskPhase(),
		s.toolCheckPhaseGate(),
		s.toolAdvanceTaskPhase(),
		s.toolRecommendNextPhase(),
	}
}

var phaseToolAgents = json.RawMessage(`["planner","mainagent","auto"]`)

func (s *Server) seedPhaseTools() {
	for _, t := range s.phaseTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, phaseToolAgents)
	}
}

func (s *Server) phaseToolTask(raw json.RawMessage) (*Task, error) {
	var in struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(raw, &in)
	id := parseProfileID(json.RawMessage(in.TaskID))
	if id <= 0 {
		return nil, fmt.Errorf("task_id 为必填且必须是正整数")
	}
	t, ok := s.m.Task(fmt.Sprintf("%d", id))
	if !ok {
		return nil, fmt.Errorf("task #%d 不存在", id)
	}
	return t, nil
}

func (s *Server) setWorkflowPhase(t *Task, phase db.WorkflowPhase) error {
	id, err := parseTaskID(t.ID)
	if err != nil {
		return err
	}
	if err := s.m.PG().SetTaskWorkflowPhase(id, phase); err != nil {
		return fmt.Errorf("持久化阶段失败：%w", err)
	}
	t.WorkflowPhase = phase // 内存态同步：下一次 PreToolUse 立即按新阶段判定
	return nil
}

func (s *Server) toolSetTaskPhase() actool.CoreTool {
	return wrTool("set_task_phase",
		"设置本任务当前的工作流阶段（资产发现/扫描识别/利用绕过/验证取证/报告交付）。"+
			"阶段与执行档位是两把不同的闸：档位管权限，阶段管流程顺序。"+
			"资产发现与报告交付阶段会拦下执行类工具（含 shell、扫描、利用）；"+
			"阶段为空表示不启用门控。只有规划者/主控应调用本工具。",
		objSchema(map[string]any{
			"task_id": strParam("任务 id"),
			"phase":   strParam("阶段：recon / scan / exploit / verify / report；空字符串表示关闭门控"),
			"force":   map[string]any{"type": "boolean", "description": "可选：确需跳跃或回退阶段时置 true，会写入治理事件留痕"},
		}, "task_id", "phase"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			t, err := s.phaseToolTask(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				Phase string `json:"phase"`
				Force bool   `json:"force"`
			}
			_ = json.Unmarshal(in, &a)
			phase := db.NormalizeWorkflowPhase(a.Phase)
			if strings.TrimSpace(a.Phase) != "" && phase == db.WorkflowNone {
				return actool.Errorf("未知阶段 %q，可选：" + workflowPhaseOptions()), nil
			}
			// 阶段只前进不回退、不跳跃（审计 A7）：set_task_phase 过去能把
			// report 直接改回 recon 或从 recon 跳到 report，阶段门可被合法
			// API 绕过。这里只允许相邻推进或关闭门控；确需跳转/回退必须显式
			// force=true 并写治理事件留痕。
			if !a.Force {
				cur := db.NormalizeWorkflowPhase(string(t.WorkflowPhase))
				if !phaseTransitionAllowed(cur, phase) {
					return actool.Errorf(fmt.Sprintf(
						"阶段不能从「%s」%s到「%s」：只允许相邻推进或关闭门控。"+
							"请用 advance_task_phase 逐步推进；确需跳转/回退请显式传 force=true（会写入治理事件留痕）。",
						cur.Label(), transitionVerb(cur, phase), phase.Label())), nil
				}
			}
			if err := s.setWorkflowPhase(t, phase); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.Force {
				s.recordForcedPhaseChange(t, a.Phase, phase)
			}
			return jsonResult(map[string]any{
				"task_id": t.ID, "phase": string(phase), "label": phase.Label(),
				"next": string(phase.Next()), "gate_enabled": phase != db.WorkflowNone, "forced": a.Force,
			})
		})
}

// phaseTransitionAllowed 判定一次显式阶段切换是否合规：相邻前进、原地不动、
// 或关闭门控（空阶段）允许；回退与跨阶段跳跃需 force。
func phaseTransitionAllowed(cur, next db.WorkflowPhase) bool {
	cur = db.NormalizeWorkflowPhase(string(cur))
	next = db.NormalizeWorkflowPhase(string(next))
	if next == db.WorkflowNone || cur == db.WorkflowNone || cur == next {
		return true
	}
	return next == cur.Next()
}

func transitionVerb(cur, next db.WorkflowPhase) string {
	if db.NormalizeWorkflowPhase(string(next)) == db.WorkflowNone {
		return "关闭"
	}
	return "跳转"
}

// recordForcedPhaseChange 为 force 阶段切换写一条治理事件留痕（best-effort，
// 失败只记日志，不回滚阶段变更）。
func (s *Server) recordForcedPhaseChange(t *Task, raw string, phase db.WorkflowPhase) {
	id, err := parseTaskID(t.ID)
	if err != nil {
		log.Printf("[phase] force 阶段变更留痕失败：%v", err)
		return
	}
	taskID := strconv.FormatInt(id, 10)
	if err := s.m.PG().AppendGovernanceEvent(context.Background(), &db.GovernanceEvent{
		Kind: db.GovConfigChanged, Scope: db.GovScopeTask, Ref: "workflow_phase",
		Actor:  "phase_tool:force task#" + taskID,
		Before: json.RawMessage(`"` + string(t.WorkflowPhase) + `"`),
		After:  json.RawMessage(`"` + string(phase) + `"`),
	}); err != nil {
		log.Printf("[phase] force 阶段变更留痕失败：%v", err)
	}
}

func (s *Server) toolCheckPhaseGate() actool.CoreTool {
	return roTool("check_phase_gate",
		"查询任务当前阶段，并可预检某个工具在该阶段是否会被门控拦下。"+
			"在派活前先查，避免 worker 因阶段不符空转。",
		objSchema(map[string]any{
			"task_id": strParam("任务 id"),
			"tool":    strParam("可选：要预检的工具名"),
		}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			t, err := s.phaseToolTask(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				Tool string `json:"tool"`
			}
			_ = json.Unmarshal(in, &a)
			res := map[string]any{
				"task_id": t.ID, "phase": string(t.WorkflowPhase), "label": t.WorkflowPhase.Label(),
				"gate_enabled": t.WorkflowPhase != db.WorkflowNone,
			}
			if strings.TrimSpace(a.Tool) != "" {
				ok, reason := phaseToolAllows(t.WorkflowPhase, a.Tool)
				res["tool"] = a.Tool
				res["allowed"] = ok
				if !ok {
					res["reason"] = reason
				}
			}
			return jsonResult(res)
		})
}

func (s *Server) toolAdvanceTaskPhase() actool.CoreTool {
	return wrTool("advance_task_phase",
		"按 recon → scan → exploit → verify → report 顺序推进任务阶段。"+
			"只在当前阶段工作已完成时使用；已是末尾阶段则保持不变。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			t, err := s.phaseToolTask(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			next := t.WorkflowPhase.Next()
			if err := s.setWorkflowPhase(t, next); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"task_id": t.ID, "phase": string(next), "label": next.Label(),
			})
		})
}

func (s *Server) toolRecommendNextPhase() actool.CoreTool {
	return roTool("recommend_next_phase",
		"读取当前阶段并给出顺序上的下一阶段与进入条件提示，不做状态变更。"+
			"条件提示是流程提醒，不替规划者做决策。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			t, err := s.phaseToolTask(in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			current := db.NormalizeWorkflowPhase(string(t.WorkflowPhase))
			next := current.Next()
			return jsonResult(map[string]any{
				"task_id": t.ID, "current": string(current), "current_label": current.Label(),
				"next": string(next), "next_label": next.Label(),
				"enter_when": phaseEnterCondition(next),
			})
		})
}

func workflowPhaseOptions() string {
	parts := make([]string, 0, len(db.WorkflowPhases()))
	for _, p := range db.WorkflowPhases() {
		parts = append(parts, string(p))
	}
	return strings.Join(parts, " / ")
}

func phaseEnterCondition(p db.WorkflowPhase) string {
	switch db.NormalizeWorkflowPhase(string(p)) {
	case db.WorkflowScan:
		return "目标资产与授权边界已确认，进入主动扫描前检查 host 允许/阻断名单"
	case db.WorkflowExploit:
		return "指纹与端点已收敛，进入利用前确认执行档位允许主动验证"
	case db.WorkflowVerify:
		return "候选结果已出现，进入验证后优先补证据绑定与独立复测"
	case db.WorkflowReport:
		return "结论与证据已齐，进入报告后先跑 check_report_evidence"
	default:
		return "阶段未启用，先用 set_task_phase 显式设置"
	}
}
