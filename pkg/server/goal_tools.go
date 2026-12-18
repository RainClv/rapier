package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/intercept"
)

// 单入口目标编排的 host 工具集（设计文档 M2 / M7 / §10.5 / §11.2）。
// 这些工具需要 Server（访问 pg / Manager / Engine），故住 server 层，跟
// orchestrationTools 同构，默认绑定 auto。会话身份从 ctx 的 ConvID 读取——
// chat 运行时 conversationRunContext 用 intercept.WithConvID 注入。
//
// 工具列表：
//   goal_open   登记会话目标（去重）
//   goal_plan   写回子任务计划
//   goal_status 读目标及子任务聚合状态
//   goal_settle 服务端闸门结算（子任务全终态才可 settled）
//   goal_abort  中止目标（暂停所有未终态子任务）
//
// M7 转发工具（regenerate_report / retest_finding / steer_task_work）另见 goal_forward_tools.go。

// goalServerTools 返回绑定到 Server 实例的目标编排工具。
func goalServerTools(s *Server) []actool.CoreTool {
	return []actool.CoreTool{
		s.toolGoalOpen(), s.toolGoalPlan(), s.toolGoalStatus(), s.toolGoalSettle(), s.toolGoalAbort(),
	}
}

// currentConvGoal 从 ctx 取会话 id，返回该会话最近一条目标。
// 单入口下每个会话同一时刻只有一个推进中的目标；历史目标按 id 倒序取最新。
func (s *Server) currentConvGoal(ctx context.Context) (*db.ConversationGoal, error) {
	convID := intercept.ConvIDFromContext(ctx)
	if convID <= 0 {
		return nil, fmt.Errorf("goal 工具只能在会话上下文中使用（未找到 conversation_id）")
	}
	if s.m == nil || s.m.pg == nil {
		return nil, fmt.Errorf("数据库未就绪")
	}
	rows, err := s.m.pg.Query(`SELECT id FROM conversation_goals WHERE conversation_id=$1
AND status IN ('active','planning','running','blocked') ORDER BY id DESC LIMIT 1`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var id int64
	if err := rows.Scan(&id); err != nil {
		return nil, fmt.Errorf("当前会话没有推进中的目标，请先用 goal_open 登记")
	}
	return s.m.pg.GetConversationGoal(id)
}

func (s *Server) toolGoalOpen() actool.CoreTool {
	return wrTool("goal_open",
		"登记用户要达成的大目标（会话目标），返回 goal_id。重复登记同一句话会复用既有目标。用户给出的是要达成的结果时先调它，不要直接 spawn_task。",
		objSchema(map[string]any{
			"goal_text":            strParam("目标正文（用户想达成什么）"),
			"acceptance":           strParam("可选：可核验验收标准，写成可观测/可量化的结果"),
			"budget_usd":           map[string]any{"type": "number", "description": "可选：目标级预算上限(USD)，0=不限"},
			"budget_tokens":        map[string]any{"type": "integer", "description": "可选：目标级 token 上限，0=不限"},
			"require_plan_confirm": map[string]any{"type": "boolean", "description": "可选：拆分后是否等用户确认再开工，默认 true"},
		}, "goal_text"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			convID := intercept.ConvIDFromContext(ctx)
			if convID <= 0 {
				return actool.Errorf("goal_open 只能在会话上下文中使用"), nil
			}
			var a struct {
				GoalText           string  `json:"goal_text"`
				Acceptance         string  `json:"acceptance"`
				BudgetUSD          float64 `json:"budget_usd"`
				BudgetTokens       int64   `json:"budget_tokens"`
				RequirePlanConfirm *bool   `json:"require_plan_confirm"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.GoalText) == "" {
				return actool.Errorf("goal_text 为必填"), nil
			}
			// 去重：同一会话 + 同一段目标文本复用既有目标。
			existing, err := s.m.pg.FindConversationGoal(convID, a.GoalText)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if existing != nil {
				return jsonResult(map[string]any{"goal_id": existing.ID, "reused": true, "status": existing.Status})
			}
			confirm := true
			if a.RequirePlanConfirm != nil {
				confirm = *a.RequirePlanConfirm
			}
			g, err := s.m.pg.CreateConversationGoal(convID, a.GoalText, a.Acceptance, a.BudgetUSD, a.BudgetTokens, confirm)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"goal_id": g.ID, "reused": false, "status": g.Status})
		})
}

func (s *Server) toolGoalPlan() actool.CoreTool {
	return wrTool("goal_plan",
		"把目标拆成子任务计划并写回。每项含 description/goal/depends_on(前置子项下标数组)/expected，可选 task_id。计划写回后按纪律对每个无依赖子任务调 spawn_task；spawn 成功后再次调用本工具带上 task_id 回填（按同一下标），以便 goal_status/goal_settle 追踪。",
		objSchema(map[string]any{
			"goal_id":  map[string]any{"type": "integer", "description": "可选：目标 id；省略=当前会话推进中的目标"},
			"subtasks": map[string]any{"type": "array", "description": "子任务数组，每项 {description,goal,depends_on:[下标],expected,task_id?}", "items": map[string]any{"type": "object"}},
		}, "subtasks"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID   int64 `json:"goal_id"`
				Subtasks []struct {
					Description string `json:"description"`
					Goal        string `json:"goal"`
					DependsOn   []int  `json:"depends_on"`
					Expected    string `json:"expected"`
					TaskID      int64  `json:"task_id"`
				} `json:"subtasks"`
			}
			_ = json.Unmarshal(in, &a)
			if len(a.Subtasks) == 0 {
				return actool.Errorf("subtasks 不能为空"), nil
			}
			// 扇出限流（§11.4）：单目标子任务数封顶，防 auto 一次拆太多冲击并发闸门。
			const maxSubtasks = 12
			if len(a.Subtasks) > maxSubtasks {
				return actool.Errorf(fmt.Sprintf("单个目标最多 %d 个子任务，当前 %d；请合并或分批规划", maxSubtasks, len(a.Subtasks))), nil
			}
			g, err := s.resolveGoal(ctx, a.GoalID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			plan := make([]db.GoalSubtask, 0, len(a.Subtasks))
			for i, st := range a.Subtasks {
				plan = append(plan, db.GoalSubtask{
					TaskID: st.TaskID, Index: i, Description: st.Description, Goal: st.Goal,
					DependsOn: st.DependsOn, Expected: st.Expected, Status: "pending",
				})
			}
			status := "planning"
			if len(plan) > 0 && plan[0].TaskID > 0 {
				status = "running" // 回填了 task_id 说明已开始派发
			}
			if err := s.m.pg.UpdateGoalPlan(g.ID, plan, status); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"goal_id": g.ID, "subtasks": len(plan), "status": status})
		})
}

func (s *Server) toolGoalStatus() actool.CoreTool {
	return roTool("goal_status",
		"读会话目标的聚合状态：目标 status、各子任务的 task_id/状态、预算、以及还差什么。判断收敛、决定下一步派哪个子任务时用它。",
		objSchema(map[string]any{
			"goal_id": map[string]any{"type": "integer", "description": "可选：目标 id；省略=当前会话推进中的目标"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			g, err := s.resolveGoalOpt(ctx, in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if g == nil {
				return actool.Errorf("没有推进中的目标"), nil
			}
			subs := make([]map[string]any, 0, len(g.Plan))
			for _, st := range g.Plan {
				item := map[string]any{"index": st.Index, "description": st.Description, "status": subtaskStatus(s, st), "depends_on": st.DependsOn}
				if st.TaskID > 0 {
					item["task_id"] = st.TaskID
				}
				subs = append(subs, item)
			}
			return jsonResult(map[string]any{
				"goal_id": g.ID, "goal_text": g.GoalText, "status": g.Status,
				"acceptance": g.Acceptance, "subtasks": subs,
				"budget_usd": g.BudgetUSD, "budget_tokens": g.BudgetTokens,
				"last_injected_event_id": g.LastInjectedEventID,
			})
		})
}

func (s *Server) toolGoalSettle() actool.CoreTool {
	return wrTool("goal_settle",
		"结算会话目标（服务端闸门）：仅当所有子任务处于终态、且无 blocked 子任务时置 settled；有可核验 acceptance 时需要在 summary 里逐条说明如何满足。失败/超时子任务不会被当作完成。",
		objSchema(map[string]any{
			"goal_id": map[string]any{"type": "integer", "description": "可选：目标 id；省略=当前会话推进中的目标"},
			"summary": strParam("结算总结（人话说明最终结果，附证据）"),
		}, "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID  int64  `json:"goal_id"`
				Summary string `json:"summary"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Summary) == "" {
				return actool.Errorf("summary 为必填"), nil
			}
			g, err := s.resolveGoal(ctx, a.GoalID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// 服务端闸门：所有子任务必须终态；任一 blocked/failed/timeout 拒收。
			var pending []string
			for _, st := range g.Plan {
				if st.TaskID == 0 {
					pending = append(pending, fmt.Sprintf("子项#%d(%s) 尚未 spawn", st.Index, st.Description))
					continue
				}
				t, ok := s.m.Task(strconv.FormatInt(st.TaskID, 10))
				if !ok {
					pending = append(pending, fmt.Sprintf("子任务 #%d 不存在", st.TaskID))
					continue
				}
				lc := t.lifecycleSnapshot()
				if !isTerminalStatus(lc.Status) {
					pending = append(pending, fmt.Sprintf("子任务 #%d 状态 %s 未终态", st.TaskID, lc.Status))
				} else if lc.Status == "failed" || lc.Status == "timeout" {
					pending = append(pending, fmt.Sprintf("子任务 #%d 终态 %s（失败/超时不能直接结算）", st.TaskID, lc.Status))
				}
			}
			if len(pending) > 0 {
				return actool.Errorf("goal_settle 被闸门拒绝：" + strings.Join(pending, "；")), nil
			}
			if err := s.m.pg.UpdateGoalStatus(g.ID, "settled"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"goal_id": g.ID, "status": "settled", "summary": a.Summary})
		})
}

func (s *Server) toolGoalAbort() actool.CoreTool {
	return wrTool("goal_abort",
		"中止目标：暂停该目标下所有未终态子任务（复用 pause_task），目标置 abandoned。不可逆前会列出受影响子任务。",
		objSchema(map[string]any{
			"goal_id": map[string]any{"type": "integer", "description": "可选：目标 id；省略=当前会话推进中的目标"},
			"reason":  strParam("中止原因"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID int64  `json:"goal_id"`
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			g, err := s.resolveGoal(ctx, a.GoalID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var paused []int64
			for _, st := range g.Plan {
				if st.TaskID == 0 {
					continue
				}
				t, ok := s.m.Task(strconv.FormatInt(st.TaskID, 10))
				if !ok || isTerminalStatus(t.lifecycleSnapshot().Status) {
					continue
				}
				if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
					return actool.Errorf(fmt.Sprintf("暂停子任务 #%d 失败: %v", st.TaskID, err)), nil
				}
				paused = append(paused, st.TaskID)
			}
			if err := s.m.pg.UpdateGoalStatus(g.ID, "abandoned"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"goal_id": g.ID, "status": "abandoned", "paused_tasks": paused})
		})
}

// resolveGoalOpt / resolveGoal 解析 goal_id（0=当前会话目标）。
func (s *Server) resolveGoalOpt(ctx context.Context, in json.RawMessage) (*db.ConversationGoal, error) {
	var a struct {
		GoalID int64 `json:"goal_id"`
	}
	_ = json.Unmarshal(in, &a)
	return s.resolveGoal(ctx, a.GoalID)
}

func (s *Server) resolveGoal(ctx context.Context, goalID int64) (*db.ConversationGoal, error) {
	if goalID > 0 {
		g, err := s.m.pg.GetConversationGoal(goalID)
		if err != nil || g == nil {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("goal #%d 不存在", goalID)
		}
		// 跨会话目标串味防护（§11.6）：显式 goal_id 必须属于当前会话。
		// 单 admin 下不是越权，但防止上一个目标的情境污染当前目标。
		convID := intercept.ConvIDFromContext(ctx)
		if convID > 0 && g.ConversationID != convID {
			return nil, fmt.Errorf("goal #%d 不属于当前会话（归属会话 #%d）", goalID, g.ConversationID)
		}
		return g, nil
	}
	return s.currentConvGoal(ctx)
}

func subtaskStatus(s *Server, st db.GoalSubtask) string {
	if st.Status != "" && st.Status != "pending" {
		return st.Status
	}
	if st.TaskID == 0 {
		return "pending"
	}
	t, ok := s.m.Task(strconv.FormatInt(st.TaskID, 10))
	if !ok {
		return "missing"
	}
	return t.lifecycleSnapshot().Status
}

// goalSpent 聚合一个目标下所有已派子任务的历史花费（USD + token），口径与
// server/budget.go 的任务级预算一致：TokenByModel 是常开账本，跨重启累计。
// 用于 spawn_task 的目标级预算硬校验（§10.4）。
func (s *Server) goalSpent(goalID int64) (usd float64, tokens int64) {
	if s == nil || s.m == nil || s.m.pg == nil || goalID <= 0 {
		return 0, 0
	}
	g, err := s.m.pg.GetConversationGoal(goalID)
	if err != nil || g == nil {
		return 0, 0
	}
	var all []db.ModelTokenStat
	for _, st := range g.Plan {
		if st.TaskID <= 0 {
			continue
		}
		stats, err := s.m.pg.TokenByModel(strconv.FormatInt(st.TaskID, 10))
		if err != nil {
			continue // 某任务账本读失败 → 该任务按 0 计，宁松勿误拒
		}
		all = append(all, stats...)
	}
	if len(all) == 0 {
		return 0, 0
	}
	tbl := s.engine.priceTable()
	if tbl != nil {
		usd, _ = tbl.CostOfStats(all) // unpriced 模型按 0，与任务级预算口径一致
	}
	for _, st := range all {
		tokens += int64(st.InputTokens + st.OutputTokens)
	}
	return usd, tokens
}

// checkGoalBudget 在 spawn_task 建任务前做目标级预算硬校验。
// limitUSD/limitTokens <= 0 表示不限；任一维超预算则返回错误阻止 spawn。
func (s *Server) checkGoalBudget(goalID int64) error {
	if s == nil || s.m == nil || s.m.pg == nil || goalID <= 0 {
		return nil
	}
	g, err := s.m.pg.GetConversationGoal(goalID)
	if err != nil || g == nil {
		return nil // 无目标或无预算约束 → 放行（向后兼容纯 spawn 调用）
	}
	if g.BudgetUSD <= 0 && g.BudgetTokens <= 0 {
		return nil
	}
	usd, tokens := s.goalSpent(goalID)
	if g.BudgetUSD > 0 && usd >= g.BudgetUSD {
		return fmt.Errorf("目标 #%d 预算已用尽：USD %.4f / 上限 %.4f（不能继续 spawn 子任务）", goalID, usd, g.BudgetUSD)
	}
	if g.BudgetTokens > 0 && tokens >= g.BudgetTokens {
		return fmt.Errorf("目标 #%d token 预算已用尽：%d / 上限 %d（不能继续 spawn 子任务）", goalID, tokens, g.BudgetTokens)
	}
	return nil
}
