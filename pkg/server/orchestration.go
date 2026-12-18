package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/norma/permission"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/internal/toolconv"
	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/intercept"
	"github.com/RainClv/rapier/pkg/report"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) { return toolconv.Result(v) }

// 本文件实现 P2「跨任务编排工具集」。这些是 host 工具——需要
// 访问 Manager(任意任务的 Store)、Engine(暂停)、以及建任务流程,所以住在 server 层。
// 读类工具把「现有 per-task 工具」重定向到目标任务的 store 上跑(建一个临时 ToolSet
// 并 Call 其对应工具),从而复用完全相同的逻辑;控制类(spawn/pause)直接调 Manager/Engine。
// 它们像流量工具一样 seed 进 tools 表、按 agent 绑定(只绑给编排 agent 才可见)。

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.findingReportContextTools()...) // P1: reporter 一次取全证据上下文
	tools = append(tools, s.phaseTools()...)                // V2.3.0: 任务阶段状态机
	tools = append(tools, s.reportPipelineTools()...)       // V2.3.0: 报告确定性快照管线
	tools = append(tools, s.platformTools()...)             // 平台操作工具(建改 skill/工具/MCP，给 Auto 用)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 加载失败: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolSubagent(), // P19-5：进程内隔离子代理，与 spawn_task 正交
	}
	// 单入口目标编排工具（goal_* / 转发工具），跟编排工具同属 auto。
	tools = append(tools, goalServerTools(s)...)
	tools = append(tools, goalForwardTools(s)...)
	return tools
}

// --- schema helpers ---

func strParam(desc string) map[string]any { return toolconv.String(desc) }

// parseProfileID is the server-side name for the shared agent id reader. It is
// used for profile, finding and node ids alike so both host and in-task tools
// accept the same number | numeric-string forms.
func parseProfileID(raw json.RawMessage) int64 { return agent.ParseID(raw) }

func objSchema(props map[string]any, required ...string) map[string]any {
	return toolconv.Object(props, required...)
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id 为必填"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task 不存在: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 通用唤醒（无专用回调的写操作走它；读工具为 no-op）
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 记一条「人新增了 N 条战略提示：…」触发并唤醒 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"列出所有任务(id/描述/目标/状态/运行时长/父任务/LLM 配置)，编排 agent 用它掌握全局、看哪些任务卡太久、各自用哪个 LLM。运行时长：运行中=创建→现在，终态=创建→最后活动(秒)。llm_profile：任务 planner/worker 用的配置名，(激活配置)=跟随全局激活。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(激活配置)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(已删除)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"列出可用的 LLM 配置(profile)：id、名称、模型、格式、是否为当前激活配置。用 id 给 spawn_task 的 llm_profile_id 参数指定子任务专属 LLM（如侦察用便宜模型、利用用强模型）。不含 API Key。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"新建一个子任务并启动探索引擎，返回 task_id。用于把一件事(如一道题/一个目标)派成独立任务。parent_ref 可选：填当前编排关联的父任务 id 做父子关联。",
		objSchema(map[string]any{
			"description":            strParam("任务描述(简短标题)"),
			"goal":                   strParam("任务目标(要达成什么)"),
			"parent_ref":             strParam("可选：父任务 id(做父子关联)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("可选：只读继承的来源任务 id 列表(最多 %d 个)。子任务可只读引用这些任务已探明的资产/结论作为起点；与 parent_ref 的纯父子指针不同，这是内容继承。", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "可选：指定本子任务 planner/worker 用的 LLM 配置 id(见 list_llm_profiles)；留空则继承父任务、再回退全局激活配置"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "可选：任务级超时(秒)。到点后触发优雅收尾并进入 timeout 终态；留空或 0 = 不限时"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "可选：planner 心跳触发间隔(秒)。距上轮规划结束/任务开始满该值且期间无触发 → 触发一轮规划(兜底死锁 + 唤醒去监督飞行中的 worker)。留空或 0 = 默认 600(10min)；"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "可选：对于简单任务可开启，创建时直接下发一条种子意图(内容=描述+目标)让 worker 免等首轮 planner 直接开跑测试；默认 false(走标准先规划再执行)。"},
			"idempotency_key":        strParam("可选：幂等键。同一键重试只建一个任务，返回既有 task_id。建议用 goal_id+子任务下标生成稳定值。"),
			"exec_mode":              strParam("可选：执行权限档位 safe/scan/active/full；留空继承父任务或默认 full。"),
			"objective_mode":         strParam("可选：目标类型 reach/coverage；留空=reach。"),
			"company_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：关联的企业 id 列表（只读快照其资产）。"},
			"authz_window_start":     strParam("可选：授权有效期开始(RFC3339)。"),
			"authz_window_end":       strParam("可选：授权有效期结束(RFC3339)。"),
			"goal_id":                map[string]any{"type": "integer", "description": "可选：所属会话目标 id。带上后按目标级预算硬校验（超预算拒发），并把 task_id 计入该目标的回灌跟踪。"},
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
				IdempotencyKey       string          `json:"idempotency_key"`
				ExecMode             string          `json:"exec_mode"`
				ObjectiveMode        string          `json:"objective_mode"`
				CompanyIDs           []int64         `json:"company_ids"`
				AuthzWindowStart     string          `json:"authz_window_start"`
				AuthzWindowEnd       string          `json:"authz_window_end"`
				GoalID               int64           `json:"goal_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "未命名任务"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal 为必填"), nil
			}
			// 幂等：同一 idempotency_key 命中即返回既有任务，不再建（§10.2）。
			if strings.TrimSpace(a.IdempotencyKey) != "" {
				if existing, err := s.m.pg.GetTaskByIDempotencyKey(a.IdempotencyKey); err != nil {
					return actool.Errorf(err.Error()), nil
				} else if existing > 0 {
					return actool.Text(fmt.Sprintf("task already exists (idempotency_key=%s): %d", a.IdempotencyKey, existing)), nil
				}
			}
			// 目标归属 + 预算硬校验：带 goal_id 时校验属于当前会话（防串味，§11.6），
			// 且已花超目标预算时拒发（§10.4）。无会话上下文（如 P3 编排）时跳过归属校验。
			if a.GoalID > 0 {
				g, gErr := s.m.pg.GetConversationGoal(a.GoalID)
				convID := intercept.ConvIDFromContext(ctx)
				if gErr != nil || g == nil {
					return actool.Errorf(fmt.Sprintf("goal #%d 不存在", a.GoalID)), nil
				}
				if convID > 0 && g.ConversationID != convID {
					return actool.Errorf(fmt.Sprintf("goal #%d 不属于当前会话", a.GoalID)), nil
				}
			}
			if err := s.checkGoalBudget(a.GoalID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 安全参数：exec_mode 归一；授权窗口解析；objective_mode 校验。
			execMode := db.ExecFull
			if strings.TrimSpace(a.ExecMode) != "" {
				if !db.ValidExecMode(a.ExecMode) {
					return actool.Errorf("exec_mode 必须是 safe/scan/active/full"), nil
				}
				execMode = db.NormalizeExecMode(a.ExecMode)
			}
			if a.ObjectiveMode != "" && a.ObjectiveMode != "reach" && a.ObjectiveMode != "coverage" {
				return actool.Errorf("objective_mode 必须是 reach/coverage"), nil
			}
			var authzStart, authzEnd *time.Time
			if a.AuthzWindowStart != "" {
				ts, err := time.Parse(time.RFC3339, a.AuthzWindowStart)
				if err != nil {
					return actool.Errorf("authz_window_start 不是合法 RFC3339"), nil
				}
				authzStart = &ts
			}
			if a.AuthzWindowEnd != "" {
				ts, err := time.Parse(time.RFC3339, a.AuthzWindowEnd)
				if err != nil {
					return actool.Errorf("authz_window_end 不是合法 RFC3339"), nil
				}
				authzEnd = &ts
			}
			// 只读继承来源任务：数量上限 + 每个 id 有效/去重/存在，校验规则与 HTTP 建任务一致。
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("关联任务 id 无效或重复"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("关联任务 #%d 不存在", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM 配置 #%d 不存在或未设置 API Key", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
				CompanyIDs:           a.CompanyIDs,
				ExecMode:             execMode,
				ObjectiveMode:        a.ObjectiveMode,
				AuthzWindowStart:     authzStart,
				AuthzWindowEnd:       authzEnd,
				IdempotencyKey:       strings.TrimSpace(a.IdempotencyKey),
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var persistWarning string
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					// 探索图层级边写失败 → 内存态与持久态不一致、重启后父子关系丢失
					// （体检报告第四节 P2-2）。除日志外把降级结果带回给调用方，避免
					// 编排 agent 误以为父子关系已可靠落库。
					if err := s.m.PG().SetParentRef(id, a.ParentRef); err != nil {
						log.Printf("[task %s] 持久化父任务引用 %s 失败（内存态已设，重启后可能丢失）: %v", t.ID, a.ParentRef, err)
						persistWarning = fmt.Sprintf("（注意：父任务引用 %s 未持久化，重启后父子关系可能丢失）", a.ParentRef)
					}
				}
			}
			// 共享的建后流程,与 HTTP 建任务(server.go createTask)复用同一段 launchTask:
			// seed + 后台可见地做目标分解(第0轮/LLM步骤/逐条goal) + engine.Run。
			// seed_first_intent 默认 false(标准先规划再执行);简单任务可开启直接下发一 work 测试。
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s%s", t.ID, persistWarning)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "暂停指定任务(停止其 planner/worker 循环)。",
		objSchema(map[string]any{"task_id": strParam("要暂停的任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task 不存在: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "读指定任务的确认漏洞(含 flag/PoC；每条带 id/task_id/intent_id/vulnclass/severity/摘要/状态)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	// Cross-task hinting is the in-task contract plus a task_id: delegateToTask
	// strips it and calls ToolSet.AddHintTool, so schema drift here would lie to
	// the model about what the shared handler actually accepts.
	schema := agent.HintSchema()
	schema["properties"].(map[string]any)["task_id"] = strParam("任务 id")
	schema["required"] = []string{"task_id"}
	return wrTool("add_task_hint", "给指定任务注入战略提示(该任务的 planner 下轮生成意图时会读到)。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（返回 ids 数组，与 hints 等长同序，失败项 id=0）；单条则省略 hints 直接给顶层 text。",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"看指定任务里某个 work(意图)的执行过程：get_task_worker_trace(task_id, intent_id) 看步骤摘要；再带 step_ids=[...] 取那几步完整内容(一次最多 5 个,多传只返回前 5 个)。",
		objSchema(map[string]any{
			"task_id":   strParam("任务 id"),
			"intent_id": map[string]any{"type": "integer", "description": "意图 id(该任务里的 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：要取完整内容的步骤 id(一次最多 5 个,多传只返回前 5 个,其余在 omitted_step_ids 里列出)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得翻看(再用 get_task_worker_trace)。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。",
		objSchema(map[string]any{"task_id": strParam("任务 id"), "q": strParam("搜索关键字")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"读指定任务里某个探索图节点的完整内容(发现/事实/意图/目标：摘要 + 详情/证据/PoC)。id 为探索节点 id(如 report_finding 返回、或 list_task_findings 里的 id)。写漏洞报告前用它取该漏洞的完整证据。",
		objSchema(map[string]any{
			"task_id": strParam("任务 id"),
			"id":      map[string]any{"type": "integer", "description": "探索图节点 id(非资产 id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"为已登记的漏洞写入/更新【详细报告】(Markdown 全文,整段覆盖旧内容)。finding_id 传 report_finding 返回的那个 id(\"finding recorded: <id>\" 里的数字)。报告固定四段主线:## 漏洞描述 / ## 形成原因 / ## 漏洞复现流程 / ## 修复建议,四段必写;证据原文与截图直接内联进「漏洞复现流程」对应步骤,全文即唯一交付物,不另起证据/辅助证据章节,不写「以下流程对应本漏洞已绑定的 N 条流量」这类套话。",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "目标漏洞 id(report_finding 返回的 id)"},
			"report":           strParam("详细报告全文,Markdown 格式"),
			"evidence_version": map[string]any{"type": "integer", "description": "get_finding_traffic 返回的证据 version；用于防止报告覆盖新的证据变更"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // 复用「数字或数字字符串」解析
			if nodeID <= 0 {
				return actool.Errorf("finding_id 无效"), nil
			}
			// 保存前做确定性校验。提示词只能约束「应该怎么写」，不能保证产出；
			// 四段缺失或正文贴 RAW 属于交付物残次，首次拒收让模型在同一会话内改写。
			issues := report.LintFindingReport(a.Report, s.boundTrafficIDsForNode(nodeID))
			block, gateNote := s.reportGateDecision(nodeID, issues)
			if block {
				return actool.Errorf(gateNote), nil
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id=%d 对应的漏洞记录(先用 report_finding 登记)", nodeID)), nil
			}
			s.clearReportLintFailure(nodeID)
			msg := fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))
			if gateNote != "" {
				msg += "\n" + gateNote
			} else if len(issues) > 0 {
				msg += "\n（已保存，但存在下列质量问题）\n" + report.FormatReportIssues(issues)
			}
			return actool.Text(msg), nil
		})
}

// reportGateDecision 决定本次报告是否拒收。首次遇到阻断项（四段缺失 / 正文贴
// RAW）时拒收并给出修正清单；同一探索节点第二次起放行——模型能力或配额受限时，
// 「永远保存不了」比「报告有瑕疵」更糟。放行时由调用方把问题清单附在成功消息里。
func (s *Server) reportGateDecision(nodeID int64, issues []report.ReportIssue) (bool, string) {
	if !report.HasBlockingReportIssue(issues) {
		return false, ""
	}
	if s.reportLintFailures(nodeID) < 1 {
		s.markReportLintFailure(nodeID)
		return true, "报告未保存，请按下列问题改写后重新调用本工具：\n" + report.FormatReportIssues(issues)
	}
	return false, "（已放行保存：同一漏洞的结构校验连续未通过，避免报告空缺）\n" + report.FormatReportIssues(issues)
}

// boundTrafficIDsForNode 取该漏洞已绑定的真实流量 ID，供报告里的 traffic:
// 截图引用做有效性校验。查不到漏洞时返回 nil（跳过该项校验，不阻断保存）。
func (s *Server) boundTrafficIDsForNode(nodeID int64) []string {
	fid, err := s.m.pg.FindingIDByNodeID(nodeID)
	if err != nil || fid <= 0 {
		return nil
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		return nil
	}
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		id := strings.TrimSpace(b.SnapshotID)
		if id == "" {
			id = strings.TrimSpace(b.Snapshot.ID)
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// reportLintFailures 返回该节点连续未通过结构校验的次数。
func (s *Server) reportLintFailures(nodeID int64) int {
	s.reportLintMu.Lock()
	defer s.reportLintMu.Unlock()
	return s.reportLintFails[nodeID]
}

func (s *Server) markReportLintFailure(nodeID int64) {
	s.reportLintMu.Lock()
	defer s.reportLintMu.Unlock()
	if s.reportLintFails == nil {
		s.reportLintFails = make(map[int64]int)
	}
	s.reportLintFails[nodeID]++
}

func (s *Server) clearReportLintFailure(nodeID int64) {
	s.reportLintMu.Lock()
	defer s.reportLintMu.Unlock()
	delete(s.reportLintFails, nodeID)
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (它天生用来
	// 操作平台)。SeedTool 首插入生效;老库已 seed 的行由 seedAutoDefaultBindings 补绑。
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	// 一次性迁移按依赖顺序执行：后面的步骤可能依赖前面的 seed/绑定结果，故顺序有意义。
	// 每项自带 flag 守卫且幂等；新增迁移只需在此表加一行，不必再改调用序列。
	migrations := []struct {
		name string
		run  func()
	}{
		{"refresh builtin tool schemas", s.refreshBuiltinToolSchemas},
		{"seed auto default bindings", s.seedAutoDefaultBindings},
		{"seed pentest default bindings", s.seedPentestDefaultBindings},
		{"seed codeaudit default bindings", s.seedCodeauditDefaultBindings},
		{"seed planner default bindings", s.seedPlannerDefaultBindings},
		{"seed planner list_assets binding", s.seedPlannerListAssetsBinding},
		{"seed company scope rebind", s.seedCompanyScopeRebind},
		{"unbind worker read tools", s.seedWorkerReadToolsUnbind},
		{"restore worker readback tools", s.seedWorkerReadbackRebind},
		{"seed auto report_finding binding", s.seedAutoReportFindingBinding},
		{"unbind goal_met default", s.unbindGoalMetDefault},
		{"reseed goals prompt", s.reseedGoalsPrompt},
		{"reseed codeaudit prompt", s.reseedCodeAuditPrompt},
		{"reseed mainagent prompt", s.reseedMainAgentPrompt},
		{"reseed planner prompt", s.reseedPlannerPrompt},
		{"reseed worker prompt", s.reseedWorkerPrompt},
		{"seed reporter agent", s.seedReporterAgent},
		{"remove reporter auto trigger", s.removeReporterAutoTrigger},
		{"reseed reporter prompt", s.reseedReporterPrompt},
		{"cleanup agent auto bind", s.cleanupAgentAutoBind},
		{"seed finding traffic tools", s.seedFindingTrafficTools},
		{"seed finding workflow tools", s.seedFindingWorkflowTools},
		{"add cell_id to add_intent schema", s.seedAddIntentCellIDSchema},
		{"distill tool surface", s.distillToolSurface},
		{"prune tool surface P0", s.pruneToolSurfaceP0},
		{"seed finding report context", s.seedFindingReportContext},
		{"unbind reporter traffic probe", s.unbindReporterTrafficProbe},
		{"refresh reporter report tool description", s.refreshReporterReportToolDescription},
		{"refresh reporter evidence tool descriptions", s.refreshReporterEvidenceToolDescriptions},
		{"seed workflow phase tools", s.seedPhaseTools},
		{"seed report pipeline tools", s.seedReportPipelineTools},
		{"restore named postex tools to resident schema", s.restorePostexToolsResident},
	}
	for _, m := range migrations {
		m.run()
	}
	// 注：pentest 的默认工具绑定无需迁移——BuiltinToolSeeds 在全新初始化时就把
	// list_assets/insert_assets/report_finding/list_findings/list_companies 连同
	// pentest 一起 seed 好了（项目尚无旧库，不做迁移）。
}

// distillToolSurface 做一次性的「工具面蒸馏」，两个动作：
//
//	(a) 把实测 0 调用、且有等价替代路径的域工具标 deferred——schema 不再随每轮
//	    下发，只在 <available-deferred-tools> 里露名字，模型按需经
//	    SearchExtraTools/ExecuteExtraTool 取用。工具本身仍在工具集里、仍可被调用，
//	    handler/权限/计量包装全部不变，故这是纯「减面」而非「删能力」，随时可在
//	    工具页把 deferred 开关关掉还原。
//	(b) 删掉代码里已不存在的 system 工具行。这些行是历史重构的残留：SeedTool 首
//	    插入only 不会回写，DeleteTool 又只放行 custom，于是它们永远躺在工具页上、
//	    永远 0 调用——用户看到的就是「一堆从没用过的工具」。
//
// 判据与名单见 agent.defaultDeferred 的注释；僵尸名单按「代码里搜不到该字符串」
// 人工核验过，且删除仅作用于 system 行，custom 工具不受影响。
func (s *Server) distillToolSurface() {
	const flag = "tool_surface_distill_v1_deferred_worker"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := agent.DefaultDeferredToolKeys()
	// delete_assets_by_host 是 platform host tool（不走 BuiltinToolSeeds），
	// 破坏性低频操作，同样延迟下发。
	keys = append(keys, "delete_assets_by_host")
	deferred, err := s.m.pg.DeferSystemTools(keys)
	if err != nil {
		log.Printf("[tools] 延迟下发标记失败，下次启动重试: %v", err)
		return
	}

	// 已从代码移除 handler 的工具（UI 上永远 0 调用的那些）。
	dead := []string{
		"complete_finding_case_review",
		"get_finding_case",
		"get_finding_record",
		"merge_finding_records",
		"record_intelligence",
		"search_finding_duplicates",
		"suggest_finding_merge",
		"update_finding_case_report",
	}
	removed, err := s.m.pg.DeleteSystemTools(dead)
	if err != nil {
		log.Printf("[tools] 清理僵尸工具行失败，下次启动重试: %v", err)
		return
	}
	log.Printf("[tools] 工具面蒸馏：%d 个工具改为延迟下发 schema，清理 %d 条僵尸行", deferred, removed)
	_ = s.m.pg.SetSetting(flag, "true")
}

// restorePostexToolsResident 纠正一次性 distill 迁移的误判：playbook 正文明确点名的
// postex_* 工具被错误地标成 deferred，导致「提示让用、工具列表里却没有」，worker
// 搜不到就全程用 record_fact 记后渗透成果、postex 账本全空、攻击链停在入口。
// 这里把这些被点名的工具改回常驻 schema（deferred=false），一次性生效；用户随后
// 在工具页手动改的开关不受影响（flag 只跑一次）。
func (s *Server) restorePostexToolsResident() {
	const flag = "tool_postex_resident_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	named := []string{
		"postex_session_register", "postex_cmd_record", "postex_credential_store",
		"postex_foothold_register", "postex_evasion_assert", "postex_webshell_register",
	}
	changed, err := s.m.pg.UndeferSystemTools(named)
	if err != nil {
		log.Printf("[tools] 恢复 postex 工具常驻失败，下次启动重试: %v", err)
		return
	}
	log.Printf("[tools] 已把 %d 个 playbook 点名的 postex 工具改为常驻下发", changed)
	_ = s.m.pg.SetSetting(flag, "true")
}

// pruneToolSurfaceP0 是工具模块 P0 收敛的一次性迁移：
//  1. planner 提示词与 node_detail 描述里曾点名 asset_neighbors，但全仓没有这个 handler；
//     修代码字符串后存量库还是旧文案，这里把两者刷成代码默认，避免模型调用幻影工具。
//  2. 实测 0 调用的上报类绑定：auto/mainagent 的 report_finding + get_finding_traffic，
//     planner 的 get_finding_traffic，auto 的 update_finding_report
//     全部解绑。不受影响角色与用户后续手动绑定不动。
//  3. 平台管理的 6 个 create/update 工具默认 deferred——它们与渗透主流程无关、
//     实测 0 调用，收起 schema 后仍可经 SearchExtraTools 按需调用。
func (s *Server) pruneToolSurfaceP0() {
	const flag = "tool_surface_prune_p0_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true

	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != "node_detail" {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] P0 刷新 node_detail 描述失败: %v", err)
			ok = false
		}
		break
	}

	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		if err != nil {
			log.Printf("[prompts] P0 读 planner agent 失败: %v", err)
			ok = false
		}
	} else {
		tmpl := agent.BuiltinPromptSeeds()["planner"]
		if tmpl == "" {
			ok = false
		} else if cur, err := s.m.pg.CurrentPrompt(a.ID); err != nil {
			log.Printf("[prompts] P0 读 planner 当前提示词失败: %v", err)
			ok = false
		} else if cur != tmpl {
			if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
				log.Printf("[prompts] P0 刷 planner 提示词失败: %v", err)
				ok = false
			}
		}
	}

	unbind := []struct{ agent, tool string }{
		{"auto", "report_finding"},
		{"auto", "get_finding_traffic"},
		{"auto", "update_finding_report"},
		{"mainagent", "report_finding"},
		{"mainagent", "get_finding_traffic"},
		{"planner", "get_finding_traffic"},
	}
	for _, pair := range unbind {
		if err := s.m.pg.RemoveAgentFromTool(pair.agent, pair.tool); err != nil {
			log.Printf("[tools] P0 解绑 %s/%s 失败: %v", pair.agent, pair.tool, err)
			ok = false
		}
	}

	deferring := []string{
		"create_skill", "update_skill_file",
		"create_custom_tool", "update_custom_tool",
		"create_mcp", "update_mcp",
	}
	if _, err := s.m.pg.DeferSystemTools(deferring); err != nil {
		log.Printf("[tools] P0 延迟平台工具 schema 失败: %v", err)
		ok = false
	}

	if !ok {
		log.Printf("[tools] P0 工具面收敛未全部成功，下次启动重试")
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] P0 工具面收敛完成：asset_neighbors 幻影已清、7 个零调用绑定已解、6 个平台工具已延迟")
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task 的 llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v28_finding_checks"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// 同时把部分内置 agent 工具刷成代码默认：
	//   - goal_met：旧库 seed 的描述带“结束本轮规划”的误导，会让 planner 把它当成
	//     “结束空轮”的手段、刚开跑就误判整个任务完成。
	//   - insert_assets：新增 related 入参(标记资产是否与当前任务相关、决定是否入覆盖度)，
	//     SeedTool 首插入only，旧库已 seed 的 schema 否则收不到这个新参数。
	//   - list_facts：改为分页，新增 limit/before/q 入参；旧库已 seed 的空 schema 否则
	//     在工具管理页显示「无参数」，模型也拿不到这几个参数说明。
	//   - add_intent：新增 phase 入参（方法学清单标记，事实继承它计入技术覆盖度）。
	//     SeedTool 首插入only，旧库收不到新参数，模型也就不会带它。
	//   - report_finding：evidence 从可选改为必填（并更新描述写清证据门槛）。
	//     required 列表在 schema 里，旧库 rows 的 required 还是老的三个字段，
	//     只改 handler 不改 schema 的话模型仍会拿空 evidence 来调、然后被拒。
	//   - add_intent：新增 kind/review_of（复核意图）；prove_goal：描述写清 evidence
	//     闸门（unverified 漏洞会被拒）。不刷新的话旧库模型看不到这两个新参数/新约束。
	//   - report_finding（v12）：新增 reproduction_steps（P8-1 结构化复现链）与
	//     cvss_vector/impact/remediation（P8-3 结构化富化），旧库 SeedTool 首插入only
	//     收不到新参数,模型就不会就地落库,会退回在 evidence 自由文本里写复现。
	//   - report_finding（v13）：reproduction_steps 的 request/response 改为完整 RAW
	//     原始报文、expected 由 why 取代（去掉预期输出），描述写清一步一请求一截图。
	//   - report_finding（v14）：再去掉 why（不要「为什么这么做」），复现步骤只留
	//     RAW 请求/响应报文 + traffic_id 一步一图。旧库不刷新模型仍会多写 why 字段。
	//   - report_finding（v15）：impact 从「可选」改为「强烈建议填 + 按四级影响台阶核对
	//     severity」。跨库统计 107 条 finding 只有 3 条写了 impact——没有影响达成度，
	//     「报错型 SQLi」与「dump 到库的 SQLi」在数据上完全等价，severity 只能靠自述。
	//     旧库不刷新，模型仍按「可选」处理，impact 继续空着。
	//   - add_intent（v16）：phase 的取值来源从「态势 methodology.uncovered」改为
	//     「态势 catalog.phases」——方法学清单已拆成静态目录(catalog) + 动态覆盖
	//     (methodology) 两块，旧库不刷新的话模型会去找一个只剩数字和 id 数组的字段，
	//     拿不到 id=中文名 的对照，又退回按 id 字面猜手法含义。
	//   - report_finding（v17）：cvss_vector 描述补按洞类默认向量模板与「S=C 只在作用域
	//     真改变时填 / impact 仅 L1 别填 C:H」的口径（aimy-skill 判定层蒸馏 R20）。旧库
	//     SeedTool 首插入only，不刷新模型只看到「如 …/C:H/I:H/A:H」的示例，不管什么洞类
	//     都照抄全 H，报告里的 CVSS 向量与 L1/L2 影响级别对不上。
	// v18：重放/差分的描述新增 computable.arithmetic 引用纪律，旧库不刷新的话
	// 模型看不到工具已经把算式算好，仍会自己编一个「延迟明显」。
	// v19：passive_recon 摘掉 source=fofa（FOFA 配置项已移除，留着就是永远报「未配置」
	// 的死分支）；takeover_check 描述去掉「可用 JSON 覆盖指纹表」。旧库不刷新，模型
	// 仍会按旧枚举去试 fofa，白费一步。
	// v20：replay_finding_evidence 新增 gap_seconds（默认 25 = 默认做跨时间一致性），
	// 输出 temporal.verdict=frozen/drift/inconclusive。旧库不刷新，模型看不到这个入参
	// 和判据，会把 frozen 当「复现成功」直接升 L2（R23 加固）。
	// v21：set_goals 新增 acceptance（可核验验收标准），planner prove_goal 前据此对照。
	// 旧库不刷新，拆解器与运行时补目标都不会写这个字段，目标闸门这一层等于没上（R24 重审）。
	// v22：新增 waf_probe / login_check 两个 worker 工具（R25/P19-3/4），旧库不刷新就看不到。
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true, "add_intent": true, "report_finding": true, "graph_overview": true, "prove_goal": true, "replay_finding_evidence": true, "verify_control_differential": true, "node_detail": true, "passive_recon": true, "takeover_check": true, "set_goals": true, "waf_probe": true, "login_check": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] 已刷新 orchestration/platform 工具 schema 到代码默认(一次性)")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met 解绑 planner 失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedBuiltinPrompt is the shared one-shot migration for built-in agent prompts:
// flag guard → fresh-DB skip → current-default skip → append a default version →
// flip the flag even when a step fails, so a broken template can't block startup.
// Callers keep their own flag/template, so existing migration semantics stay put.
func (s *Server) reseedBuiltinPrompt(agentKey, flag, tmpl, note string) {
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		// fresh DB or missing agent: seedPrompts already wrote the current default
		_ = s.m.pg.SetSetting(flag, "true")
		return
	}
	if tmpl == "" {
		_ = s.m.pg.SetSetting(flag, "true")
		return
	}
	// Fresh DB (or user reset) already matches code default — no duplicate version.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		_ = s.m.pg.SetSetting(flag, "true")
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		// 只有成功才落 flag：失败时保持未迁移，下次启动重试。原先无条件 defer 会把
		// 一次瞬时错误（如老库缺列）变成永久跳过。
		log.Printf("[prompts] %s 提示词重刷为新默认失败: %v", agentKey, err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[prompts] %s 提示词已追加新默认版本(%s,一次性)", agentKey, note)
}

// reseedGoalsPrompt 把 goals 目标拆解器的提示词刷成【当前代码默认】——因为默认正文新增了
// 「先抽操作约束(set_constraints)再拆目标」这一步,而 SeedPromptIfEmpty 首插入only,旧库
// 已有的 version 1 收不到这步。这里用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),
// 旧的版本仍保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次;
// 以后默认再变就 bump 这个 flag。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。
func (s *Server) reseedGoalsPrompt() {
	s.reseedBuiltinPrompt("goals", "goals_prompt_acceptance_v2", agent.BuiltinPromptSeeds()["goals"], "加入抽操作约束步")
}

// reseedMainAgentPrompt 把 mainagent 提示词刷成【当前代码默认】——默认正文新增了「目标全部
// 达成后 add_intent 直投意图时,反问人是否登记为正式目标」这段引导,而 SeedPromptIfEmpty 首插入
// only,旧库已有版本收不到。用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍
// 保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次。全新库无需处理
// (SeedPromptIfEmpty 已 seed 最新默认)。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedMainAgentPrompt() {
	s.reseedBuiltinPrompt("mainagent", "mainagent_prompt_goalless_intent_v1", agent.BuiltinPromptSeeds()["mainagent"], "加入目标达成后反问建目标")
}

// reseedPlannerPrompt 把 planner 提示词刷成【当前代码默认】——v14 起开局必须先用
// （v15：第 4 步补 tactical_prior 用法的说明，配合 R23 战术先验检索层落库）
// business-risk-profiling 技能做业务画像，把 2–4 条业务风险假设写进意图 hypothesis，
// 并要求 worker 把画像记成 fact 跨轮沿用；方向决策里业务假设优先于 probe.phases 的通用手法清单。
// 早期版本还做了精简重构、「克制」降级为仅去重、深度优先于覆盖度等。
// 每次默认有实质变更就 bump 下面的 flag(当前 v17，终态经验 intent_reflections)让存量旧库再刷一次。SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理
// 【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍保留在历史里,用户若自定义过可从版本记录
// 找回。settings flag 守卫 → 只做一次。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。与
// reseedGoalsPrompt 完全同构。
func (s *Server) reseedPlannerPrompt() {
	s.reseedBuiltinPrompt("planner", "planner_prompt_memory_v19", agent.BuiltinPromptSeeds()["planner"],
		"提示词精简：字段说明去重、复核/verification 说明合并、措辞收敛（判定语义不变）")
}

// reseedWorkerPrompt 把 worker 提示词刷成【当前代码默认】——默认正文 record_fact 段删掉了「否定类结论
// 写观察+试探性读法」整句、并把 confidence(observed/inferred)与「是否穷尽本意图手段」解耦(这些易误导规划者),
// 同时把 facts 数组分条收紧为「彼此完全独立、无法归并」的极少数例外。bump flag 至 v3 让存量旧库再刷一次。
// SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理【追加一个新版本】并切过去,旧版本仍保留在历史里可找回。
// settings flag 守卫 → 只做一次。全新库无需处理。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedWorkerPrompt() {
	s.reseedBuiltinPrompt("worker", "worker_prompt_compact_v4", agent.BuiltinPromptSeeds()["worker"],
		"查上下文段收敛为 list_assets/list_findings,去掉 list_facts/node_detail/asset_neighbors")
}

// refreshReporterEvidenceToolDescriptions 把存量库里两个证据工具的描述刷到当前代码默认。
// 端到端实测发现旧描述明写「有绑定时按 binding_id 逐条读正文」，模型因此反复调
// get_finding_traffic 并去本地 data/tasks 翻产物；这里只刷描述/schema，不动绑定。
func (s *Server) refreshReporterEvidenceToolDescriptions() {
	const flag = "reporter_evidence_tool_desc_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 只尝试一次
	for _, t := range []actool.CoreTool{s.toolFindingReportContext(), s.toolGetFindingTraffic()} {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] 刷新 %s 描述失败: %v", t.Name(), err)
			return
		}
	}
	log.Printf("[tools] reporter 证据工具描述已收敛到一次取证口径")
}

// seedReporterAgent 预置一个「报告撰写」自定义 agent(builtin=false，可在 UI 编辑/删除)：
// 绑定 update_finding_report + 证据读取工具，供报告页「AI 深度撰写」显式调用。
//
// 这里【刻意不挂 report_finding 触发器】：用户口径是「报告只有我想生成时才生成」。
// 登记漏洞（report_finding）不再自动唤起 reporter 写报告——那会在用户没要求时烧 LLM。
// 报告的生成入口只有报告页那一个：模板即时编排，或人主动点选 AI 撰写。
// 存量库里旧版 seed 挂过的自动触发器由 removeReporterAutoTrigger 迁移统一删掉。
// 一次性(settings flag 守卫)：用户删掉后不再重建。
// 依赖：orchestration 工具已在本函数上方 SeedTool 入库，故绑定得上。
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 无论成功与否只尝试一次

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key 已被占用(用户手建过)——不覆盖
	}
	a, err := s.m.pg.CreateAgent("reporter", "报告撰写",
		"漏洞详细报告撰写：仅在报告页被显式调用时执行，查取证据与执行过程后写 Markdown 报告并回写。")
	if err != nil {
		log.Printf("[reporter] 创建 agent 失败: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt 失败: %v", err)
	}
	// 报告页手动会话一次只写一篇，保留 parallel/none 的运行策略与并发上限。
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] 设置触发运行策略失败: %v", err)
	}
	// 写回工具在这里绑定；证据读取链由后续 seedFindingTrafficTools /
	// seedFindingWorkflowTools / seedFindingReportContext 收敛成「一次取证 + 流量校验」。
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report",
	}); err != nil {
		log.Printf("[reporter] 绑定工具失败: %v", err)
	}
	log.Printf("[reporter] 已预置「报告撰写」agent（无自动触发器，仅报告页显式调用）")
}

// isAutoReportTrigger 判定一条触发器是不是「report_finding 自动写报告」那条。
// 判据抽成纯函数，测试可在无 postgres 的环境下直接核验删除口径。
func isAutoReportTrigger(t *db.AgentTrigger) bool {
	return t != nil && t.OnToolCall && containsFold(t.ToolNames, "report_finding")
}

// removeReporterAutoTrigger 清掉旧版 seed 挂载的「report_finding 自动写报告」触发器。
// 全新库 seedReporterAgent 已不再创建它；存量库的 reporter_agent_seed_v1 早已置 true、
// 不会再跑 seed，所以这里独立用一个 flag，把历史残留的自动触发器删掉。
//
// 只删「指向 reporter + 监听 report_finding」的 tool-call 触发器：用户自建的其它触发器
// （定时、on_finding、别的工具名）一律不动——只收回应由用户主动触发的那一条。
func (s *Server) removeReporterAutoTrigger() {
	const flag = "reporter_auto_trigger_removed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()

	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 读取触发器失败: %v", err)
		return
	}
	for _, t := range triggers {
		if !isAutoReportTrigger(t) {
			continue
		}
		if err := s.m.pg.DeleteTrigger(t.ID); err != nil {
			log.Printf("[reporter] 删除自动触发器 #%d 失败: %v", t.ID, err)
			return
		}
		log.Printf("[reporter] 已移除 report_finding 自动写报告触发器 #%d", t.ID)
	}
}

// reseedReporterPrompt 把 reporter 的提示词刷成【当前代码默认】——报告结构从九段
// 收敛为「漏洞描述 / 形成原因 / 漏洞复现流程 / 修复建议」四段主线：形成原因按数据
// 流向还原完整因果链,复现流程写前置条件 + 逐步实测叙述 + 复现结论的完整闭环。
// v4 曾要求正文直接贴 RAW 请求/响应/截图,与导出层统一的「复现步骤」证据块重复
// (同一请求出现两遍)→ v5 改回 PROSE-ONLY:正文只写流程叙述,RAW 报文与截图交给
// 系统证据块确定性生成。早期版本为复现步骤 RAW 测试包改造。
// seedReporterAgent 的 flag 在存量库早已置 true(且 SeedPromptIfEmpty 首插入only),
// 故单列一个版本 flag,用 ResetPromptToDefault 追加新版本并切过去,旧版本仍可在
// 历史里找回。settings flag 守卫 → 只做一次。全新库 SeedPromptIfEmpty 已 seed 最新。
// v6（R22 人工报告蒸馏）：复现结论要求「可复算算式」（盲注/时间/边界类写观测值与推算过程，
// 观测值须能从响应原文复推）；漏洞描述危害用可从工件导出的数量口径；修复建议按层给具体动作清单。
// v8（P1 工具链收敛）：取证步骤从 6 个旧读取工具改为一次 finding_report_context；
// 报告四段主线与复现纪律不变，只换证据入口。
// v9（端到端实测收敛）：context 自带流量预览与 work 步骤 detail_preview；写死
// 「一次取证 + 两个例外」，禁止默认逐条读正文或翻本地产物，避免跨工具拼证据。
// v10（二次实测）：context 结果曾超过 SDK 30000 字 spill 阈值，模型照指针读
// 本地文件；预算砍到阈值以下并明确「不追 spill 文件」。
// v12（交付格式收口）：反转 PROSE-ONLY——证据原文与截图直接内联进「漏洞复现流程」
// 对应步骤，不再生成独立的「复现步骤」证据块或「辅助证据」段；全文即唯一交付物。
func (s *Server) reseedReporterPrompt() {
	s.reseedBuiltinPrompt("reporter", "reporter_prompt_v12_inline_evidence", agent.ReporterDefaultPrompt,
		"一次取证 + 四段式 + 证据原文与截图内联复现流程 + 单份交付无辅助证据块")
}

// cleanupAgentAutoBind removes the residue of the deleted Agent auto-binding feature
// from existing databases: the bind_finding_traffic system tool row, the persisted
// agent_traffic_binding setting, and the reporter prompt's stale "rebind traffic"
// instructions (refreshed to the current default with a new one-time flag).
// Fresh DBs never had these, so all three steps are no-ops there.
func (s *Server) cleanupAgentAutoBind() {
	const flag = "agent_auto_bind_cleanup_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	if _, err := s.m.pg.DeleteSystemTools([]string{"bind_finding_traffic"}); err != nil {
		log.Printf("[cleanup] 删除 bind_finding_traffic 工具行失败: %v", err)
		ok = false
	}
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key='agent_traffic_binding'`); err != nil {
		log.Printf("[cleanup] 删除 agent_traffic_binding 设置失败: %v", err)
		ok = false
	}
	// Re-seed the reporter prompt under a fresh flag; reseedBuiltinPrompt keeps any
	// user-edited prompt if it already differs, so this only advances the default.
	s.reseedBuiltinPrompt("reporter", "reporter_prompt_v13_no_autobind", agent.ReporterDefaultPrompt,
		"移除自动绑定补绑话术 + 单一截断例外")
	if !ok {
		log.Printf("[cleanup] Agent 自动绑定残留清理未全部成功，下次启动重试")
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedCodeAuditPrompt 把 codeaudit 提示词刷成"扫描归平台、判断归模型"的分工模型。
//
// v2 的原因：旧提示词教模型自己调 scan_source_tree 找候选，而扫描结果当时并不落库，
// 于是每轮对话都在重复扫描、重复读同一批命中，任务页却永远是 0 条发现。现在扫描
// 是平台动作、候选落库，提示词必须改成读库 + 判定，否则模型会继续绕开真实数据。
func (s *Server) reseedCodeAuditPrompt() {
	s.reseedBuiltinPrompt("codeaudit", "codeaudit_prompt_candidate_triage_v2", agent.BuiltinPromptSeeds()["codeaudit"],
		"扫描落库 + 候选复核分工")
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 默认绑定切换
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope 默认绑定失败: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope 解绑失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] %s 从 worker 解绑失败: %v", k, err)
			return // 出错则不落 flag，下次启动重试
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: 追加 node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] 回看/详情工具补绑失败: %v", err)
		return // 出错则不落 flag，下次启动重试
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
// seedPentestDefaultBindings binds the domain execution tools to the built-in
// solo "pentest" agent so its chat-page runs can actually attack (http_request /
// session_* / job_* / nuclei / recon / takeover / race_burst / ...). Previously
// pentest only had the 6 graph tools, which left its full-solo prompt with no
// attack surface. The list is derived from WorkerTools() so it can't drift from
// code. One-shot via a settings flag: user toggle-offs after this are respected.
func (s *Server) seedPentestDefaultBindings() {
	const flag = "pentest_default_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, 32)
	for _, t := range agent.NewToolSet(nil, "").WorkerTools() {
		keys = append(keys, t.Name())
	}
	// graph/asset tools the solo agent already had — keep them bound explicitly
	// so a fresh DB matches the pre-migration state plus the new attack tools.
	keys = append(keys, "list_assets", "insert_assets", "list_findings", "list_companies", "report_finding", "get_finding_traffic")
	if err := s.m.pg.AddAgentToToolBinding("pentest", keys); err != nil {
		log.Printf("[pentest] 默认工具绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCodeauditDefaultBindings 给老库补上 codeaudit agent 的默认工具绑定。
// 一次性 flag 守卫：用户后续在 UI 改过的绑定不会被覆盖。
func (s *Server) seedCodeauditDefaultBindings() {
	// v2：审计产出改成候选清单，工具从 report_finding/list_findings 换成
	// list_audit_candidates/triage_audit_candidate。旧绑定留着会让模型继续调
	// 那两个需要探索图的工具，然后拿到"需要任务上下文"的错误。
	const flag = "codeaudit_default_bindings_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	// 先摘掉旧绑定，再补新绑定——AddAgentToToolBinding 只增不减，
	// 不摘的话旧工具会一直留在 codeaudit 的工具表里。
	for _, old := range []string{"report_finding", "list_findings"} {
		if err := s.m.pg.RemoveAgentFromTool("codeaudit", old); err != nil {
			log.Printf("[codeaudit] 摘除旧工具绑定 %s 失败: %v", old, err)
			return
		}
	}
	keys := []string{"scan_source_tree", "audit_diff", "list_audit_candidates", "triage_audit_candidate"}
	if err := s.m.pg.AddAgentToToolBinding("codeaudit", keys); err != nil {
		log.Printf("[codeaudit] 默认工具绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v5" // v5: 加入单入口目标编排工具(goal_*/regenerate_report/retest_finding/steer_task_work)（v4: P19-5 Agent 子代理）
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// 资产工具：Auto 操作平台常要看/登记资产、管理公司范围。
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
