package server

// P19-5：把 internal/norma/subagent 的隔离子代理接进产品链路。
//
// 接线形态：一个 host 工具 "Agent"（与 spawn_task 正交）。spawn_task 异步建任务行、
// 有独立 planner/worker 与台账；Agent 是同步的进程内子代理——它复用父任务的 store
// 与 provider，跑一段隔离上下文，只把最终文本交回父模型。两者不互相替代。
//
// 预算与台账：subagent.run 的 childCtx 从调用 ctx 派生，父 ctx 上挂的 *llmrec.Spend、
// task id、session 自动被继承，所以金额计入同一账本（防拆任务刷预算）。这里只额外
// 打一个 worker lane 标签 subagent-<type>，让 usage 明细能单独筛出子代理开销。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/norma/harness"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/permission"
	"github.com/RainClv/rapier/internal/norma/subagent"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/llmrec"
)

// subagentDefaultMaxDepth 是产品侧递归上限。显式传入，不依赖 subagent 的零值回退，
// 这样工具描述里写的层数与实际执行一致。
const subagentDefaultMaxDepth = 3

// subagentExcludedTools 是子代理不得继承的工具：跨任务编排工具会让进程内子代理
// 绕过任务级预算与台账（server/budget.go 的「按任务不按 run」口径），正是要防的
// 拆任务刷预算。subagent 自身不建任务行，因此这些工具对它无意义且有害。
var subagentExcludedTools = map[string]bool{
	"spawn_task": true,
	"pause_task": true,
	"list_tasks": true,
}

// subagentDefs 从 agents 表装配子代理定义。只取启用的 agent；prompt 用可编辑模板
// （PromptOverride 的原文，渲染变量对子代理无意义，故取模板原文），再补一条身份
// 说明。MaxTurns/RunSecs 直接沿用 agent 表，墙钟预算在 run 时按任务 deadline 夹逼。
func (s *Server) subagentDefs() map[string]subagent.Definition {
	out := map[string]subagent.Definition{}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	rows, err := s.m.pg.ListAgents()
	if err != nil {
		log.Printf("[subagent] 读取 agents 失败: %v", err)
		return out
	}
	for _, a := range rows {
		if !a.Enabled {
			continue
		}
		prompt := a.Description
		if agent.PromptOverride != nil {
			if tmpl, ok := agent.PromptOverride(a.Key); ok && strings.TrimSpace(tmpl) != "" {
				prompt = tmpl
			}
		}
		out[a.Key] = subagent.Definition{
			Description: a.Description,
			Prompt:      []string{prompt},
			MaxTurns:    a.MaxTurns, // 轮数走 Definition；墙钟走 Config.MaxDuration
		}
	}
	return out
}

// toolSubagent 组装 "Agent" host 工具。工具本身是静态对象，但装配所需的
// provider/store/预算都在 Run 时从 ctx 解析——hostTools() 是进程启动时调用的，
// 那时既没有任务也没有 provider pin。
func (s *Server) toolSubagent() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Agent",
		Description: "调用一个隔离的子代理完成一段自包含的子任务，只把最终文本交回（适用于需要独立上下文、避免大段中间输出污染主上下文的场景）。子代理与当前任务共享预算与台账，不能新建子任务。",
		Prompt:      "agent_type 取 agents 表里已启用的 agent key（如 planner / worker / pentest）；用 list_llm_profiles 无关，子代理沿用当前任务的配置。",
		Schema: objSchema(map[string]any{
			"agent_type": strParam("子代理类型：见可用 agent_type 列表"),
			"prompt":     strParam("交给子代理的子任务描述"),
		}, "agent_type", "prompt"),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed() // 子代理内部工具仍走各自的权限门
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				AgentType string `json:"agent_type"`
				Prompt    string `json:"prompt"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			if strings.TrimSpace(in.Prompt) == "" {
				return actool.Errorf("prompt 不能为空"), nil
			}
			// 定义动态读取：agent 的启用状态、prompt 模板、轮数随时可在 UI 改，
			// 启动时缓存会让改动要重启才生效，与 provider 的动态解析口径不一致。
			defs := s.subagentDefs()
			if _, ok := defs[in.AgentType]; !ok {
				return actool.Errorf(fmt.Sprintf("未知或未启用的 agent_type %q；可用：%s", in.AgentType, strings.Join(defKeys(defs), ", "))), nil
			}

			// 任务上下文：taskID 决定 provider pin、store 与会话，缺失时（chat/pentest
			// 独立会话）退化为全局 provider，子代理仍能跑，只是不写任务图。
			ri := agent.RunInfoFrom(ctx)
			taskID := ri.TaskID
			var prov llm.Provider
			var parentTools *actool.Registry
			var maxDuration time.Duration
			if taskID > 0 && s.m != nil && s.m.pg != nil {
				a, _ := s.m.pg.GetAgentByKey(in.AgentType)
				if task, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
					if id := effectiveProfile(s, task); id > 0 {
						if p, _, ok := s.providerForProfile(id); ok {
							prov = p
						}
					}
					if task.Store != nil {
						parentTools = subagentParentTools(task.Store)
					}
					if a != nil && a.RunSecs > 0 {
						maxDuration = agent.SubagentMaxDuration(ctx, time.Duration(a.RunSecs)*time.Second)
					} else {
						maxDuration = agent.SubagentMaxDuration(ctx, 0)
					}
				}
			}
			if prov == nil {
				prov, _, _ = s.globalProvider()
			}
			if prov == nil {
				return actool.Errorf("LLM 未配置：子代理无法启动"), nil
			}
			if parentTools == nil {
				// 无任务 store（chat/solo 会话）时给一套不挂 store 的域工具，handler 内部
				// 对 nil store 有 guard；宿主若需要写回，应在任务态调用。
				parentTools = subagentParentTools(nil)
			}

			// 台账 lane：金额仍走 ctx 上继承的同一个 Spend；这里只把 worker 标签
			// 改写为 subagent-<type>，usage 明细可单独筛出子代理开销。
			childCtx := llmrec.WithWorker(ctx, "subagent-"+in.AgentType)
			cfg := subagent.Config{
				Provider:    prov,
				ParentTools: parentTools,
				Agents:      defs,
				MaxDepth:    subagentDefaultMaxDepth,
				// CanUseTool 留 nil：不臆造审批门。permission.Evaluate 在只读/规则命中
				// 时自动放行，需要人工确认而无 handler 时拒绝——不放宽 HITL 底线。
				Hooks:       subagentHooks(ctx),
				MaxDuration: maxDuration,
			}
			text, err := subagent.Run(childCtx, cfg, in.AgentType, in.Prompt, "")
			if err != nil {
				log.Printf("[subagent] type=%s task=%d 失败: %v", in.AgentType, taskID, err)
				return actool.Errorf("子代理执行失败: " + err.Error()), nil
			}
			return actool.Text(text), nil
		},
	})
}

// effectiveProfile 解析子代理该用的 LLM profile：任务 pin（含当前生效配置）优先，
// 否则回退全局激活配置。子代理是父任务的一部分，不应私自切模型。
func effectiveProfile(s *Server, task *Task) int64 {
	if task.ActiveLLMProfileID != nil && *task.ActiveLLMProfileID > 0 {
		return *task.ActiveLLMProfileID
	}
	if task.LLMProfileID != nil && *task.LLMProfileID > 0 {
		return *task.LLMProfileID
	}
	return 0
}

// subagentParentTools 构建子代理可继承的父工具集：任务域工具全量继承（handler 内
// 按 nil store 自行 guard），但剔除跨任务编排工具，防止子进程绕过任务级预算。
func subagentParentTools(ts *db.ExplorationStore) *actool.Registry {
	all := agent.NewToolSet(ts, "subagent").AllDomainTools()
	kept := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if subagentExcludedTools[t.Name()] {
			continue
		}
		kept = append(kept, t)
	}
	return actool.NewRegistry(kept...)
}

// subagentHooks 返回可注入的 hooks；当前产品链路没有可在 ctx 上透传的 HookRunner，
// 保留扩展点但不臆造，避免把父的 steer/idlestop 钩子错接到子代理上。
func subagentHooks(context.Context) harness.HookRunner { return nil }

func defKeys(m map[string]subagent.Definition) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
