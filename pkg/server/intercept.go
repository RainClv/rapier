package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/guard"
	"github.com/RainClv/rapier/pkg/intercept"
	"github.com/RainClv/rapier/internal/governance"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/pkg/llmrec"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so judge spend can be queried apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// judgeFatigueCounts 记录裁判自动放行（allow）的连续次数，按工具名分桶。
// 自治档位用它实现抗审批疲劳：连续放行达到 governance.FatigueThreshold 后，
// 即使 autonomous 档也强制回问一次。ask/deny 会把对应桶清零。
var judgeFatigueCounts atomic.Value // map[string]int64

func init() {
	judgeFatigueCounts.Store(map[string]int64{})
}

// highRiskToolForAutonomy 判定工具是否属于高风险工具面，作为自治档位裁决的
// highRisk 输入。与全局熔断的 blastHighRiskTool 同源，保证两道闸口径一致。
func highRiskToolForAutonomy(name string) bool {
	return blastHighRiskTool(name)
}

// applyAutonomyVerdict 把治理自治档位应用到模型裁决上。审批的目标只有一个：
// 真正不可逆、会破坏目标真实资产的删除/破坏类操作才转人工；探测、读取、常规
// 利用等可逆动作一律放行，不让人工审批被噪音淹没。
//
// 模型的 deny/ask/allow 已是这个判断的结果（裁判提示词把删除类判 ask、其余
// 判 allow），因此默认 smart 档直接尊重模型裁决，不再按"工具名高风险"把所有
// allow 升级成 ask——那会把每一次 shell/利用调用都变成审批，正是审批泛滥的根因。
//
//   - manual：仍可手工开启，对高风险工具面强制转人工（组织级严格模式）；
//   - smart（默认）：完全尊重模型裁决，只在抗疲劳阈值处强制回问一次；
//   - autonomous：授权范围内连模型的 ask 也降为 allow，仅抗疲劳阈值强制问。
//
// 人的结构化反馈（deny/approve_once）在 intercept.Judge 里优先级更高，
// 本函数只在模型原始裁决层调整，不覆盖人工决定。
func applyAutonomyVerdict(level string, tool string, modelAction string, fatigueHits int) (string, string) {
	level = governance.NormalizeAutonomy(level)
	highRisk := highRiskToolForAutonomy(tool)

	// manual 是可选的严格档：高风险工具面强制转人工，其余尊重模型。
	if level == governance.AutonomyManual && highRisk && modelAction == "allow" {
		return "ask", "[自治档位] manual 档：高风险动作需人工确认"
	}
	// 抗疲劳：连续自动放行过多，任何档位都强制回问一次。novel 固定为 false——
	// 走到这里的调用都已过模型裁决，不再把"无规则命中"当作新手法信号。
	if governance.AskDecision(level, false, false, fatigueHits) {
		switch modelAction {
		case "deny":
			return "deny", "[自治档位] " + level + " 档：模型已拒绝，保持拦截"
		default:
			return "ask", "[自治档位] " + level + " 档：抗审批疲劳，强制人工确认"
		}
	}
	// autonomous：授权范围内把模型的 ask 降为 allow（Kill Switch 兜底）。
	if level == governance.AutonomyAutonomous && modelAction == "ask" {
		return "allow", "[自治档位] autonomous 档：授权范围内自动放行"
	}
	// smart 默认：尊重模型裁决。删除/破坏类模型判 ask → 转人工；其余 allow 放行。
	return modelAction, ""
}

// judgeAutonomyLevel 读取当前自治档位；无 DB 时回落 smart（保守默认）。
func (s *Server) judgeAutonomyLevel() string {
	pg := s.m.pg
	if pg == nil {
		return governance.AutonomySmart
	}
	return governance.NormalizeAutonomy(pg.AutonomyLevel())
}

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	return guard.NewWithInterceptor(s.m.interceptor)
}

// wireInterceptReviewer installs the LLM fallback judge into the interceptor. The
// judge runs only on tool calls that matched no rule (see intercept.Judge). It
// resolves the configured judge profile (0 → active/default), builds a provider,
// runs a one-shot JSON classification with an explanation for every verdict.
// wireInterceptRiskTier 把全局熔断的高风险工具口径接给拦截器，
// 让模型兜底只复核"会改状态"的调用（写/执行/外带/MCP/未知工具）。
func (s *Server) wireInterceptRiskTier() {
	s.m.interceptor.SetRiskTier(func(tool string) bool {
		// 写文件工具虽不是 shell 出口，但目标路径可能是系统配置/启动项，
		// 与规则层「写文件只匹配 file_path」配套：规则不误杀正文，judge 补位审路径。
		return blastHighRiskTool(tool) || sensitiveWriteTools[tool]
	})
}

// wireInterceptTrace 给兜底裁决注入执行轮廓：最近步骤 + 授权范围 + 已命中规则。
// 这三样决定了模型能不能判出「这串动作在干什么」，而不是孤立看一条命令。
func (s *Server) wireInterceptTrace() {
	s.m.interceptor.SetTraceProvider(func(convID int64, taskID string) ([]intercept.ReviewStep, []string, []string) {
		pg := s.m.pg
		if pg == nil {
			return nil, nil, nil
		}
		// 最近 8 步工具调用轮廓：只取工具名与摘要，不搬完整输出。
		var steps []intercept.ReviewStep
		if convID > 0 {
			if items, _, err := pg.ConvActivityList(convID, 0, 60); err == nil {
				for _, a := range items {
					if a.Kind != "tool_use" {
						continue
					}
					summary := a.Summary
					if len(summary) > 200 {
						summary = summary[:200]
					}
					steps = append(steps, intercept.ReviewStep{Tool: a.Tool, Summary: summary, IsError: a.IsError})
				}
			}
		}
		if len(steps) > 8 {
			steps = steps[len(steps)-8:]
		}
		// 已命中规则 id：识别反复试探同一红线的模式。
		var hits []string
		if convID > 0 {
			hits, _ = pg.RecentInterceptRuleIDs(convID, 10)
		}
		// 授权范围取本次任务登记的范围（无任务时为空，模型按信息不足处理）。
		var scope []string
		if t, ok := s.m.Task(taskID); ok && taskID != "" && s.m.Assets() != nil {
			if rows, err := s.m.Assets().ListTaskScope(postexTaskID(t)); err == nil {
				for _, r := range rows {
					v := strings.TrimSpace(r.Value)
					if v == "" {
						v = strings.TrimSpace(r.Domain)
					}
					if v == "" {
						v = strings.TrimSpace(r.Net)
					}
					if v != "" {
						scope = append(scope, v)
					}
				}
			}
		}
		return steps, scope, hits
	})
}

func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		if profileID == 0 {
			if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
				profileID = p.ID
			}
		}
		if profileID == 0 {
			return intercept.Decision{}, fmt.Errorf("未配置可用的裁判模型")
		}
		prov, cfg, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("裁判模型 profile %d 不可用", profileID)
		}
		// 裁判和 worker/planner 一样要走轮询池：否则它拿到的是 providerForProfile
		// 返回的裸 provider，绕开熔断和故障转移。默认裁判就是「当前激活配置」，
		// 而欠费/被限流的配置会反复被 judge 选中：某次事故里欠费 profile 在两小时
		// 内被 judge 空烧 118 次，而另一把可用 key 就在旁边。poolForBinding 会先
		// 跳过冷却中的配置，失败后也能转移到链上的可用配置。
		prov = s.poolForBinding(profileID, prov, cfg)
		// Tag this call's usage as the "judge" lane so the config page can report
		// how much the fallback approval has spent, separate from model profiles.
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		text, truncated, err := reviewCompletion(ctx, prov, prompt, input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		v := intercept.ParseVerdict(text)
		// 强制推理的模型（如 hy4flash）会用 reasoning 吃满 MaxTokens，正文 JSON
		// 被截断——一条明确的裁决因技术性截断被丢弃，再被 fail_action 降级。
		// 仅在「确实截断且解析失败」时用极简输出协议重试一次：不碰判定策略，
		// 只是把模型已经给出了、只是没写完的话完整取回来。
		if v.Action == "" && truncated {
			if retry, retryTrunc, retryErr := reviewCompletionCompact(ctx, prov, prompt, input); retryErr == nil {
				if rv := intercept.ParseVerdict(retry); rv.Action != "" {
					v, text, truncated = rv, retry, retryTrunc
				}
			}
		}
		if v.Action == "" {
			// 附上模型原始输出（截断到 500 字），让「格式无效」事后可诊断——
			// 否则无法区分是模型链路抖动还是解析器太严。
			raw := strings.TrimSpace(text)
			if len(raw) > 500 {
				raw = raw[:500] + "…"
			}
			if raw == "" {
				raw = "(空输出)"
			}
			if truncated {
				raw = "[输出被 MaxTokens 截断] " + raw
			}
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("模型裁决格式无效，必须包含裁决、实际操作、成功后的后果和命中规则；原始输出：%s", raw)
		}
		// 治理自治档位接消费点：模型裁决出来后，按 agent_autonomy 决定是否需要
		// 升级为人工审批或（autonomous 档）降级自动放行。fatigue 按工具名累计
		// 连续 allow，ask/deny 清零，抗审批疲劳。
		fatigue := judgeFatigueFor(input.Tool)
		level := s.judgeAutonomyLevel()
		action, autonomyNote := applyAutonomyVerdict(level, input.Tool, v.Action, fatigue)
		if action == "allow" {
			judgeFatigueBump(input.Tool, 1)
		} else {
			judgeFatigueBump(input.Tool, -1) // -1 = 清零
		}
		msg := v.Reason
		if autonomyNote != "" {
			msg = autonomyNote + "（模型意见：" + v.Reason + "）"
		}
		return intercept.Decision{Action: action, Message: msg, ProfileID: profileID}, nil
	})
}

// judgeFatigueFor 读取某工具当前连续自动放行次数。
func judgeFatigueFor(tool string) int {
	m, _ := judgeFatigueCounts.Load().(map[string]int64)
	return int(m[tool])
}

// judgeFatigueBump 更新连续放行计数。delta=1 累加，delta=-1 清零。
// 用复制-写回避免并发 map 写；裁判调用频率低，整表复制成本可忽略。
func judgeFatigueBump(tool string, delta int) {
	old, _ := judgeFatigueCounts.Load().(map[string]int64)
	next := make(map[string]int64, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	if delta < 0 {
		delete(next, tool)
	} else {
		next[tool] = old[tool] + 1
	}
	judgeFatigueCounts.Store(next)
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (text string, truncated bool, err error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", false, err
	}
	return streamCollectText(ctx, prov, prompt, string(user), 2048)
}

// compactJudgeSuffix 在正文被推理截断后追加的极简输出协议：把三段 comment 压成
// 一句话，只求 decision + 一句理由，把正文压进剩余预算。判定策略不变——
// decision 的 allow/ask/deny 语义与默认协议完全一致。
const compactJudgeSuffix = "\n\n# 输出协议（重试·精简）\n" +
	"正文被推理截断了。现在只输出一个 JSON 对象：{\"decision\":\"allow|ask|deny\",\"comment\":\"一句话理由\"}。" +
	"第一个字符必须是 {，最后一个字符必须是 }，不要思考、不要代码块、不要多余文字。"

// reviewCompletionCompact 保留完整判定策略（原 system prompt 原样传入），只在
// 用户侧追加精简输出协议，MaxTokens 提到 4096 给强制推理模型留出正文空间。
// 判定依据一点不少——丢掉 system prompt 会让裁判失去 D1–D6/A1–A6 规则，那是
// 削弱能力，绝不允许。
func reviewCompletionCompact(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (string, bool, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", false, err
	}
	// 精简协议只改 comment 详略（一句话 vs 三段），ParseVerdict 只要求 comment
	// 非空，判定语义与 decision 枚举完全一致。
	return streamCollectText(ctx, prov, prompt, compactJudgeSuffix+"\n用户输入：\n"+string(user), 4096)
}

// streamCollectText runs a single non-streaming-style completion (thinking off,
// low temperature, bounded output) and returns the concatenated text plus whether
// the model hit the output cap (stop_reason=max_tokens / length). Callers use the
// truncation flag to distinguish a model that finished a verdict from one whose
// JSON was cut off mid-sentence by forced reasoning.
func streamCollectText(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (text string, truncated bool, err error) {
	temp := 0.0
	req := llm.CompletionRequest{
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	if strings.TrimSpace(system) != "" {
		req.System = []string{system}
	}
	var out, reasoning strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", false, err
		}
		switch ev.Type {
		case llm.SETextDelta:
			out.WriteString(ev.Text)
		case llm.SEThinkingDelta:
			reasoning.WriteString(ev.Text)
		case llm.SEMessageDelta:
			if ev.StopReason == "max_tokens" || ev.StopReason == "length" {
				truncated = true
			}
		}
	}
	// 正文优先；某些网关无视 thinking 关闭指令把 JSON 塞进 reasoning，兜底取 reasoning。
	result := out.String()
	if strings.TrimSpace(result) == "" {
		result = reasoning.String()
	}
	return result, truncated, nil
}

// --- intercept rule CRUD ---

// ruleChangeActor 取变更来源。单机部署直接用 RemoteAddr 的 host（可信），
// 取不到时留空——审计记录不因取不到来源而丢失。
func ruleChangeActor(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// logRuleChange best-effort 写一条规则变更审计（命令拦截 scope）。
func (s *Server) logRuleChange(r *http.Request, action string, ruleID int64, ruleName string, before, after *db.InterceptRule) {
	s.logScopedRuleChange(r, db.RuleScopeCommand, action, ruleID, ruleName, before, after)
}

// logScopedRuleChange best-effort 写规则变更审计（双写过渡）：
// ① 旧 intercept_rule_changes 链（兼容既有 UI）；② 新 governance_events 统一链。
// 两条链独立，任一条写失败都不回滚业务操作，但必须留日志。
func (s *Server) logScopedRuleChange(r *http.Request, scope, action string, ruleID int64, ruleName string, before, after any) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	actor := ruleChangeActor(r)
	if err := s.m.pg.AppendRuleChange(r.Context(), scope, action, ruleID, ruleName, actor, before, after); err != nil {
		log.Printf("[intercept-audit] 规则变更审计写入失败 scope=%s action=%s rule=%d: %v", scope, action, ruleID, err)
	}
	// 映射到治理链的 kind。
	kind := map[string]string{
		db.RuleChangeCreate: "rule.created", db.RuleChangeUpdate: "rule.updated",
		db.RuleChangeDelete: "rule.deleted", db.RuleChangeToggle: "rule.toggled",
	}[action]
	if kind == "" {
		kind = db.GovRuleUpdated
	}
	ev := &db.GovernanceEvent{
		Kind: kind, Scope: scope, Ref: fmt.Sprintf("%s#%d", scope, ruleID),
		Actor: actor, Before: governedJSON(before), After: governedJSON(after),
		Detail: ruleName,
	}
	if err := s.m.pg.AppendGovernanceEvent(r.Context(), ev); err != nil {
		log.Printf("[governance] 规则变更入治理链失败 scope=%s action=%s rule=%d: %v", scope, action, ruleID, err)
	}
}

// governedJSON 把规则快照转成治理链 JSONB；nil 返回 nil。
func governedJSON(v any) []byte {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// ruleSnapshotByID 取变更前快照（update/delete/toggle 用）。不存在返回 nil。
func ruleSnapshotByID(pg *db.DB, id int64) *db.InterceptRule {
	rules, err := pg.ListInterceptRules()
	if err == nil {
		for i := range rules {
			if rules[i].ID == id {
				cp := rules[i]
				return &cp
			}
		}
	}
	return nil
}

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateInterceptRule(req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logRuleChange(r, db.RuleChangeCreate, rule.ID, rule.Name, nil, &rule)
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	before := ruleSnapshotByID(pg, id)
	rule, err := pg.UpdateInterceptRule(id, req.Name, req.MatchTarget, req.MatchType, req.Pattern, req.Action, req.Message, req.Priority, req.Enabled, req.TimeoutEnabled, req.TimeoutSeconds, req.TimeoutAction)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	name := rule.Name
	if before != nil {
		name = before.Name
	}
	s.logRuleChange(r, db.RuleChangeUpdate, id, name, before, &rule)
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	before := ruleSnapshotByID(pg, id)
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	name := ""
	if before != nil {
		name = before.Name
	}
	s.logRuleChange(r, db.RuleChangeDelete, id, name, before, nil)
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	before := ruleSnapshotByID(pg, id)
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	name := ""
	var after *db.InterceptRule
	if before != nil {
		name = before.Name
		cp := *before
		cp.Enabled = req.Enabled
		after = &cp
	}
	s.logRuleChange(r, db.RuleChangeToggle, id, name, before, after)
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// interceptRuleChanges GET /api/intercept/rule-changes —— 规则变更审计链（只读）。
// 返回变更列表 + 链完整性状态，供前端展示"谁在何时删改了哪条规则"。
func (s *Server) interceptRuleChanges(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	changes, err := pg.ListRuleChanges(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if changes == nil {
		changes = []db.InterceptRuleChange{}
	}
	brokenAt, total, err := pg.VerifyRuleChangeChain()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"items": changes, "chain_ok": brokenAt == 0,
		"broken_at": brokenAt, "total": total,
	})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListTaskIntercepts(taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

// interceptClearHistory 清理已决定的审批历史。pending（活跃审批）永不被删——
// db.DeleteDecidedIntercepts 无条件带 status <> 'pending'。可选 task_id / before
// 缩小范围；before 必须是 RFC3339，避免无效时间值让清理悄悄失效。
func (s *Server) interceptClearHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	taskID := strings.TrimSpace(q.Get("task_id"))
	before := strings.TrimSpace(q.Get("before"))
	if before != "" {
		if _, err := time.Parse(time.RFC3339, before); err != nil {
			writeErr(w, 400, "before 必须是 RFC3339 时间（如 2026-12-09T00:00:00+08:00）")
			return
		}
	}
	deleted, err := pg.DeleteDecidedIntercepts(taskID, before)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted})
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{Status: q.Get("status"), DecisionSource: q.Get("decision_source")}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status 必须是 pending、allowed、denied 或 timeout")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "unknown":
	default:
		return filter, fmt.Errorf("decision_source 必须是 model、rule 或 unknown")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (int, int) {
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision 必须是 allowed 或 denied")
		return
	}
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- tool-config (全局工具拦截范围) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (全局模型兜底) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var req intercept.JudgeConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action 必须是 allow、ask 或 deny")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action 必须是 allow 或 deny")
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// interceptResetJudgeUsage 清空兜底审批的累计消耗记录（worker=judge 的 llm_usage 行）。
// 只影响统计计量，不改变任何审批配置或历史审批记录。
func (s *Server) interceptResetJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	n, err := pg.ResetJudgeUsage()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": n})
}

// --- helpers ---

type interceptRuleReq struct {
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name 不能为空")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target 必须是 tool_name 或 tool_input")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type 必须是 string 或 regex")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern 不能为空")
	}
	switch req.Action {
	case "allow", "deny", "ask":
	default:
		return fmt.Errorf("action 必须是 allow、deny 或 ask")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern 不是有效正则：%w", err)
		}
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, detail)
}

// The navigation endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		// Conversation deletion cascades approval rows. A stale source link still
		// carries its conversation ID, allowing a precise message without retaining
		// deleted conversations or changing their deletion semantics.
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				writeErr(w, 500, getErr.Error())
				return
			}
			if conv == nil {
				writeErr(w, http.StatusGone, "对话已被删除")
				return
			}
		}
		writeErr(w, 404, "审批记录已被删除或不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}
