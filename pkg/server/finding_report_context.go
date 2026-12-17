package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// findingReportContextPreviewBudget bounds one context call's traffic evidence.
// The report body is prose-only (RAW blocks are generated deterministically at
// export), so the model only needs enough of each binding to tell whether the
// captured exchange actually supports the finding.
const (
	// Keep one context call under the SDK's 30000-char spill threshold. When a
	// tool result spills, the model chases the pointer with Bash/Read — exactly
	// the cross-tool stitching this tool exists to remove.
	findingReportContextMaxBindings = 4
	findingReportContextPreviewSize = 700
	// Work-step previews carry the actual command/response fragments needed for
	// the causal chain. Without them the model falls back to reading local
	// data/tasks artifacts, which is exactly the cross-tool stitching P1 removed.
	findingReportContextStepPreviewSize = 350
	findingReportContextMaxWorkSteps    = 10
)

// findingReportContextClip keeps a bounded preview with an explicit truncation
// marker so the model can tell when a step/exchange needs the drill-down exception.
func findingReportContextClip(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf(" …（已截断，共 %d 字）", len(r))
}

// findingReportContextTools is a host tool: it deliberately takes an explicit
// task_id + finding_node_id because reporter runs as a triggered chat session
// without task RunInfo. The node id is the first line of report_finding's
// return ("finding recorded: <id>"), so the model never has to juggle the
// independent finding_id just to gather evidence.
func (s *Server) findingReportContextTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolFindingReportContext()}
}

func (s *Server) toolFindingReportContext() actool.CoreTool {
	return roTool("finding_report_context",
		"一次读取漏洞写报告所需的全部上下文：用 task_id + finding_node_id（report_finding 返回的第一行数字）定位；内部解析独立 finding_id，返回节点详情、finding 记录、证据 version、已绑定流量清单与正文预览、以及产出该漏洞的 work 步骤摘要与关键回显片段。只读，不访问目标。这是写报告的默认且通常唯一的取证调用：流量预览与 work 回显片段已足够写正文，不要用 get_finding_traffic / traffic_get / 本地文件去逐条补读；仅当预览标记截断且那段是核心证明，或需要补绑新流量时，才走对应例外。保存报告时把返回的 evidence_version 原样传给 update_finding_report（补绑后必须先重读 get_finding_traffic 取最新 version）。",
		objSchema(map[string]any{
			"task_id":         strParam("漏洞所属任务的 id（触发上下文的「任务: #<id>」）"),
			"finding_node_id": map[string]any{"type": "integer", "description": "report_finding 返回形如 finding recorded: <id> 的探索节点 id；不是 JSON 里的 finding_id"},
		}, "task_id", "finding_node_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID        string          `json:"task_id"`
				FindingNodeID json.RawMessage `json:"finding_node_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			taskID := strings.TrimSpace(a.TaskID)
			if taskID == "" {
				return actool.Errorf("task_id 必填"), nil
			}
			task, ok := s.m.Task(taskID)
			if !ok || task == nil {
				return actool.Errorf("task 不存在: " + taskID), nil
			}
			nodeID := parseProfileID(a.FindingNodeID)
			if nodeID <= 0 {
				return actool.Errorf("finding_node_id 无效"), nil
			}
			node, err := task.Store.GetNodeWithSources(nodeID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if node == nil || node.Kind != db.KindFinding {
				return actool.Errorf("finding_node_id 不是本任务的漏洞节点"), nil
			}
			findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
			if err != nil || findingID <= 0 {
				return actool.Errorf("找不到该节点对应的漏洞记录"), nil
			}
			f, err := s.m.pg.GetFinding(findingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if f == nil || f.TaskID == nil || strconv.FormatInt(*f.TaskID, 10) != task.ID {
				return actool.Errorf("漏洞与任务不匹配"), nil
			}

			out := map[string]any{
				"task": map[string]any{
					"id":          task.ID,
					"description": task.Description,
					"goal":        task.Goal,
				},
				"finding_node_id": nodeID,
				"finding_id":      findingID,
				"context_note":    "本结果已按预算裁剪：节点证据 + 流量预览 + work 步骤片段足够写报告。若结果被系统标记已落盘（spill），不要读 data/sessions 下的输出文件；缺失处如实标注未验证。",
			}

			tsx := agent.NewToolSet(task.Store, "orchestrator")
			if s.m.Assets() != nil {
				tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
			}
			nd, err := tsx.NodeDetailTool().Call(ctx, json.RawMessage(fmt.Sprintf(`{"id":%d}`, nodeID)), nil)
			if err != nil || nd.IsError {
				return actool.Errorf("读取节点详情失败: " + nd.Flatten()), nil
			}
			var detail map[string]any
			if err := json.Unmarshal([]byte(nd.Flatten()), &detail); err != nil {
				return actool.Errorf("节点详情解析失败: " + err.Error()), nil
			}
			out["node_detail"] = detail

			out["finding"] = map[string]any{
				"id":                 f.ID,
				"node_id":            f.NodeID,
				"task_id":            f.TaskID,
				"vulnclass":          f.VulnClass,
				"name":               f.Name,
				"severity":           f.Severity,
				"summary":            f.Summary,
				"evidence":           f.Evidence,
				"worker":             f.Worker,
				"asset_ids":          f.AssetIDs,
				"status":             f.Status,
				"verification":       f.Verification,
				"verification_note":  f.VerificationNote,
				"cvss_vector":        f.CVSSVector,
				"impact":             f.Impact,
				"remediation":        f.Remediation,
				"reproduction_steps": f.ReproductionSteps,
				"created_at":         f.CreatedAt,
			}

			trafficOut := map[string]any{
				"version":        int64(0),
				"report_version": f.ReportEvidenceVersion,
				"bindings":       []any{},
				"note":           "空清单正常：TCP/非 HTTP 漏洞或未采集时，依据文字证据写报告，不为补包重新探测。",
			}
			ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if ft != nil {
				trafficOut["version"] = ft.Version
				trafficOut["report_version"] = ft.ReportVersion
				if len(ft.Bindings) > 0 {
					trafficOut["note"] = "按 position 顺序使用；预览用于核实证据，正文叙述不要重复贴 RAW。预览足以判定，不要遍历 binding 逐条读正文；仅当 previews 里 *_truncated=true 且那段是核心证明时才分段读取。"
					bindings := make([]any, 0, len(ft.Bindings))
					store := s.evidenceStore()
					limit := len(ft.Bindings)
					if limit > findingReportContextMaxBindings {
						limit = findingReportContextMaxBindings
					}
					for i, b := range ft.Bindings {
						item := map[string]any{
							"binding_id":        strconv.FormatInt(b.ID, 10),
							"role":              b.Role,
							"note":              b.Note,
							"position":          b.Position,
							"url":               b.Snapshot.URL,
							"method":            b.Snapshot.Method,
							"status":            b.Snapshot.Status,
							"req_len":           b.Snapshot.ReqLen,
							"resp_len":          b.Snapshot.RespLen,
							"source_traffic_id": b.Snapshot.SourceTrafficID,
						}
						if store != nil && i < limit {
							previews := map[string]any{}
							if p, e := readEvidencePreview(store, b.Snapshot, "request", 0, findingReportContextPreviewSize); e == nil {
								previews["request"] = p.Content
								previews["request_truncated"] = p.Truncated
							}
							if p, e := readEvidencePreview(store, b.Snapshot, "response", 0, findingReportContextPreviewSize); e == nil {
								previews["response"] = p.Content
								previews["response_truncated"] = p.Truncated
							}
							item["previews"] = previews
						}
						bindings = append(bindings, item)
					}
					trafficOut["bindings"] = bindings
					if len(ft.Bindings) > limit {
						trafficOut["preview_omitted"] = len(ft.Bindings) - limit
					}
				}
			}
			out["evidence_version"] = trafficOut["version"]
			out["traffic"] = trafficOut
			out["writeback"] = map[string]any{
				"tool":             "update_finding_report",
				"finding_id":       nodeID,
				"evidence_version": trafficOut["version"],
				"note":             "若调用 bind_finding_traffic 补绑流量，必须重新 get_finding_traffic 取最新 version；仅分段读正文不改变 version，直接用这里的 evidence_version 写报告即可。",
			}

			related := map[string]any{
				"intent_id": int64(0),
				"trace":     nil,
				"note":      "未找到 intent --yields--> finding 边，无法自动定位产出该漏洞的 work。",
			}
			if edges, e := task.Store.EdgesTouching([]int64{nodeID}); e == nil {
				for _, edge := range edges {
					if edge.Rel == db.RelYields && edge.To == nodeID {
						related["intent_id"] = edge.From
						delete(related, "note")
						break
					}
				}
			}
			if intentID, _ := related["intent_id"].(int64); intentID > 0 {
				trace, e := tsx.GetWorkerTraceTool().Call(ctx,
					json.RawMessage(fmt.Sprintf(`{"intent_id":%d,"limit":%d}`, intentID, findingReportContextMaxWorkSteps)), nil)
				if e == nil && !trace.IsError {
					var parsed map[string]any
					if json.Unmarshal([]byte(trace.Flatten()), &parsed) == nil {
						// The trace tool only returns <=100-char summaries, and
						// ActivityTrace* deliberately omits detail. Fetch the real
						// step bodies by id (same drill-down get_worker_trace uses)
						// so the reporter can write the causal chain from this one
						// call instead of reading local data/tasks artifacts.
						if steps, ok := parsed["steps"].([]any); ok {
							ids := make([]int64, 0, len(steps))
							for _, raw := range steps {
								step, ok := raw.(map[string]any)
								if !ok {
									continue
								}
								if id, _ := strconv.ParseInt(fmt.Sprint(step["step_id"]), 10, 64); id > 0 {
									ids = append(ids, id)
								}
							}
							if len(ids) > findingReportContextMaxWorkSteps {
								ids = ids[:findingReportContextMaxWorkSteps]
							}
							if acts, ae := task.Store.ActivityByIDsWithSources(ids); ae == nil {
								byID := make(map[int64]db.Activity, len(acts))
								for i := range acts {
									byID[acts[i].ID] = acts[i]
								}
								for _, raw := range steps {
									step, ok := raw.(map[string]any)
									if !ok {
										continue
									}
									id, _ := strconv.ParseInt(fmt.Sprint(step["step_id"]), 10, 64)
									if a, ok := byID[id]; ok && a.Detail != "" {
										step["detail_preview"] = findingReportContextClip(a.Detail, findingReportContextStepPreviewSize)
									}
								}
							}
						}
						related["trace"] = parsed
						related["note"] = "steps 的 detail_preview 是关键命令与回显片段，足够还原发现与验证过程；不要读本地 data/tasks 产物或翻其他轨迹工具。"
					}
				}
			}
			out["related_work"] = related
			return jsonResult(out)
		})
}

// seedFindingReportContext makes the new tool available on existing databases,
// binds it to reporter only, and removes the old read tools the reporter prompt
// no longer uses. get_finding_traffic / bind_finding_traffic stay: traffic
// binding still needs a fresh version read after bind_finding_traffic.
func (s *Server) seedFindingReportContext() {
	const flag = "finding_report_context_v1"
	t := s.toolFindingReportContext()
	schema, _ := json.Marshal(t.InputSchema())
	defaultBindings, _ := json.Marshal([]string{"reporter"})
	// SeedTool is first-insert-only: fresh DBs get the reporter binding here;
	// existing rows keep whatever the user configured.
	if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, defaultBindings); err != nil {
		log.Printf("[tools] seed finding_report_context 失败: %v", err)
		return
	}
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	// These two tools still point at the old read chain in pre-P1 rows; refresh
	// their code defaults once so the model is told to use finding_report_context
	// and the returned finding_id instead.
	for _, dep := range []actool.CoreTool{s.toolGetFindingTraffic(), s.toolBindFindingTraffic()} {
		depSchema, _ := json.Marshal(dep.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(dep.Name(), dep.Description(), depSchema); err != nil {
			log.Printf("[tools] 刷新 %s 描述失败: %v", dep.Name(), err)
			ok = false
		}
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"finding_report_context", "get_finding_traffic", "bind_finding_traffic", "update_finding_report",
	}); err != nil {
		log.Printf("[tools] 绑定 reporter 证据工具失败: %v", err)
		ok = false
	}
	drop := []string{
		"get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}
	for _, key := range drop {
		if err := s.m.pg.RemoveAgentFromTool("reporter", key); err != nil {
			log.Printf("[tools] reporter 解绑 %s 失败: %v", key, err)
			ok = false
		}
	}
	if !ok {
		log.Printf("[tools] reporter 证据链收敛未全部成功，下次启动重试")
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] reporter 证据工具已收敛到 finding_report_context + 流量/版本校验")
}

// unbindReporterTrafficProbe 把 traffic_search / traffic_get 从 reporter 解绑。
//
// 实测（会话 #833，2026-11-28）reporter 拿到 finding_report_context 后仍做了
// traffic_search 23 次 + traffic_get 18 次：预览预算不够让模型安心，而「有工具
// 可调」的诱惑强过提示词里的「不要」。结果是取证发散、token 暴涨，并在写完之前
// 耗尽模型配额，产出空报告。
//
// P1 收敛（seedFindingReportContext）解绑了 6 个节点/轨迹读取工具，却漏了这两个
// 流量探测工具——它们并不在「两个例外」里（例外只有：预览截断读单条
// get_finding_traffic；补绑后重读取 version）。reporter 的角色是写报告，不是
// 再探测或再检索：需要新证据时由 worker 绑定，reporter 只能使用 context 给出的
// 已绑定清单。worker / pentest 的绑定保持不变。
// refreshReporterReportToolDescription 把存量库里 update_finding_report 的工具描述
// 刷成四段口径。旧描述仍写着「概述 / 影响与危害 / 复现步骤 / 证据 PoC / 修复建议」，
// 与 reporter 提示词 v11 互相矛盾——模型两个都看，很容易照旧描述写九段。
func (s *Server) refreshReporterReportToolDescription() {
	const flag = "reporter_update_report_desc_inline_v12"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	t := s.toolUpdateFindingReport()
	schema, _ := json.Marshal(t.InputSchema())
	if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
		log.Printf("[tools] 刷新 update_finding_report 描述失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] update_finding_report 描述已统一为四段式 + 证据内联复现流程")
}

func (s *Server) unbindReporterTrafficProbe() {
	const flag = "reporter_unbind_traffic_probe_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, key := range []string{"traffic_search", "traffic_get"} {
		if err := s.m.pg.RemoveAgentFromTool("reporter", key); err != nil {
			log.Printf("[tools] reporter 解绑 %s 失败: %v", key, err)
			ok = false
		}
	}
	if !ok {
		log.Printf("[tools] reporter 流量探测工具解绑未全部成功，下次启动重试")
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] reporter 已解绑 traffic_search/traffic_get：取证只走 finding_report_context")
}
