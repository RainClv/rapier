package server

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/RainClv/rapier/pkg/db"
)

// ReporterAgentKey 是撰写详细报告的 Agent。它不由用户下发任务，而是被动触发：
// 要么 report_finding 之后的工具触发器自动起会话，要么走本文件的手动重生成入口。
const ReporterAgentKey = "reporter"

// reporterRegenerateTools 是「写一份报告」最少需要的工具集。缺少任何一个都意味着
// 手动重生成必然半途而废（拿不到上下文，或写不进库），因此启动前逐项校验并给出
// 具体缺哪个，而不是起一个只会空转的会话。
var reporterRegenerateTools = []string{
	"finding_report_context",
	"get_finding_traffic",
	"bind_finding_traffic",
	"update_finding_report",
}

// reporterRegenerateMessage 构造手动重生成的用户消息（报告页 AI 显式触发生成时走这条）。
// 取证纪律是「一次 finding_report_context 取全证据 + 两个例外 + 四段 PROSE-ONLY +
// 必传 evidence_version」，开头交代「这是人主动要求的重写」以及是否已有旧报告：
// 有旧报告时要明确要求以当前证据重写，而不是把旧正文润色一遍。
func reporterRegenerateMessage(taskID, nodeID int64, findingName string, hadReport bool) string {
	var b strings.Builder
	b.WriteString("【用户手动要求重新生成该漏洞的详细报告】\n")
	if findingName != "" {
		fmt.Fprintf(&b, "漏洞: %s\n", findingName)
	}
	fmt.Fprintf(&b, "任务 id: %d\n探索节点 id: %d（update_finding_report 的 finding_id 用它）\n\n", taskID, nodeID)
	if hadReport {
		b.WriteString("该漏洞已有一份旧报告，本次要求**按当前证据重写并整段覆盖**。不要照抄或润色旧正文；旧报告里的数字、结论与措辞都可能已经过时。\n\n")
	} else {
		b.WriteString("该漏洞目前没有报告，本次要求从零撰写。\n\n")
	}
	b.WriteString("第一步且通常唯一一次取证：调用 finding_report_context(task_id, finding_node_id)，它一次给全节点详情、finding 记录、evidence_version、流量绑定/预览与 work 步骤回显片段。")
	b.WriteString("之后直接写报告：你没有被授予 traffic_search / traffic_get，也不要用 Bash 读本地产物——证据只能来自这次返回的绑定清单与预览。")
	b.WriteString("只有两个例外：① 某条流量预览 *_truncated=true 且是核心证明，按 binding_id 用 get_finding_traffic 分段读那一条；")
	b.WriteString("② 确需补绑新流量（ID 必须已由 context 或上报者明确给出），调 bind_finding_traffic 后必须重新 get_finding_traffic 取最新 version。")
	b.WriteString("最后 update_finding_report(finding_id=探索节点 id, report, evidence_version=context 的 version；补绑则用重读的 version) 保存。")
	b.WriteString("报告固定四段：漏洞描述 / 形成原因 / 漏洞复现流程 / 修复建议；证据原文与截图直接内联进复现流程对应步骤，全文即唯一交付物，不另起证据/辅助证据章节，也不写「以下流程对应本漏洞已绑定的 N 条流量」这类套话。")
	b.WriteString("证据不足以支撑某段时如实写明「未验证」，不要虚构请求响应或复现结果。")
	return b.String()
}

// reportRegenInFlight 返回该漏洞正在跑的手动重生成会话 id，没有则返回 0。
// 正在跑 = 登记过会话 && 该会话的 busyKey 仍被占用；会话一结束 chatBusy 就被清掉，
// 登记随之失效，所以这里不需要额外的清理任务，也不会把「跑完了」误判成「进行中」。
func (s *Server) reportRegenInFlight(findingID int64) int64 {
	s.reportRegenMu.Lock()
	convID := s.reportRegen[findingID]
	s.reportRegenMu.Unlock()
	if convID == 0 {
		return 0
	}
	s.chatMu.Lock()
	busy := s.chatBusy[s.convBusyKey(convID)]
	s.chatMu.Unlock()
	if busy {
		return convID
	}
	s.reportRegenMu.Lock()
	if s.reportRegen[findingID] == convID {
		delete(s.reportRegen, findingID)
	}
	s.reportRegenMu.Unlock()
	return 0
}

// reportRegenPrerequisites 校验「现在能不能写报告」：reporter 存在且启用、
// 四个必需工具都启用并绑到它、有可用的 ChatAgent、服务没在停。code=0 表示通过，
// 否则 code/message 可直接回给前端。单条与批量入口共用这一套判据——两个入口
// 对「能不能写」给出不同答案会让人以为批量坏了。
func (s *Server) reportRegenPrerequisites(pg *db.DB) (a *db.Agent, code int, msg string) {
	a, err := pg.GetAgentByKey(ReporterAgentKey)
	if err != nil {
		return nil, 500, err.Error()
	}
	if a == nil || !a.Enabled {
		return nil, 409, "报告撰写 Agent 不存在或未启用，请先在 Agent 管理中启用 reporter"
	}
	for _, key := range reporterRegenerateTools {
		t, err := pg.GetTool(key)
		if err != nil {
			return nil, 500, err.Error()
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return nil, 409, "请为报告撰写 Agent 启用并绑定工具：" + key
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return nil, 503, s.chatUnavailableReason()
	}
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, 503, "服务正在停止"
	}
	return a, 0, ""
}

// launchReportRegen 真正开跑一次重生成：建 reporter 会话、写入带全部作业条件的
// 首条消息、置忙、登记单飞标记，最后把这一轮丢到后台。调用方负责前置校验和
// 「已在跑」判定；这里不再重复判断，也不返回业务错误——只剩数据库失败。
func (s *Server) launchReportRegen(pg *db.DB, f *db.DBFinding, a *db.Agent) (int64, error) {
	title := fmt.Sprintf("报告重生成 · #%d", *f.NodeID)
	if name := strings.TrimSpace(f.Name); name != "" {
		title += " " + truncRunes(name, 24)
	}
	c, err := pg.CreateConversation(a.Key, title, nil)
	if err != nil {
		return 0, err
	}
	// 列表查询不取 report 正文，HasReport 才是那一路的唯一判据；单条入口拿到的是
	// 完整行，两者都要能正确区分「重写旧报告」和「从零撰写」。
	hadReport := f.HasReport || strings.TrimSpace(f.Report) != ""
	msg := finalTriggerMessage(triggeredRun{
		taskID:   *f.TaskID,
		taskDesc: f.TaskDescription,
		message:  reporterRegenerateMessage(*f.TaskID, *f.NodeID, f.Name, hadReport),
	})
	ua := db.Activity{Worker: a.Key, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}
	if _, err := pg.AppendConvActivity(c.ID, ua); err != nil {
		log.Printf("[report-regen] append user msg failed: %v", err)
	}
	// 手动重生成意味着「重新给一次机会」：清掉该节点的结构校验失败计数，否则上一次
	// 触发留下的计数会让首份不合规的产出直接被放行（本该退回并给修正清单）。
	s.clearReportLintFailure(*f.NodeID)

	// 顺序很关键：先把会话置忙，再登记单飞标记。反过来的话，登记已存在但 busy
	// 还没置上的一瞬间会被 reportRegenInFlight 判成「跑完了」并清掉登记，同一漏洞
	// 就能在这条缝里被并发重生成两份。
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()

	s.reportRegenMu.Lock()
	s.reportRegen[f.ID] = c.ID
	s.reportRegenMu.Unlock()

	s.runConversation(c, msg, busyKey)
	return c.ID, nil
}

// startFindingReportRegenerate 手动为某个已有漏洞重新生成详细报告：建一个 reporter
// 会话、把取证与保存要求写进首条消息、立即返回会话 id 让前端跳转。
//
// 为什么不像 retester 那样落一张表：重生成是幂等的运维动作，会话本身就是进度载体
// （transcript 留在 /chat?c=），报告写没写进 findings.report 才是结果判据。落表只会
// 多一份需要与 findings 对账的状态。进程内单飞 + 「按钮变生成中并链接会话」足够。
func (s *Server) startFindingReportRegenerate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	// reporter 的取证完全依赖这两个 id：finding_report_context 用 task_id +
	// finding_node_id 定位，保存也用节点 id 映射回 finding。缺一个就无法重生成，
	// 与其起一个注定失败的会话，不如把原因说清楚。
	if f.TaskID == nil || *f.TaskID <= 0 {
		writeErr(w, 409, "该漏洞没有关联任务，reporter 缺少取证上下文（finding_report_context 需要 task_id），无法重新生成报告")
		return
	}
	if f.NodeID == nil || *f.NodeID <= 0 {
		writeErr(w, 409, "该漏洞缺少探索节点 id，无法定位证据，不能重新生成报告")
		return
	}
	a, code, msg := s.reportRegenPrerequisites(pg)
	if a == nil {
		writeErr(w, code, msg)
		return
	}
	// 重复点击不是错误：返回已经在跑的那个会话，前端据此把按钮切成「生成中」并
	// 链接过去。用 200 而不是 409，避免前端把幂等行为当成失败弹红。
	if convID := s.reportRegenInFlight(id); convID > 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"conversation_id": convID,
			"finding_id":      id,
			"task_id":         *f.TaskID,
			"finding_node_id": *f.NodeID,
			"already_running": true,
		})
		return
	}

	convID, err := s.launchReportRegen(pg, f, a)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"conversation_id": convID,
		"finding_id":      id,
		"task_id":         *f.TaskID,
		"finding_node_id": *f.NodeID,
	})
}

// listFindingReportRegens 返回当前仍在跑的手动重生成会话（finding_id → conversation_id）。
//
// 前端不能只信自己内存里的「生成中」标记：会话可能几秒内就因额度/鉴权失败结束，
// 也可能跑几分钟后写完报告。轮询这个端点即可同时得到两件事——哪些还在跑，以及
// 「我刚发起的那条不在集合里了」= 该刷新列表看报告了。顺带把已结束的登记清掉。
func (s *Server) listFindingReportRegens(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	s.reportRegenMu.Lock()
	ids := make([]int64, 0, len(s.reportRegen))
	for findingID := range s.reportRegen {
		ids = append(ids, findingID)
	}
	s.reportRegenMu.Unlock()

	regens := make(map[string]int64, len(ids))
	for _, findingID := range ids {
		if convID := s.reportRegenInFlight(findingID); convID > 0 {
			regens[strconv.FormatInt(findingID, 10)] = convID
		}
	}
	// batch 与 regens 一起下发：前端既要「哪些还在跑」（regens），也要「队列里
	// 还剩几条、这一批起了几条」（batch）。批量跑的时候队列会自己续跑，用户
	// 关掉页面再回来，靠这个字段就能知道那一次批量还在不在进行。
	writeJSON(w, http.StatusOK, map[string]any{
		"regens": regens,
		"batch":  s.reportRegenBatchStatus(),
	})
}

// truncRunes caps s to n runes (no ellipsis) for titles whose budget is counted
// in characters.
func truncRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
