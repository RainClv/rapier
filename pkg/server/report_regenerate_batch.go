package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// 批量补报告的两个默认值。并发 2 是「一次只烧两份额度」与「别把一条链路憋死」
// 之间的折中：reporter 单条会话通常几分钟，串行会让 20 条的缺口排到一小时后，
// 而全并发会在额度有限时一起失败、一起重试，反而更难看出是哪一步坏了。
const (
	reportRegenBatchDefaultLimit       = 20
	reportRegenBatchMaxLimit           = 50
	reportRegenBatchDefaultConcurrency = 2
	reportRegenBatchMaxConcurrency     = 4
	reportRegenBatchPumpInterval       = 2 * time.Second

	// reportRegenBatchQuickFailWindow 是「会话还没干什么就结束了」的判定窗口。
	// reporter 至少要跑几轮 LLM，写入一份报告不会在 8 秒内完成；几秒内就结束的
	// 基本都是额度耗尽/鉴权失败/model_error。真实报告通常几分钟。
	reportRegenBatchQuickFailWindow = 8 * time.Second
	// 连续这么多个会话秒退，就认为整条链路（模型配置）坏了，停止排队。
	// 用 2 而不是 1：单个漏洞证据缺失也可能快速失败，那不该连坐整批。
	reportRegenBatchQuickFailAbort = 2
)

// reportRegenBatch 是「按严重度排队补报告」的进程内队列。它只保存待启动的
// finding id 与本批次的计数，不落库：队列是运维动作的临时进度，进程重启后
// 未启动的那些仍然是「无报告」，重新点一次即可复现，落表只会多一份要对账的
// 状态（与单条重生成不落表同一理由）。
type reportRegenBatch struct {
	mu          sync.Mutex
	pending     []int64             // 待启动，已按严重度降序、时间倒序排好
	queued      map[int64]struct{}  // 本批已入队或已启动，用于去重
	active      map[int64]int64     // finding id → conversation id，仍在跑的
	activeAt    map[int64]time.Time // 会话启动时刻，用于识别「秒退」
	limit       int                 // 本批计划上限
	concurrency int
	started     int
	failed      int
	skipped     int
	quickFailed int // 启动成功但在窗口内就结束的会话数（多因额度/鉴权）
	lastErr     string
	pumping     bool // 防止两拍泵同时取走同一批名额
	looping     bool // 后台泵是否已启动

	// quickFailWindow 覆盖默认的秒退判定窗口：0 用默认值，负数关闭判定。
	// 单测里会话是瞬间「跑完」的，必须关掉；测熔断的那条再显式打开。
	quickFailWindow time.Duration

	// launch 是测试注入点：非 nil 时替代 launchQueuedReportRegen，让队列的
	// 名额分配、去重、续跑可以在不连数据库的前提下被逐条钉住。生产路径永远是
	// nil，走真实启动。
	launch func(findingID int64) (int64, error)
}

func (b *reportRegenBatch) initLocked() {
	if b.queued == nil {
		b.queued = map[int64]struct{}{}
	}
	if b.active == nil {
		b.active = map[int64]int64{}
	}
	if b.activeAt == nil {
		b.activeAt = map[int64]time.Time{}
	}
	if b.concurrency <= 0 {
		b.concurrency = reportRegenBatchDefaultConcurrency
	}
}

// reportRegenBatchRequest 是批量入口的请求体。筛选字段与列表页的筛选一一对应，
// 但这里不存在「按资产子树」：资产视图的 scope 需要先解析成资产 id 集合，
// 而批量操作要的是「我现在看到的这批缺口」，用严重度/任务/类型/关键词足够
// 覆盖；资产 scope 仍可先筛出来再逐条点（单条入口照常可用）。
type reportRegenBatchRequest struct {
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	VulnClass   string `json:"vulnclass"`
	Task        string `json:"task"`
	Query       string `json:"query"`
	ReportState string `json:"report_state"`
	Limit       int    `json:"limit"`
	Concurrency int    `json:"concurrency"`
	DryRun      bool   `json:"dry_run"`
}

// reportRegenBatchFilter 把请求翻译成候选查询条件。核心是两个「必须」：
// 只要报告有缺口（空报告或证据已变），只要 task_id/node_id 齐全——后者决定
// 这条模板能不能真的跑起来，放进 SQL 才能让「取前 N 条」的 N 是有效 N。
// report_state 显式给了 missing/stale 就按它收窄，否则两类缺口一起收。
func reportRegenBatchFilter(req reportRegenBatchRequest) db.FindingFilter {
	f := db.FindingFilter{
		Severity:       normFilter(req.Severity),
		Status:         normFilter(req.Status),
		VulnClass:      normFilter(req.VulnClass),
		TaskID:         normFilter(req.Task),
		Query:          req.Query,
		Sort:           "severity",
		RequireContext: true,
	}
	switch normFilter(req.ReportState) {
	case "missing", "stale":
		f.ReportState = normFilter(req.ReportState)
	default:
		f.ReportGap = true
	}
	return f
}

func clampReportRegenLimit(n int) int {
	if n <= 0 {
		return reportRegenBatchDefaultLimit
	}
	if n > reportRegenBatchMaxLimit {
		return reportRegenBatchMaxLimit
	}
	return n
}

func clampReportRegenConcurrency(n int) int {
	if n <= 0 {
		return reportRegenBatchDefaultConcurrency
	}
	if n > reportRegenBatchMaxConcurrency {
		return reportRegenBatchMaxConcurrency
	}
	return n
}

// enqueueReportRegens 把候选放进队列，返回本批次的初始状态与「实际新增条数」。
// 已在跑（单条入口起的会话）或已在本队列里的 id 会被跳过而不是重复排队——重复
// 排队的后果是同一个漏洞被写两份报告，后一份覆盖前一份。
//
// added 单独返回而不是由调用方用 len(ids)-skipped 反推：skipped 会在队列空闲
// 开新一轮时被清零，反推在「上一轮有跳过 + 本轮是新一轮」时会算出比实际大的数。
func (s *Server) enqueueReportRegens(ids []int64, limit, concurrency int) (reportRegenBatchStatus, int) {
	b := &s.reportBatch
	b.mu.Lock()
	defer b.mu.Unlock()
	b.initLocked()
	// 队列空闲时开新一轮：started/failed/skipped 是「本批」的计数，跨轮累计
	// 会让第二轮一上来就显示「已起 4 个」，看着像上一批没清干净。上一批还在
	// 跑（active 非空）时保持累计，因为那确实是同一条队列在追加。
	if len(b.pending) == 0 && len(b.active) == 0 {
		b.started, b.failed, b.skipped, b.lastErr = 0, 0, 0, ""
		b.quickFailed = 0
	}
	b.limit = limit
	b.concurrency = concurrency
	added := 0
	for _, id := range ids {
		if _, ok := b.queued[id]; ok {
			b.skipped++
			continue
		}
		if s.reportRegenInFlight(id) > 0 {
			b.skipped++
			continue
		}
		b.queued[id] = struct{}{}
		b.pending = append(b.pending, id)
		added++
	}
	return b.statusLocked(), added
}

type reportRegenBatchStatus struct {
	Pending     int    `json:"pending"`
	Active      int    `json:"active"`
	Started     int    `json:"started"`
	Failed      int    `json:"failed"`
	Skipped     int    `json:"skipped"`
	QuickFailed int    `json:"quick_failed"`
	Limit       int    `json:"limit"`
	Concurrency int    `json:"concurrency"`
	LastError   string `json:"last_error,omitempty"`
}

func (b *reportRegenBatch) statusLocked() reportRegenBatchStatus {
	return reportRegenBatchStatus{
		Pending:     len(b.pending),
		Active:      len(b.active),
		Started:     b.started,
		Failed:      b.failed,
		Skipped:     b.skipped,
		QuickFailed: b.quickFailed,
		Limit:       b.limit,
		Concurrency: b.concurrency,
		LastError:   b.lastErr,
	}
}

// reportRegenBatchStatus 返回队列快照（供 GET report-regens 一并下发）。
func (s *Server) reportRegenBatchStatus() reportRegenBatchStatus {
	b := &s.reportBatch
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.queued == nil && b.pending == nil && b.active == nil {
		return reportRegenBatchStatus{}
	}
	return b.statusLocked()
}

// pumpReportRegenBatch 是队列的唯一推进点：先回收已经跑完的名额，再在并发窗口
// 内取走待启动项。它同时被两处调用——HTTP 入口启动第一波，以及后台每两秒一拍。
// 幂等、可重入，靠 b.pumping 保证同一时刻只有一拍在分配名额。
func (s *Server) pumpReportRegenBatch(pg *db.DB) {
	b := &s.reportBatch
	b.mu.Lock()
	b.initLocked()
	launch := b.launch
	if launch == nil && pg == nil {
		b.mu.Unlock()
		return
	}
	if b.pumping {
		b.mu.Unlock()
		return
	}
	// 回收：会话结束（chatBusy 释放）后登记自动失效，这里把名额还回来。
	// 已经不在跑的 finding 也从 queued 里摘掉，让它能进入下一批。
	//
	// 顺带判定「秒退」：启动成功但活得比窗口还短，说明会话根本没跑起来（额度
	// 耗尽、鉴权失败、model_error），而不是这个漏洞的报告写不出来。这种失败在
	// started 里是记成「已启动」的，只报 started=N/failed=0 会让用户对着一个
	// 显示成功的按钮、看着一堆没变的徽标。连续两条就熔断，别把剩余几十条也
	// 变成一堆注定失败的会话。
	window := b.quickFailWindow
	if window == 0 {
		window = reportRegenBatchQuickFailWindow
	}
	for id := range b.active {
		if s.reportRegenInFlight(id) == 0 {
			if startedAt, ok := b.activeAt[id]; ok && window > 0 && time.Since(startedAt) < window {
				b.quickFailed++
				b.lastErr = fmt.Sprintf("漏洞 #%d 的会话在 %s 内结束（多为模型额度/鉴权失败），未写入报告",
					id, time.Since(startedAt).Round(time.Second))
			}
			delete(b.active, id)
			delete(b.activeAt, id)
			delete(b.queued, id)
		}
	}
	if b.quickFailed >= reportRegenBatchQuickFailAbort && len(b.pending) > 0 {
		abandoned := len(b.pending)
		for _, id := range b.pending {
			delete(b.queued, id)
		}
		b.pending = nil
		b.failed += abandoned
		b.lastErr = fmt.Sprintf("连续 %d 个会话都在 %s 内结束（多为模型额度/鉴权失败），已停止排队并放弃剩余 %d 条",
			b.quickFailed, window.Round(time.Second), abandoned)
		log.Printf("[report-regen-batch] aborted: %s", b.lastErr)
	}
	free := b.concurrency - len(b.active)
	if free <= 0 || len(b.pending) == 0 {
		b.mu.Unlock()
		return
	}
	n := free
	if n > len(b.pending) {
		n = len(b.pending)
	}
	batch := append([]int64(nil), b.pending[:n]...)
	b.pending = b.pending[n:]
	b.pumping = true
	// 先占位再启动：否则启动过程中的一拍会看到 active 未含这些 id，算出空余名额
	// 并把后面的项提前放出来，突破并发上限。
	for _, id := range batch {
		b.active[id] = 0
		b.activeAt[id] = time.Now()
	}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		b.pumping = false
		b.mu.Unlock()
	}()

	for _, id := range batch {
		var convID int64
		var err error
		if launch != nil {
			convID, err = launch(id)
		} else {
			convID, err = s.launchQueuedReportRegen(pg, id)
		}
		b.mu.Lock()
		if err != nil {
			delete(b.active, id)
			delete(b.activeAt, id)
			delete(b.queued, id)
			b.failed++
			b.lastErr = fmt.Sprintf("漏洞 #%d：%v", id, err)
			log.Printf("[report-regen-batch] launch %d: %v", id, err)
		} else {
			b.active[id] = convID
			b.started++
		}
		b.mu.Unlock()
	}
}

// launchQueuedReportRegen 在真正启动前重新读一次 finding 并复查前置条件。
// 队列可能活到几十秒之后，期间漏洞被删、任务解绑、reporter 被停用都可能发生；
// 与其把这些情况留成一个「起了但立刻失败」的会话，不如在这一步记一条失败原因。
func (s *Server) launchQueuedReportRegen(pg *db.DB, findingID int64) (int64, error) {
	f, err := pg.GetFinding(findingID)
	if err != nil {
		return 0, err
	}
	if f == nil {
		return 0, errors.New("漏洞已不存在")
	}
	if f.TaskID == nil || *f.TaskID <= 0 || f.NodeID == nil || *f.NodeID <= 0 {
		return 0, errors.New("缺少 task/node 上下文")
	}
	a, err := pg.GetAgentByKey(ReporterAgentKey)
	if err != nil {
		return 0, err
	}
	if a == nil || !a.Enabled {
		return 0, errors.New("reporter 未启用")
	}
	return s.launchReportRegen(pg, f, a)
}

// startReportRegenBatchLoop 懒启动后台泵。只在第一次真正入队时起一个 goroutine，
// 之后常驻、每两秒推进一次；队列空闲时它只做一次加锁与几次 map 遍历。
func (s *Server) startReportRegenBatchLoop(pg *db.DB) {
	ctx := s.ctx
	if ctx == nil {
		return
	}
	b := &s.reportBatch
	b.mu.Lock()
	if b.looping {
		b.mu.Unlock()
		return
	}
	b.looping = true
	b.mu.Unlock()

	go func() {
		ticker := time.NewTicker(reportRegenBatchPumpInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.pumpReportRegenBatch(pg)
			}
		}
	}()
}

// regenerateFindingReportsBatch 按当前筛选批量补报告：候选按严重度降序取前
// limit 条，放进队列，由后台泵维持 concurrency 个并发会话。
//
// dry_run=true 只回候选数，让前端在确认框里给出真实数字——「点确认后才发现
// 0 条」是最容易被当成故障的体验。
func (s *Server) regenerateFindingReportsBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req reportRegenBatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "bad request body: "+err.Error())
		return
	}
	limit := clampReportRegenLimit(req.Limit)
	concurrency := clampReportRegenConcurrency(req.Concurrency)
	filter := reportRegenBatchFilter(req)

	rows, total, err := pg.ListFindingsPage(filter, 1, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.DryRun {
		writeJSON(w, http.StatusOK, map[string]any{
			"candidates":  total,
			"limit":       limit,
			"concurrency": concurrency,
			"dry_run":     true,
		})
		return
	}
	if total == 0 || len(rows) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"candidates":  total,
			"queued":      0,
			"concurrency": concurrency,
			"batch":       s.reportRegenBatchStatus(),
		})
		return
	}
	if _, code, msg := s.reportRegenPrerequisites(pg); code != 0 {
		writeErr(w, code, msg)
		return
	}

	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	// 先回收上一批已结束的名额，再入队：否则「上一批刚跑完、用户立刻又点一次」
	// 会因为 active 里还留着未回收的条目而被当成同一轮，计数继续累计。
	s.pumpReportRegenBatch(pg)
	_, added := s.enqueueReportRegens(ids, limit, concurrency)
	s.startReportRegenBatchLoop(pg)
	s.pumpReportRegenBatch(pg)

	// 只回一份快照（pump 之后的最新值）。早先这里同时下发 enqueue 时的 status，
	// 两份计数互相矛盾（一边 pending=2/active=0，一边 pending=0/active=2），
	// 前端取哪份都像是队列没跑起来。
	writeJSON(w, http.StatusAccepted, map[string]any{
		"candidates":  total,
		"queued":      added,
		"skipped":     len(ids) - added,
		"concurrency": concurrency,
		"batch":       s.reportRegenBatchStatus(),
	})
}
