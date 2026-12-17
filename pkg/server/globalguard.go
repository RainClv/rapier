package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// P0-2 全局 Kill Switch + 爆炸半径预算。
//
// 与任务级 exec_mode / 金额 / token 预算的分工：那些约束单个任务，本文件约束
// 整个后端。一旦熔断，所有工具调用在 PreToolUse 最前面被挡下，在途工作同步撤销。
//
// 状态全部落在 settings KV 表而不是内存：熔断是持久状态，进程重启后不能悄悄
// 恢复成"没熔断 / 额度满额"。开关默认关闭、预算默认 0（不限），关闭时钩子直接
// 透传，存量任务与旧 API 行为逐字节不变。

const (
	settingKillSwitchEnabled  = "kill_switch_enabled"
	settingKillSwitchReason   = "kill_switch_reason"
	settingKillSwitchTripped  = "kill_switch_tripped"
	settingBlastHighRiskCalls = "blast_high_risk_calls"
	settingBlastOutboundReq   = "blast_outbound_requests"
	settingBlastOutboundSec   = "blast_outbound_seconds"
	settingBlastHighRiskUsed  = "blast_high_risk_calls_used"
	settingBlastOutboundUsed  = "blast_outbound_requests_used"
	settingBlastWindowStart   = "blast_window_start"
)

// globalGuardRuntime 是进程级单例。锁只保护内存里的引用与单次配置读改写的串行化；
// 真正的持久化在 settings 表，进程重启后由 loadGlobalGuardConfig 重新取回。
type globalGuardRuntime struct {
	mu sync.Mutex
	pg *db.DB
	m  *Manager
	e  *Engine
}

var globalGuard globalGuardRuntime

func initGlobalGuard(m *Manager, e *Engine) {
	if m == nil {
		return
	}
	globalGuard.mu.Lock()
	defer globalGuard.mu.Unlock()
	globalGuard.pg = m.pg
	globalGuard.m = m
	globalGuard.e = e
}

// globalGuardConfig 是一次判定所需的全部持久化状态。任何读取失败都按"未配置"
// 处理——fail-closed 指的是熔断后不放行，不是 DB 抖动时把所有任务都打死。
type globalGuardConfig struct {
	enabled       bool
	tripped       bool
	reason        string
	highRiskLimit int64
	outboundLimit int64
	secondsLimit  float64
	highRiskUsed  int64
	outboundUsed  int64
	windowStart   int64
}

func ggIntSetting(pg *db.DB, key string) int64 {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func ggFloatSetting(pg *db.DB, key string) float64 {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return 0
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f < 0 {
		return 0
	}
	return f
}

func loadGlobalGuardConfig(pg *db.DB) globalGuardConfig {
	c := globalGuardConfig{
		enabled:       pg.GetBool(settingKillSwitchEnabled, false),
		tripped:       pg.GetBool(settingKillSwitchTripped, false),
		highRiskLimit: ggIntSetting(pg, settingBlastHighRiskCalls),
		outboundLimit: ggIntSetting(pg, settingBlastOutboundReq),
		secondsLimit:  ggFloatSetting(pg, settingBlastOutboundSec),
		highRiskUsed:  ggIntSetting(pg, settingBlastHighRiskUsed),
		outboundUsed:  ggIntSetting(pg, settingBlastOutboundUsed),
		windowStart:   ggIntSetting(pg, settingBlastWindowStart),
	}
	if v, ok, err := pg.GetSetting(settingKillSwitchReason); err == nil && ok {
		c.reason = strings.TrimSpace(v)
	}
	return c
}

// blastHighRiskTools 复用 exec_mode 已经维护好的能力表，避免再维护第二份
// "危险工具"清单。未登记工具（MCP / Skill / 自定义）按外部工具同样计入。
func blastHighRiskTool(name string) bool {
	return execShellTools[name] || execExploitTools[name] ||
		strings.HasPrefix(name, "mcp__") || !execKnownTool(name)
}

// blastOutboundTool 是会从工具侧发出 HTTP 请求的能力。Bash/curl 走 shell，
// 已计入高风险；这里只统计平台自己的出站工具，避免同一个动作重复计费。
func blastOutboundTool(name string) bool {
	switch name {
	case "http_request", "session_login", "web_fetch", "web_search":
		return true
	}
	return false
}

func globalGuardBlockPrompt(c globalGuardConfig) string {
	reason := c.reason
	if reason == "" {
		reason = "管理员触发全局熔断"
	}
	return "【全局熔断·工具未执行】" + reason +
		"。本次调用没有执行，请停止探测并结束本轮；新的测试需要管理员解除熔断后再发起。"
}

// ggDecision 是"给定配置与工具，下一步该做什么"的纯判定结果。把判定与持久化
// 分开，是为了让熔断口径能在没有 PostgreSQL 的环境里完整单测：DB 只负责把
// 这些增量写回 settings，不参与任何"该不该拦"的判断。
type ggDecision struct {
	block     bool
	prompt    string
	trip      string // 非空 = 需要触发全局熔断
	incHigh   bool
	incOut    bool
	setWindow bool
}

func globalGuardDecide(c globalGuardConfig, name string, now int64) ggDecision {
	if !c.enabled {
		return ggDecision{}
	}
	if c.tripped {
		return ggDecision{block: true, prompt: globalGuardBlockPrompt(c)}
	}
	trip := func(reason string) ggDecision {
		return ggDecision{block: true, trip: reason,
			prompt: globalGuardBlockPrompt(globalGuardConfig{reason: reason})}
	}

	high := c.highRiskLimit > 0 && blastHighRiskTool(name)
	out := c.outboundLimit > 0 && blastOutboundTool(name)
	// 窗口时长从第一次出站调用起算；首次调用只记起点，不把这段极短的时间算超限。
	if c.secondsLimit > 0 && blastOutboundTool(name) {
		if c.windowStart <= 0 {
			return ggDecision{setWindow: true, incOut: out}
		}
		if float64(now-c.windowStart) > c.secondsLimit {
			return trip(fmt.Sprintf("出站时长上限 %.0f 秒已到点", c.secondsLimit))
		}
	}
	if high && c.highRiskUsed >= c.highRiskLimit {
		return trip(fmt.Sprintf("高风险调用次数已达上限 %d", c.highRiskLimit))
	}
	if out && c.outboundUsed >= c.outboundLimit {
		return trip(fmt.Sprintf("出站请求数已达上限 %d", c.outboundLimit))
	}
	return ggDecision{incHigh: high, incOut: out}
}

// globalGuardBeforeTool 是 PreToolUse 链的最前置检查。开关关闭或守卫未初始化时
// 原样放行；熔断状态的检查先于任何工具分类，保证 fail-closed。
func globalGuardBeforeTool(name string) (string, bool) {
	globalGuard.mu.Lock()
	defer globalGuard.mu.Unlock()
	pg := globalGuard.pg
	if pg == nil {
		return "", false
	}
	c := loadGlobalGuardConfig(pg)
	d := globalGuardDecide(c, name, time.Now().Unix())
	if d.trip != "" {
		globalGuardTripLocked(d.trip, "")
	}
	if d.block {
		return d.prompt, true
	}
	write := func(key, value string, what string) {
		if err := pg.SetSetting(key, value); err != nil {
			log.Printf("[global-guard] %s落盘失败（本次仍放行）: %v", what, err)
		}
	}
	if d.setWindow {
		write(settingBlastWindowStart, strconv.FormatInt(time.Now().Unix(), 10), "窗口起点")
	}
	if d.incHigh {
		write(settingBlastHighRiskUsed, strconv.FormatInt(c.highRiskUsed+1, 10), "高风险计数")
	}
	if d.incOut {
		write(settingBlastOutboundUsed, strconv.FormatInt(c.outboundUsed+1, 10), "出站计数")
	}
	return "", false
}

// globalGuardTripLocked 置位熔断并撤销在途工作。调用方必须持有 globalGuard.mu。
func globalGuardTripLocked(reason, taskID string) {
	pg := globalGuard.pg
	if pg == nil {
		return
	}
	if v, ok, err := pg.GetSetting(settingKillSwitchTripped); err == nil && ok && (v == "true" || v == "1") {
		return // 已经熔断，不重复暂停一轮任务
	}
	// B04：熔断标志是「重启不回满」的持久化锚点，写失败绝不能静默——否则本轮
	// 暂停了任务、重启后标志却丢失，等于熔断被悄悄撤销。这里 fail-safe：写失败
	// 仍继续暂停在途任务（宁可多停不可漏停），但用 ERROR 日志留下可追的痕迹。
	if err := pg.SetSetting(settingKillSwitchReason, reason); err != nil {
		log.Printf("[global-guard] ERROR 熔断原因落库失败: %v", err)
	}
	if err := pg.SetSetting(settingKillSwitchTripped, "true"); err != nil {
		log.Printf("[global-guard] ERROR 熔断标志落库失败（重启后可能丢失熔断态）: %v", err)
	}
	log.Printf("[global-guard] 熔断触发：%s", reason)
	recordGlobalGuardEvent(taskID, db.RunEventKillSwitch, reason)

	m, e := globalGuard.m, globalGuard.e
	if m == nil || e == nil {
		return
	}
	for _, id := range m.ActiveTaskIDs() {
		e.Pause(id, agent.AbortKillSwitch)
		recordGlobalGuardEvent(id, db.RunEventKillSwitch, "scope=task reason="+reason)
	}
}

func recordGlobalGuardEvent(taskID, kind, detail string) {
	pg := globalGuard.pg
	if pg == nil {
		return
	}
	if err := pg.InsertRunEvent(&db.RunEvent{TaskID: taskID, Kind: kind, Detail: detail}); err != nil {
		log.Printf("[global-guard] 事件入账失败: %v", err)
	}
}

// globalGuardTrip 由管理端显式触发。关闭开关时不生效，避免误点把存量任务全停了。
func globalGuardTrip(reason, taskID string) error {
	globalGuard.mu.Lock()
	defer globalGuard.mu.Unlock()
	if globalGuard.pg == nil {
		return fmt.Errorf("全局守卫未初始化")
	}
	if !globalGuard.pg.GetBool(settingKillSwitchEnabled, false) {
		return fmt.Errorf("全局 Kill Switch 未启用")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "管理员触发全局熔断"
	}
	globalGuardTripLocked(reason, taskID)
	return nil
}

// globalGuardReset 解除熔断并清零计数。只有管理员显式调用才会恢复额度。
func globalGuardReset() error {
	globalGuard.mu.Lock()
	defer globalGuard.mu.Unlock()
	if globalGuard.pg == nil {
		return fmt.Errorf("全局守卫未初始化")
	}
	kv := map[string]string{
		settingKillSwitchTripped: "false",
		settingKillSwitchReason:  "",
		settingBlastHighRiskUsed: "0",
		settingBlastOutboundUsed: "0",
		settingBlastWindowStart:  "0",
	}
	if err := globalGuard.pg.SetSettings(kv); err != nil {
		return err
	}
	log.Printf("[global-guard] 熔断已解除，爆炸半径计数清零")
	recordGlobalGuardEvent("", db.RunEventKillSwitchReset, "scope=global")
	return nil
}

func globalGuardStatus() map[string]any {
	globalGuard.mu.Lock()
	defer globalGuard.mu.Unlock()
	if globalGuard.pg == nil {
		return map[string]any{"enabled": false, "tripped": false, "initialized": false}
	}
	c := loadGlobalGuardConfig(globalGuard.pg)
	return map[string]any{
		"initialized":        true,
		"enabled":            c.enabled,
		"tripped":            c.tripped,
		"reason":             c.reason,
		"high_risk_calls":    c.highRiskUsed,
		"high_risk_limit":    c.highRiskLimit,
		"outbound_requests":  c.outboundUsed,
		"outbound_limit":     c.outboundLimit,
		"outbound_seconds":   c.secondsLimit,
		"blast_window_start": c.windowStart,
	}
}

func (s *Server) getGlobalGuard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, globalGuardStatus())
}

func (s *Server) tripGlobalGuard(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	// 空 body 也允许：理由由服务端补默认值，不让前端为了一次急停先构造 JSON。
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := globalGuardTrip(req.Reason, ""); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, globalGuardStatus())
}

func (s *Server) resetGlobalGuard(w http.ResponseWriter, r *http.Request) {
	if err := globalGuardReset(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, globalGuardStatus())
}
