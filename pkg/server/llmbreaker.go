package server

import (
	"log"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// llmBreakTTL 是熔断的自愈窗口。到期后允许一次探测式尝试，以便「凭据在进程外
// 被修好」（直接改库、网关侧轮换 key）的场景能自动恢复，不必依赖进程内的
// 配置变更事件。TTL 期间不发起任何新的 LLM 调用。
const (
	llmBreakTTL = 5 * time.Minute
	// llmBreakTTLMax 是连续熔断时自愈窗口的上限。
	llmBreakTTLMax = 30 * time.Minute
)

// permanentLLMStatus 匹配认证/授权失败的状态码。只认 status/http/code 前缀
// 形式，避免把业务文本里的裸数字（例如「耗时 401ms」）误判为故障。
var permanentLLMStatus = regexp.MustCompile(`(?i)(?:status(?:\s+code)?|http(?:\s+status)?|code)\s*[=:]?\s*(?:401|403)\b`)

// permanentLLMText 匹配「重试或换 provider 都无解」的故障文本。
var permanentLLMText = []*regexp.Regexp{
	regexp.MustCompile(`(?i)invalid[_ -]?(?:x-)?api[-_ -]?key`),
	regexp.MustCompile(`(?i)authentication_error|unauthorized|forbidden|permission[_ -]?denied`),
	regexp.MustCompile(`(?i)model[_ -]?not[_ -]?found|unknown[_ -]?model`),
	regexp.MustCompile(`(?i)invalid[_ -]?base[_ -]?url|unsupported protocol scheme`),
}

// isPermanentLLMError 判断一个模型调用错误是否为「永久性故障」——重试或换
// provider 都无法解决：凭据无效/被拒、额度或余额耗尽、provider 链已耗尽、
// 模型或 base_url 不存在。
//
// 刻意不覆盖：网络抖动、provider 5xx、普通 429 速率限制。这些会自行恢复，
// 熔断它们会把瞬时故障放大成停摆。
func isPermanentLLMError(err error) bool {
	if err == nil {
		return false
	}
	// 链耗尽 = 当前没有任何可用 provider（凭据/额度都已不可用）。
	if isTaskLLMChainExhausted(err) {
		return true
	}
	// 额度/余额耗尽：provider 层已把「换 provider 仍无解的额度问题」与瞬时 429
	// 区分开，这里只处理前者。
	if isQuotaExhaustedError(err) {
		return true
	}
	msg := err.Error()
	// 瞬时限流优先于状态码：部分网关（DevEco/CodeBuddy）把 session 限流包成
	// HTTP 403 + permission_error，正文写着 "rate exceeded ... retry later"。
	// 只看 status 403 会把它判成永久故障，触发熔断→TTL 自愈→再熔断的抖动。
	// 词表与额度判定同源，二者对同一条消息永不出分歧。
	if agent.IsRateLimitedMessage(msg) {
		return false
	}
	if permanentLLMStatus.MatchString(msg) {
		return true
	}
	lower := strings.ToLower(msg)
	for _, re := range permanentLLMText {
		if re.MatchString(lower) {
			return true
		}
	}
	return false
}

// llmBreak 记录一次永久性 LLM 故障导致的熔断。
type llmBreak struct {
	reason string
	at     time.Time
	ttl    time.Duration
}

// llmBreakTTLFor 按任务的连续熔断次数计算这一次的自愈窗口：
// 首次 5min，之后每次翻倍，封顶 30min（5→10→20→30）。
func (e *Engine) llmBreakTTLFor(taskID string) time.Duration {
	v, ok := e.llmFails.Load(taskID)
	if !ok {
		return llmBreakTTL
	}
	fails := v.(*atomic.Int32).Load()
	ttl := llmBreakTTL
	for i := int32(1); i < fails; i++ {
		ttl *= 2
		if ttl >= llmBreakTTLMax {
			return llmBreakTTLMax
		}
	}
	return ttl
}

// noteLLMProgress clears one task's consecutive-break counter after any
// successful planner/worker LLM round.
func (e *Engine) noteLLMProgress(taskID string) {
	e.llmFails.Delete(taskID)
}

// noteLLMBreak 把任务标记为因永久性 LLM 故障而熔断。已熔断时不覆盖原因，
// 保留首次失败的现场。
func (e *Engine) noteLLMBreak(taskID, reason string) {
	ttl := e.llmBreakTTLFor(taskID)
	e.llmBroken.LoadOrStore(taskID, &llmBreak{reason: reason, at: time.Now(), ttl: ttl})
}

// llmBreakFor 返回任务的熔断原因。熔断超过 llmBreakTTL 后自动放行（清除），
// 交给下一次唤醒做一次探测；未超期则报告仍在熔断中。
func (e *Engine) llmBreakFor(taskID string) (string, bool) {
	v, ok := e.llmBroken.Load(taskID)
	if !ok {
		return "", false
	}
	b, ok := v.(*llmBreak)
	if !ok {
		e.llmBroken.Delete(taskID)
		return "", false
	}
	ttl := b.ttl
	if ttl <= 0 {
		ttl = llmBreakTTL
	}
	if time.Since(b.at) >= ttl {
		e.llmBroken.Delete(taskID)
		return "", false
	}
	return b.reason, true
}

// clearLLMBreak clears one task's breaker after a successful quota liveness
// probe. Other tasks stay broken until their own chain recovers or the global
// config-change path clears all of them.
func (e *Engine) clearLLMBreak(taskID string) {
	e.llmBroken.Delete(taskID)
	e.llmFails.Delete(taskID)
}

// clearLLMBreaks 清除全部熔断。LLM 配置变更（保存/激活/取消激活）后调用，
// 让因旧凭据失败的任务立即恢复。
func (e *Engine) clearLLMBreaks() {
	e.llmBroken.Range(func(k, _ any) bool {
		e.llmBroken.Delete(k)
		return true
	})
	e.llmFails.Range(func(k, _ any) bool {
		e.llmFails.Delete(k)
		return true
	})
}

// breakLLM 因永久性 LLM 故障熔断该任务：不再发起新的 LLM 调用，直到配置修复
// （clearLLMBreaks）或 TTL 到期。失败现场写进活动流，UI 上能看到原因。
//
// 熔断只停 LLM 调用，任务仍会显示为 running 并占着并发槽。装上了 onLLMBreak
// 钩子（Server 注入）时，这里还会把任务真正置为暂停，让状态、并发槽与「不再
// 白打外部请求」三者一致；钩子自己负责活动流文案与失败兜底。
func (e *Engine) breakLLM(t *Task, err error) {
	reason := summarizeLLMError(err)
	if _, broken := e.llmBroken.Load(t.ID); broken {
		return // 已熔断：保留首次原因，不重复累计/刷活动
	}
	// 连续熔断计数：任务上一次熔断 TTL 到期后又被唤醒、再次永久失败 → fails+1，
	// 下一次自愈窗口按梯级拉长（5→10→20→30min）。正常成功后由 noteLLMProgress 清零。
	var fails int32 = 1
	if v, ok := e.llmFails.LoadOrStore(t.ID, new(atomic.Int32)); ok {
		fails = v.(*atomic.Int32).Add(1)
	} else {
		v.(*atomic.Int32).Store(1)
		fails = 1
	}
	ttl := e.llmBreakTTLFor(t.ID)
	e.llmBroken.Store(t.ID, &llmBreak{reason: reason, at: time.Now(), ttl: ttl})
	log.Printf("[llm-break] task %s 已熔断(连续第 %d 次, 自愈窗口 %s)，暂停自动规划与执行: %s", t.ID, fails, ttl, reason)
	// 结构化计数：熔断是"结构性故障"的最高档信号——不是某一轮出错，而是整个
	// 任务的 LLM 通道已断。记一笔以便探针统计"有多少任务因凭据/额度问题停摆"。
	e.recordRunEvent(t.ID, "system", db.RunEventLLMBreak, reason)
	if e.onLLMBreak != nil {
		e.onLLMBreak(t, reason)
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "LLM 调用永久失败，已暂停本任务的自动规划与执行（修复 LLM 配置后可恢复）",
		Detail:  reason})
}

// summarizeLLMError 把错误压成一行可展示的说明：截断长度、压掉换行，避免
// 活动行被大段响应体撑开。
func summarizeLLMError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", " ")
	const max = 300
	if len([]rune(s)) > max {
		return string([]rune(s)[:max]) + "…"
	}
	return s
}
