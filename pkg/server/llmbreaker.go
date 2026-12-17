package server

import (
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// llmBreakTTL 是熔断的自愈窗口。到期后允许一次探测式尝试，以便「凭据在进程外
// 被修好」（直接改库、网关侧轮换 key）的场景能自动恢复，不必依赖进程内的
// 配置变更事件。TTL 期间不发起任何新的 LLM 调用。
const llmBreakTTL = 5 * time.Minute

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
}

// noteLLMBreak 把任务标记为因永久性 LLM 故障而熔断。已熔断时不覆盖原因，
// 保留首次失败的现场。
func (e *Engine) noteLLMBreak(taskID, reason string) {
	e.llmBroken.LoadOrStore(taskID, &llmBreak{reason: reason, at: time.Now()})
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
	if time.Since(b.at) >= llmBreakTTL {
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
}

// clearLLMBreaks 清除全部熔断。LLM 配置变更（保存/激活/取消激活）后调用，
// 让因旧凭据失败的任务立即恢复。
func (e *Engine) clearLLMBreaks() {
	e.llmBroken.Range(func(k, _ any) bool {
		e.llmBroken.Delete(k)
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
	if _, loaded := e.llmBroken.LoadOrStore(t.ID, &llmBreak{reason: reason, at: time.Now()}); loaded {
		return // 已熔断：保留首次原因，不重复刷活动
	}
	log.Printf("[llm-break] task %s 已熔断，暂停自动规划与执行: %s", t.ID, reason)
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
