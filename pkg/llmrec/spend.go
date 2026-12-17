package llmrec

import (
	"context"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"

	"github.com/RainClv/rapier/internal/norma/llm"
)

// Spend 累计「一次 agent run 花了多少钱」，是「按金额早停」的计量器。
//
// 为什么不从账本表反查：早停要在**轮边界**判断，而 llm_usage 是异步写入、
// 且一次 run 里要判几十次；每轮查库既慢又会因为写入滞后而漏判。这里在 cost
// 发生的那一行（Recorder 记账处）顺手累加，读的时候是纯内存。
//
// 两个口径必须分清：
//   - Total() 是【任务级】累计 = 本次 run 开始前该任务已花的钱(Baseline)
//   - 本次 run 内实时累加。预算按任务算而不是按 run 算——否则模型只要多拆几条
//     意图、每条单独跑，就能把每次 run 的预算重新领一遍，早停形同虚设。
//   - RunOnly() 是本 run 的增量，只用于日志与解释「这一轮为什么停了」。
//
// Unpriced 记录「有调用算不出钱」的事实。它一旦为真，Total() 就是下界，
// 调用方不应据此宣称"没超预算"——宁可提示运营补定价，也不要给出错的判断。
type Spend struct {
	baseline float64 // 本 run 开始前该任务已花（USD，任务级预算的起点）
	limit    float64 // 任务级金额上限（USD）；<=0 = 不限（金额维度关闭）

	// token 维度与金额完全独立：不依赖价格表，未定价模型照样能按 token 熔断。
	// 口径统一为 input_tokens + output_tokens（input 已含 cache_read 子集，
	// 见 db/llm_usage.go 的 CacheEfficiency 注释；再加 cache 会重复计数）。
	tokenBaseline int64
	tokenLimit    int64 // <=0 = 不限（token 维度关闭）

	price func(model string, u llm.Usage) (float64, bool)

	mu        sync.Mutex
	run       float64
	runTokens int64
	calls     int
	unpriced  map[string]bool
}

// NewSpend builds a money-only meter. price 为 nil 时所有调用都无法计价
// （Total 恒为 baseline，Over() 恒 false）——那是"没配定价"的诚实表现，不是 0 元。
func NewSpend(baseline, limit float64, price func(string, llm.Usage) (float64, bool)) *Spend {
	return NewSpendWithTokens(baseline, limit, price, 0, 0)
}

// NewSpendWithTokens builds a meter with independent money and token budgets.
// Either dimension may be disabled with a <=0 limit; a nil meter still means
// "no accounting at all".
func NewSpendWithTokens(baseline, limit float64, price func(string, llm.Usage) (float64, bool), tokenBaseline, tokenLimit int64) *Spend {
	return &Spend{
		baseline: baseline, limit: limit, price: price,
		tokenBaseline: tokenBaseline, tokenLimit: tokenLimit,
		unpriced: map[string]bool{},
	}
}

// Add records one call's usage. Safe for concurrent use: one run may execute
// several model calls in parallel (subagents).
func (s *Spend) Add(model string, u llm.Usage) {
	if s == nil {
		return
	}
	var cost float64
	ok := false
	if s.price != nil {
		cost, ok = s.price(model, u)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	// token 无条件累加，不依赖价格表：未定价模型照样计入 token 预算。
	// cache_read 是 input_tokens 的子集（SDK 归一化），不再重复加。
	s.runTokens += int64(u.InputTokens + u.OutputTokens)
	if !ok {
		m := strings.TrimSpace(model)
		if m == "" {
			m = "(unknown)"
		}
		// 每个模型每个 run 只告警一次：未定价会被当成下界而非报错，
		// 没有日志提示时运营根本不知道预算早停可能失效。
		if !s.unpriced[m] {
			log.Printf("[llm-spend] WARN 模型 %q 未配置价格，本次调用不计入金额；任务累计花费是下界，预算早停可能失效", m)
		}
		s.unpriced[m] = true
		return
	}
	s.run += cost
}

// Total is the task-level spend so far (baseline + this run).
func (s *Spend) Total() float64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.baseline + s.run
}

// RunOnly is this run's own spend.
func (s *Spend) RunOnly() float64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.run
}

// Limit is the task-level budget in USD (<=0 = unlimited).
func (s *Spend) Limit() float64 {
	if s == nil {
		return 0
	}
	return s.limit
}

// Enabled reports whether a budget is configured at all.
func (s *Spend) Enabled() bool { return s != nil && s.limit > 0 }

// Over reports whether the task-level spend reached the budget. A budget that
// cannot be measured (every call unpriced) is treated as "not over": stopping a
// run on a number we know is wrong would be worse than not stopping.
func (s *Spend) Over() bool {
	if !s.Enabled() {
		return false
	}
	return s.Total() >= s.limit
}

// TokenTotal is the task-level token usage so far (input+output, baseline + run).
func (s *Spend) TokenTotal() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenBaseline + s.runTokens
}

// TokenLimit is the task-level token limit (<=0 = unlimited).
func (s *Spend) TokenLimit() int64 {
	if s == nil {
		return 0
	}
	return s.tokenLimit
}

// TokenEnabled reports whether a token budget is configured.
func (s *Spend) TokenEnabled() bool { return s != nil && s.tokenLimit > 0 }

// TokenOver reports whether the token budget was reached. Unlike money, tokens
// are always measurable, so an enabled token budget is always enforceable.
func (s *Spend) TokenOver() bool {
	if !s.TokenEnabled() {
		return false
	}
	return s.TokenTotal() >= s.tokenLimit
}

// AnyEnabled reports whether either budget line is active.
func (s *Spend) AnyEnabled() bool { return s.Enabled() || s.TokenEnabled() }

// OverAny reports whether either budget line was reached. Callers that only
// need a yes/no gate (planner, Stop hook) use this; callers that explain the
// reason use Over()/TokenOver() separately.
func (s *Spend) OverAny() bool { return s.Over() || s.TokenOver() }

// Tokens renders a token count for prompts and logs (e.g. "120k").
func Tokens(n int64) string {
	if n >= 1_000_000 {
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	}
	if n >= 1000 {
		return strconv.FormatFloat(float64(n)/1e3, 'f', 1, 64) + "k"
	}
	return strconv.FormatInt(n, 10)
}

// Calls is the number of metered calls in this run.
func (s *Spend) Calls() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// Unpriced lists model names this run could not price, sorted for stable output.
func (s *Spend) Unpriced() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unpriced) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.unpriced))
	for m := range s.unpriced {
		out = append(out, m)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// FullyPriced reports whether every metered call had a price row.
func (s *Spend) FullyPriced() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.unpriced) == 0
}

// Money renders a USD amount for prompts and logs: 2 decimals under $10 (a
// single run is usually cents), 1 decimal above. Avoids printing "$0.00" for a
// run that did spend a fraction of a cent.
func Money(usd float64) string {
	if math.IsNaN(usd) || math.IsInf(usd, 0) {
		return "?"
	}
	if usd > 0 && usd < 0.01 {
		return "<$0.01"
	}
	if usd < 10 {
		return "$" + strconv.FormatFloat(usd, 'f', 2, 64)
	}
	return "$" + strconv.FormatFloat(usd, 'f', 1, 64)
}

type spendContextKey struct{}

// WithSpend attaches the run's cost meter to ctx. The recorder reads it per
// call, so a missing meter (platform chat, one-off judges) simply spends nothing
// into any budget — those lanes are not part of a task's budget.
func WithSpend(ctx context.Context, s *Spend) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, spendContextKey{}, s)
}

// SpendFrom returns the meter attached by WithSpend, or nil.
func SpendFrom(ctx context.Context) *Spend {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(spendContextKey{}).(*Spend)
	return s
}
