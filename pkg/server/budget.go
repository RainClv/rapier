package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/llmrec"
)

// 按金额早停（P1-7 剩余部分）。
//
// 分工：
//   - llmrec.Spend 负责"这次 run 花了多少"——在记账那一行顺手累加，纯内存读。
//   - 本文件负责"这个任务还能花多少"——预算值(settings)、起点(账本聚合)、
//     以及到点之后怎么让 agent 体面地停下来（steerHooks.budget）。
//
// 为什么预算按【任务】算而不是按【run/意图】算：按 run 算，模型只要把一条方向
// 拆成十条意图、每条单独跑，每次 run 的额度就重新领一遍，早停形同虚设。任务级
// 累计天然免疫这种拆分。

// settingTaskBudgetUSD 是任务级金额预算（美元）。空/0/负数 = 不限（功能关闭）。
// settingTaskTokenLimit 是任务级 token 预算（input+output 合计）。空/0/负数 = 不限。
// 两条预算线互相独立：金额依赖价格表，token 不依赖；任一到点即触发收尾。
// 与 timeout_seconds 也是独立线：一个管墙钟、一个管钱/token。
const (
	settingTaskBudgetUSD  = "task_budget_usd"
	settingTaskTokenLimit = "task_token_limit"
)

// budgetWritebackTools 是预算到点后仍放行的工具：它们只写回已经得到的东西，
// 不再发起新探测。挡住它们会让 worker 把已经跑出来的结论烂在上下文里，
// 那比多花几分钱更糟。
var budgetWritebackTools = map[string]bool{
	"record_fact":           true,
	"report_finding":        true,
	"prove_goal":            true,
	"record_review_verdict": true,
	"add_intent":            true, // planner：派完就收，不让新方向开跑
	"add_task_hint":         true,
	"goal_met":              true,
	"list_findings":         true,
	"node_detail":           true,
}

// taskBudgetUSD resolves the configured budget. Unset/invalid/<=0 → 0 (off).
func (e *Engine) taskBudgetUSD() float64 {
	if e == nil || e.m == nil || e.m.pg == nil {
		return 0
	}
	v, ok, err := e.m.pg.GetSetting(settingTaskBudgetUSD)
	if err != nil || !ok {
		return 0
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f <= 0 {
		return 0
	}
	return f
}

// taskTokenLimit resolves the token budget. Unset/invalid/<=0 → 0 (off).
func (e *Engine) taskTokenLimit() int64 {
	if e == nil || e.m == nil || e.m.pg == nil {
		return 0
	}
	v, ok, err := e.m.pg.GetSetting(settingTaskTokenLimit)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// priceCache holds the pricing snapshot. Pricing is consulted on every metered
// call, so it must not query per call; a short TTL keeps an operator's edit from
// needing a restart without adding a query to the hot path.
type priceCache struct {
	mu  sync.Mutex
	at  time.Time
	tbl *db.PriceTable
	ttl time.Duration
}

func (c *priceCache) get(load func() (*db.PriceTable, error)) *db.PriceTable {
	if c == nil {
		return nil
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tbl != nil && time.Since(c.at) < ttl {
		return c.tbl
	}
	tbl, err := load()
	if err != nil {
		log.Printf("[budget] 读取模型定价失败（本次按未定价处理）: %v", err)
		if c.tbl != nil {
			return c.tbl // 用上一次的快照，总比丢掉强
		}
		return db.NewPriceTable(nil)
	}
	c.tbl, c.at = tbl, time.Now()
	return tbl
}

// priceTable returns this engine's pricing snapshot (cached, best-effort).
func (e *Engine) priceTable() *db.PriceTable {
	if e == nil {
		return db.NewPriceTable(nil)
	}
	return e.prices.get(func() (*db.PriceTable, error) {
		return e.m.pg.ModelPriceTable(context.Background())
	})
}

// InvalidatePrices drops the cached pricing snapshot (called when the config
// page saves a price row, so the next run sees it immediately).
func (e *Engine) InvalidatePrices() {
	if e == nil || e.prices == nil {
		return
	}
	e.prices.mu.Lock()
	e.prices.at = time.Time{}
	e.prices.tbl = nil
	e.prices.mu.Unlock()
}

// newTaskSpend builds the meter for one run of taskID. Returns nil only when
// BOTH budget lines are off — a nil meter means "no accounting", which keeps
// every existing path byte-identical when the feature is unconfigured.
//
// Baseline comes from the always-on token ledger, so the budget survives
// restarts and covers every earlier run of the task (planner, workers, judges).
// The money baseline needs a price table; the token baseline does not. When
// pricing is missing but a token limit is set, the meter is still built with
// the money dimension disabled (limit 0) and the token dimension live.
func (e *Engine) newTaskSpend(taskID string) *llmrec.Spend {
	if e == nil || e.m == nil || e.m.pg == nil {
		return nil
	}
	usdLimit := e.taskBudgetUSD()
	tokenLimit := e.taskTokenLimit()
	if usdLimit <= 0 && tokenLimit <= 0 {
		return nil
	}

	// 金额维度需要定价表；定价缺失时只关掉金额，token 维度照常启用。
	tbl := e.priceTable()
	if usdLimit > 0 && tbl.Empty() {
		log.Printf("[budget] task %s 配置了金额预算 $%.2f 但没有模型定价（model_prices 为空），本次不启用金额早停；token 预算仍生效", taskID, usdLimit)
		usdLimit = 0
	}

	// 一次查询同时喂两条 baseline，保证同口径，也避免重跑重复领配额。
	usdBaseline := 0.0
	var tokenBaseline int64
	stats, err := e.m.pg.TokenByModel(taskID)
	if err != nil {
		log.Printf("[budget] task %s 读取历史用量失败（预算从 0 起算）: %v", taskID, err)
	} else {
		if usdLimit > 0 {
			usd, unpriced := tbl.CostOfStats(stats)
			usdBaseline = usd
			if len(unpriced) > 0 {
				log.Printf("[budget] task %s 有 %d 个模型没有定价（%s），基线金额是下界",
					taskID, len(unpriced), strings.Join(unpriced, ", "))
			}
		}
		if tokenLimit > 0 {
			for _, st := range stats {
				tokenBaseline += int64(st.InputTokens + st.OutputTokens)
			}
		}
	}

	var price func(model string, u llm.Usage) (float64, bool)
	if usdLimit > 0 {
		price = func(model string, u llm.Usage) (float64, bool) {
			return tbl.Cost(model, u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
		}
	}
	return llmrec.NewSpendWithTokens(usdBaseline, usdLimit, price, tokenBaseline, tokenLimit)
}

// budgetGuard 把"预算到点"翻译成 agent 能执行的动作。金额与 token 两条线
// 共用同一套收尾流程，只在文案上区分是哪条（或两条）到点。
//
// 两级处理，顺序不能反：
//  1. 第一次到点 → 注入收尾指令，让它把手上已经拿到的结论写回去（软收尾）。
//  2. 收尾之后仍然超 → 硬停。此时它已经写过一轮，再跑下去只是烧资源。
//
// 只在 Stop 里判不够：agent 一直调工具时 Stop 根本不会被调到（那是有 tool_use
// 的回合），所以 PreToolUse 里也拦一层——但只拦"开新探测"的工具，写回类放行。
type budgetGuard struct {
	spend *llmrec.Spend
	// warns 是软收尾已注入的次数（指针：harness 持有 steerHooks 的值拷贝）。
	warns *atomic.Int64
	label string
}

func (g *budgetGuard) active() bool { return g != nil && g.spend != nil && g.spend.AnyEnabled() }

// reached 返回本次到点的预算线名称，供日志与文案区分"金额到点"与"token 到点"。
func (g *budgetGuard) reached() string {
	money, tokens := g.spend.Over(), g.spend.TokenOver()
	switch {
	case money && tokens:
		return "金额与 token 预算"
	case tokens:
		return "token 预算"
	default:
		return "金额预算"
	}
}

// usageText 把两条线的当前用量/上限都列出来：文案给模型看的，数字越具体越
// 能让它停止无谓探测；同时写明哪条到点，避免它以为只是其中一条的问题。
func (g *budgetGuard) usageText() string {
	parts := []string{}
	if g.spend.Enabled() {
		parts = append(parts, "金额 "+llmrec.Money(g.spend.Total())+" / 上限 "+llmrec.Money(g.spend.Limit()))
	}
	if g.spend.TokenEnabled() {
		parts = append(parts, "token "+llmrec.Tokens(g.spend.TokenTotal())+" / 上限 "+llmrec.Tokens(g.spend.TokenLimit()))
	}
	return strings.Join(parts, "，")
}

// wrapUpPrompt 是软收尾指令。刻意写清实际用量：模型对具体数字的反应明显好于
// "注意预算"这种抽象提示。
func (g *budgetGuard) wrapUpPrompt() string {
	return "【预算已到点】本任务" + g.reached() + "已到点（" + g.usageText() + "）。从现在起只做收尾，不要再发起新的探测：" +
		"\n1) 用 record_fact 把这一轮已经确认的结论写回去（confidence 照实填，别升格）；" +
		"\n2) 有真实证据的漏洞用 report_finding 登记，证据不足的写成事实而不是漏洞；" +
		"\n3) 方向已经做到头的，用 prove_goal 收宫；" +
		"\n4) 写完立即结束，不要为了\"再确认一次\"重跑命令。"
}

// hardStopMessage 是硬停时的收场说明（写进 run 的终止原因，前端可见）。
func (g *budgetGuard) hardStopMessage() string {
	unpriced := g.spend.Unpriced()
	note := ""
	if len(unpriced) > 0 {
		note = "（其中 " + strings.Join(unpriced, "、") + " 未配置单价，金额实际花费可能更高）"
	}
	return g.reached() + "已用尽：本任务 " + g.usageText() + note + "，本轮已收尾结束"
}

// blockPrompt 是 PreToolUse 拦截非写回工具时回给模型的话。
func (g *budgetGuard) blockPrompt(name string) string {
	return "【预算已到点·工具未执行】本任务" + g.reached() + "已到点（" + g.usageText() + "），所以 " + name + " 没有执行。" +
		"请改用 record_fact / report_finding / prove_goal 把已经得到的结论写回去并结束本轮；" +
		"确实还有没验证的关键猜想，就用 record_fact 记成 confidence=inferred 留给下一轮。"
}
