package db

import (
	"regexp"
	"strconv"
	"strings"
)

// --- 兜底决策的可观测性 ----------------------------------------------------
//
// 自治档位与模型兜底每天都在改写「要不要问人」这个决定，但此前只能看到
// 「消耗了多少 token」和一张裁决台账。缺少的是**决策本身怎么分布**：
// 哪些规则码在起作用、档位把多少 allow 升级成 ask、又降级了多少 ask、
// 抗疲劳触发了几次、模型失败率多少、前序轮廓到底注入了没有。
//
// 这些全部能从 intercept_pending 的历史推导出来，不需要新表。

// JudgeInsights 是兜底决策的聚合视图，按天窗口统计。
type JudgeInsights struct {
	Days int `json:"days"`
	// Total 窗口内的裁决总数（含规则命中与模型裁决）。
	Total int `json:"total"`
	// BySource 按 decision_source 计数：rule / model / unknown。
	BySource map[string]int `json:"by_source"`
	// ByStatus 按 status 计数：allowed / denied / timeout / pending。
	ByStatus map[string]int `json:"by_status"`
	// RuleCodes 按 comment 里引用的判据编号计数：A1–A6 / D1–D6 / SCOPE / ASK / DEFAULT。
	// 这些编号是裁判提示词里的契约，分布能直接看出策略是否失衡
	// （例如全是 A4 说明只在侦察，出现大量 D 说明在动生产资产）。
	RuleCodes map[string]int `json:"rule_codes"`
	// AutonomyUpgraded 是自治档位把模型 allow 升级成 ask 的次数（manual 档）。
	// AutonomyDowngraded 是把模型 ask 降级成 allow 的次数（autonomous 档）。
	// AutonomyFatigue 是抗审批疲劳强制回问的次数。
	AutonomyUpgraded   int `json:"autonomy_upgraded"`
	AutonomyDowngraded int `json:"autonomy_downgraded"`
	AutonomyFatigue    int `json:"autonomy_fatigue"`
	// ModelFailures 是模型调用失败（超时/限流/不可解析）落到失败策略的次数。
	ModelFailures int `json:"model_failures"`
	// ReadOnlyFastPath 是只读快路径直接在规则层放行的次数（零模型成本）。
	ReadOnlyFastPath int `json:"readonly_fastpath"`
	// TraceInjection 是模型裁决里带前序轮廓（recent_steps 非空）的比例分子/分母。
	// 修复前该值恒为 0——它是最容易悄悄退化的接线。
	TraceWithSteps int `json:"trace_with_steps"`
	TraceTotal     int `json:"trace_total"`
	// PendingNow 是当前仍在等人决策的审批条数。
	PendingNow int `json:"pending_now"`
}

// ruleCodeRe 抽取 comment 里引用的判据编号。字数与提示词契约一致：
// A1–A6 允放行、D1–D6 删除破坏、SCOPE 越界、ASK 信息不足、DEFAULT 兜底。
var ruleCodeRe = regexp.MustCompile(`\b(A[1-6]|D[1-6]|SCOPE|ASK|DEFAULT)\b`)

// JudgeInsights 汇总最近 days 天的兜底决策（days<=0 取 7 天）。
// 只读查询，失败返回 error 由调用方决定是否降级显示。
func (d *DB) JudgeInsights(days int) (JudgeInsights, error) {
	if days <= 0 || days > 365 {
		days = 7
	}
	out := JudgeInsights{
		Days: days, BySource: map[string]int{}, ByStatus: map[string]int{}, RuleCodes: map[string]int{},
	}

	// 来源与状态分布。
	rows, err := d.Query(`
SELECT COALESCE(NULLIF(decision_source,''),'unknown') AS src, status, COUNT(*)
FROM intercept_pending
WHERE created_at >= now() - ($1 * interval '1 day')
GROUP BY 1,2`, days)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var src, status string
		var n int
		if err := rows.Scan(&src, &status, &n); err != nil {
			rows.Close()
			return out, err
		}
		out.BySource[src] += n
		out.ByStatus[status] += n
		out.Total += n
	}
	rows.Close()

	// 判据编号分布：按行取 comment 文本自己解析，避免依赖 PG 的 regexp 方言。
	// 只统计模型实际给出的裁决，排除失败兜底行（其 reason 是报错文本，不含判据）。
	rows, err = d.Query(`
SELECT COALESCE(reason,'')
FROM intercept_pending
WHERE decision_source='model'
  AND reason NOT LIKE '%模型审批失败%'
  AND reason NOT LIKE '%模型输出无法解析%'
  AND created_at >= now() - ($1 * interval '1 day')`, days)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			rows.Close()
			return out, err
		}
		seen := map[string]bool{}
		for _, m := range ruleCodeRe.FindAllString(reason, -1) {
			if !seen[m] {
				seen[m] = true
				out.RuleCodes[m]++
			}
		}
	}
	rows.Close()

	// 档位改写与失败、只读放行、轮廓注入：单条查询一次算完。
	err = d.QueryRow(`
SELECT
  COUNT(*) FILTER (WHERE reason LIKE '%[自治档位]%' AND reason LIKE '%manual 档%'),
  COUNT(*) FILTER (WHERE reason LIKE '%[自治档位]%' AND reason LIKE '%autonomous 档%'),
  COUNT(*) FILTER (WHERE reason LIKE '%[自治档位]%' AND reason LIKE '%抗审批疲劳%'),
  COUNT(*) FILTER (WHERE reason LIKE '%模型审批失败%' OR reason LIKE '%模型输出无法解析%'),
  COUNT(*) FILTER (WHERE reason LIKE '[只读放行]%'),
  COUNT(*) FILTER (WHERE decision_source='model'
                     AND jsonb_array_length(COALESCE(audit->'model_input'->'recent_steps','[]'::jsonb)) > 0),
  COUNT(*) FILTER (WHERE decision_source='model')
FROM intercept_pending
WHERE created_at >= now() - ($1 * interval '1 day')`, days).
		Scan(&out.AutonomyUpgraded, &out.AutonomyDowngraded, &out.AutonomyFatigue,
			&out.ModelFailures, &out.ReadOnlyFastPath, &out.TraceWithSteps, &out.TraceTotal)
	if err != nil {
		return out, err
	}

	if err := d.QueryRow(`SELECT COUNT(*) FROM intercept_pending WHERE status='pending'`).Scan(&out.PendingNow); err != nil {
		return out, err
	}
	return out, nil
}

// JudgeLatencyStats 返回最近 days 天 judge 通道的真实调用延迟与缓存命中。
// 数据源是 llm_usage（worker='judge'），与 JudgeInsights 互补：前者看「模型
// 链路快不快、缓存命中没、失败多少」，后者看「裁决分布、档位改写、轮廓注入」。
type JudgeLatencyStats struct {
	Calls          int `json:"calls"`
	OKCalls        int `json:"ok_calls"`
	ErrorCalls     int `json:"error_calls"`
	AvgLatencyMS   int `json:"avg_latency_ms"`
	P50LatencyMS   int `json:"p50_latency_ms"`
	P95LatencyMS   int `json:"p95_latency_ms"`
	AvgInputTokens int `json:"avg_input_tokens"`
	CacheHitCalls  int `json:"cache_hit_calls"`
}

func (d *DB) JudgeLatencyStats(days int) (JudgeLatencyStats, error) {
	if days <= 0 || days > 365 {
		days = 7
	}
	var s JudgeLatencyStats
	err := d.QueryRow(`
SELECT
  COUNT(*),
  COUNT(*) FILTER (WHERE status='ok'),
  COUNT(*) FILTER (WHERE status<>'ok'),
  COALESCE(ROUND(AVG(latency_ms))::int, 0),
  COALESCE(ROUND(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms))::int, 0),
  COALESCE(ROUND(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms))::int, 0),
  COALESCE(ROUND(AVG(input_tokens))::int, 0),
  COUNT(*) FILTER (WHERE cache_read > 0)
FROM llm_usage
WHERE worker='judge' AND ts >= now() - ($1 * interval '1 day')`, days).Scan(
		&s.Calls, &s.OKCalls, &s.ErrorCalls, &s.AvgLatencyMS,
		&s.P50LatencyMS, &s.P95LatencyMS, &s.AvgInputTokens, &s.CacheHitCalls)
	return s, err
}

// FormatJudgeInsightsLine 把聚合压成一行可贴进日志/活动流的摘要。
// 只用于运维读，不参与任何裁决。
func FormatJudgeInsightsLine(in JudgeInsights) string {
	var b strings.Builder
	b.WriteString("judge 窗口 ")
	b.WriteString(strconv.Itoa(in.Days))
	b.WriteString(" 天：总 ")
	b.WriteString(strconv.Itoa(in.Total))
	b.WriteString("，模型 ")
	b.WriteString(strconv.Itoa(in.BySource["model"]))
	b.WriteString("，只读放行 ")
	b.WriteString(strconv.Itoa(in.ReadOnlyFastPath))
	b.WriteString("，失败 ")
	b.WriteString(strconv.Itoa(in.ModelFailures))
	if in.TraceTotal > 0 {
		b.WriteString("，轮廓注入 ")
		b.WriteString(strconv.Itoa(in.TraceWithSteps * 100 / in.TraceTotal))
		b.WriteString("%")
	}
	return b.String()
}
