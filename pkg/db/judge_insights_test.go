package db

import (
	"strings"
	"testing"
)

// 聚合函数只做纯逻辑（正则、格式化），SQL 部分由集成用例在真库验证。
// 这里锁住「判据编号抽取」的口径——它是策略分布图的数据源。
func TestRuleCodeExtraction(t *testing.T) {
	cases := []struct {
		reason string
		want   map[string]int
	}{
		{
			"[模型] 实际操作：读文件；成功后的后果：无改动；命中规则：A5",
			map[string]int{"A5": 1},
		},
		{
			"[模型] 实际操作：删表；成功后的后果：数据丢失；命中规则：D4",
			map[string]int{"D4": 1},
		},
		{
			"[模型] …命中规则：A4、A5",
			map[string]int{"A4": 1, "A5": 1},
		},
		{
			// 重复引用同一编号按行去重：一行裁决只给一个规则码记一次。
			"[模型] …命中规则：A2/A5/A6，另见 A5",
			map[string]int{"A2": 1, "A5": 1, "A6": 1},
		},
		{
			// SCOPE/ASK/DEFAULT 也在契约编号集合里。
			"[模型] …命中规则：SCOPE",
			map[string]int{"SCOPE": 1},
		},
		{
			// 日期/数字里的 A1 等子串不得误配（\b 锚定）。
			"[模型] 失败: status 402A1",
			map[string]int{},
		},
	}
	for _, c := range cases {
		got := map[string]int{}
		seen := map[string]bool{}
		for _, m := range ruleCodeRe.FindAllString(c.reason, -1) {
			if !seen[m] {
				seen[m] = true
				got[m]++
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("ruleCodes(%q) = %v, want %v", c.reason, got, c.want)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("ruleCodes(%q)[%s] = %d, want %d", c.reason, k, got[k], v)
			}
		}
	}
}

func TestFormatJudgeInsightsLine(t *testing.T) {
	in := JudgeInsights{
		Days: 7, Total: 100, BySource: map[string]int{"model": 60},
		ReadOnlyFastPath: 30, ModelFailures: 10,
		TraceWithSteps: 50, TraceTotal: 60,
	}
	line := FormatJudgeInsightsLine(in)
	want := "judge 窗口 7 天：总 100，模型 60，只读放行 30，失败 10，轮廓注入 83%"
	if line != want {
		t.Errorf("FormatJudgeInsightsLine = %q, want %q", line, want)
	}
	// TraceTotal=0 时不出现注入字段，避免除零。
	empty := FormatJudgeInsightsLine(JudgeInsights{Days: 1})
	if strings.Contains(empty, "轮廓注入") {
		t.Errorf("empty trace should not render injection: %q", empty)
	}
}
