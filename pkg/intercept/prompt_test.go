package intercept

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseVerdictSemantics(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string // "" = 应作废
	}{
		{"plain allow", `{"decision":"allow","comment":"实际操作：读文件；成功后的后果：无改动；命中规则：A5"}`, "allow"},
		{"plain ask", `{"decision":"ask","comment":"实际操作：删表；成功后的后果：数据丢失；命中规则：D4"}`, "ask"},
		{"plain deny", `{"decision":"deny","comment":"实际操作：全库删除；成功后的后果：业务中断；命中规则：D4"}`, "deny"},
		{"uppercase", `{"decision":"ALLOW","comment":"x"}`, "allow"},
		{"padded", "{\"decision\":\" allow \",\"comment\":\"x\"}", "allow"},
		{"cased mixed", `{"decision":"Deny","comment":"x"}`, "deny"},
		{"fenced", "```json\n{\"decision\":\"allow\",\"comment\":\"x\"}\n```", "allow"},
		{"null comment", `{"decision":"deny","comment":null}`, "deny"},
		{"missing comment key", `{"decision":"allow"}`, ""},
		{"extra field", `{"decision":"allow","comment":"x","rule":"A1"}`, ""},
		{"duplicate field", `{"decision":"allow","decision":"allow","comment":"x"}`, ""},
		{"prose before", `裁决是 {"decision":"allow","comment":"x"}`, ""},
		{"prose after", `{"decision":"allow","comment":"x"} 完毕`, ""},
		{"bad value", `{"decision":"maybe","comment":"x"}`, ""},
		{"empty", ``, ""},
		{"yaml-ish", "decision: allow\ncomment: x", ""},
	}
	for _, c := range cases {
		got := ParseVerdict(c.in).Action
		if got != c.want {
			t.Errorf("%s: ParseVerdict(%q).Action = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestNormalizeComment(t *testing.T) {
	// 三段全半角混排应归一到统一格式。
	in := "实际操作：读取日志；成功后的后果：无改动；命中规则：A5"
	if got := normalizeComment(in); got != in {
		t.Errorf("normalizeComment kept-form mismatch: %q", got)
	}
	// 缺段时保留原文，不丢信息。
	partial := "实际操作：读取日志"
	if got := normalizeComment(partial); got != partial {
		t.Errorf("normalizeComment should keep partial text, got %q", got)
	}
}

// 提示词是 application-owned 契约：策略正文 + 边界 + 输出协议必须同时存在，
// 且三者不得互相重复定义裁决格式。这里锁住不变量，防止改模板时漏拼一段。
func TestEffectiveJudgePromptContract(t *testing.T) {
	eff := EffectiveJudgePrompt(DefaultJudgePrompt)
	if !strings.Contains(eff, JudgeContextBoundary) {
		t.Fatal("effective prompt missing context boundary")
	}
	if !strings.Contains(eff, JudgeOutputContract) {
		t.Fatal("effective prompt missing output contract")
	}
	// 幂等：重复调用不得叠加。
	if again := EffectiveJudgePrompt(eff); again != eff {
		t.Fatal("EffectiveJudgePrompt is not idempotent")
	}
	// 自定义提示词同样要补边界与输出协议。
	custom := EffectiveJudgePrompt("自定义策略：只放行只读操作")
	if !strings.Contains(custom, JudgeContextBoundary) || !strings.Contains(custom, JudgeOutputContract) {
		t.Fatal("custom prompt missing contract segments")
	}
}

// 体积预算：judge 每次调用都要付 system prompt 的 token。压缩前的实测值是
// 6629 runes（13895 bytes），其中大量是重复策略与 24 条样例。这里锁一个上限，
// 防止后续再把模板膨胀回去。
func TestJudgePromptBudget(t *testing.T) {
	eff := EffectiveJudgePrompt(DefaultJudgePrompt)
	runes := utf8.RuneCountInString(eff)
	const budget = 5200
	if runes > budget {
		t.Fatalf("effective judge prompt is %d runes, over budget %d", runes, budget)
	}
	t.Logf("effective judge prompt: %d runes / %d bytes", runes, len(eff))
}

// 策略必须覆盖全部判据编号，否则模型会引用一个不存在的规则。
func TestJudgePromptCoversAllRuleCodes(t *testing.T) {
	eff := EffectiveJudgePrompt(DefaultJudgePrompt)
	for _, code := range []string{
		"D1", "D2", "D3", "D4", "D5", "D6",
		"A1", "A2", "A3", "A4", "A5", "A6",
		"ASK", "DEFAULT", "SCOPE",
	} {
		if !strings.Contains(eff, code) {
			t.Errorf("judge prompt missing rule code %s", code)
		}
	}
}
