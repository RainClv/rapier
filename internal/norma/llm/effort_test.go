package llm

import "testing"

func TestEffectiveEffort(t *testing.T) {
	cases := []struct {
		cfg, req, want string
	}{
		{"", "", ""},
		{"max", "", "max"},    // 无覆盖 → 继承 profile 配置
		{"max", "low", "low"}, // 覆盖生效（judge 用例）
		{"max", "off", ""},    // 显式关闭
		{"max", "none", ""},
		{"max", "disabled", ""},
		{"max", " LOW ", "LOW"}, // 覆盖值时保留大小写，由 provider 决定合法性
		{"", "low", "low"},
	}
	for _, c := range cases {
		if got := effectiveEffort(c.cfg, c.req); got != c.want {
			t.Errorf("effectiveEffort(%q,%q) = %q, want %q", c.cfg, c.req, got, c.want)
		}
	}
}
