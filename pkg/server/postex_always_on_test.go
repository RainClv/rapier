package server

import (
	"os"
	"regexp"
	"testing"
)

// 后渗透是系统能力，不再由 postex_enabled 门控。这里用源码守卫防止回退：
// 运行时验证需要真实 Postgres，而这些不变量用静态断言即可稳定锁住。
func TestPostexAlwaysOnSourceGuards(t *testing.T) {
	type guard struct {
		path    string
		pattern string
		want    bool
	}
	guards := []guard{
		{"server.go", `"postex_enabled":\s+true,`, true},
		{"server.go", `s\.m\.pg\.SetBool\(settingPostexEnabled`, false},
		{"server.go", `GetBool\(settingPostexEnabled`, false},
		{"server.go", `PostexEnabled\s+\*bool`, false},
		{"server.go", `写入直接忽略`, false},
		{"task_llm.go", `wk\.SetPostexStore\(s\.m\.pg\)`, true},
		{"task_llm.go", `wk\.SetPostexWindowEnd\(`, true},
		{"task_llm.go", `GetBool\(settingPostexEnabled`, false},
		{"postex_api.go", `out\.Enabled = true`, true},
		{"postex_api.go", `postexEnabled\(\)`, false},
		{"postex_webshell_api.go", `postexEnabled\(\)`, false},
		{"body_api.go", `postexEnabled\(\)`, false},
		{"../../web/src/app/(main)/system/settings/page.tsx", `togglePostexEnabled`, false},
		{"../../web/src/app/(main)/system/settings/page.tsx", `postex-enabled`, false},
		{"../../web/src/app/(main)/function/tasks/detail/_tabs/postex-tab.tsx", `本任务未启用后渗透能力`, false},
		{"../../web/src/lib/types.ts", `postex_enabled\?`, false},
	}

	cache := map[string]string{}
	for _, g := range guards {
		src, ok := cache[g.path]
		if !ok {
			b, err := os.ReadFile(g.path)
			if err != nil {
				t.Fatalf("read %s: %v", g.path, err)
			}
			src = string(b)
			cache[g.path] = src
		}
		re := regexp.MustCompile(g.pattern)
		got := re.MatchString(src)
		if got != g.want {
			t.Errorf("%s pattern %q = %v, want %v", g.path, g.pattern, got, g.want)
		}
	}
}
