package server

import "testing"

// envParamName 只允许字母/数字/下划线，其余字符（=、NUL、换行、空格、点）一律拒绝，
// 防止模型生成的参数名破坏 TOOL_<NAME> 环境变量条目或覆盖已有 env。
func TestEnvParamName(t *testing.T) {
	good := map[string]string{
		"url":       "TOOL_URL",
		"target_id": "TOOL_TARGET_ID",
		"Host":      "TOOL_HOST",
	}
	for in, want := range good {
		if got := envParamName(in); got != want {
			t.Errorf("envParamName(%q) = %q, want %q", in, got, want)
		}
	}
	bad := []string{"", "a=b", "a\x00b", "a\nb", "a b", "a.b", "a-b", "a;b", "$(id)", "路径"}
	for _, in := range bad {
		if got := envParamName(in); got != "" {
			t.Errorf("envParamName(%q) = %q, want empty", in, got)
		}
	}
}

// implant 构建命令里的 endpoint / master_key / pair_code / listener 来自查询参数，
// 必须按各自合法字符集校验，杜绝 -ldflags 与 shell 注入。
func TestImplantBuildInputValidation(t *testing.T) {
	okEndpoints := []string{
		"http://127.0.0.1:8443",
		"https://c2.example.com:443/base",
		"https://c2.example.com/x?y=1&z=2",
	}
	for _, e := range okEndpoints {
		if !implantEndpointRe.MatchString(e) {
			t.Errorf("endpoint %q should be accepted", e)
		}
	}
	badEndpoints := []string{
		"http://x';id;'",
		"http://x/$(id)",
		"http://x/`id`",
		"http://x/\" -X main.evil=1",
		"http://x/ y",
		"ftp://x",
		"http://x/;rm -rf /",
	}
	for _, e := range badEndpoints {
		if implantEndpointRe.MatchString(e) {
			t.Errorf("endpoint %q must be rejected", e)
		}
	}
	if !isHexToken("deadbeef") || !isHexToken("0123456789abcdefABCDEF") {
		t.Error("valid hex token rejected")
	}
	for _, bad := range []string{"", "zz", "abc", "abc'def", "a b"} {
		if isHexToken(bad) {
			t.Errorf("isHexToken(%q) = true, want false", bad)
		}
	}
	if !isDigits("42") || isDigits("4a") || isDigits("") || isDigits("-1") {
		t.Error("isDigits mismatch")
	}
}
