package server

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
)

// 任务级执行档位的工具面判定。档位是总闸，intercept 规则是逐条细则：
// 两者取交集，任一拒绝都不执行。默认 full，存量任务行为不变。
//
// 设计取舍：不逐个枚举「允许什么」（69 条内置工具 + MCP + 自定义工具，漏一个就
// 等于开一个口子），而是枚举高风险能力，并在 safe/scan 下对「不在内置目录里的
// 工具」默认拒绝。内置工具名直接从 agent.BuiltinToolSeeds() 取，代码加工具不会
// 因为忘了更新这张表而被低档位误伤。

// execShellTools 是能起 shell / 执行任意代码的出口。safe/scan 一律拒绝。
var execShellTools = map[string]bool{
	"Bash":               true,
	"job_start":          true,
	"shell_open":         true,
	"shell_send":         true,
	"scan_with_nuclei":   true, // 内部走 startJob 的 /bin/sh -c
	"orchestrate_python": true, // 白名单工具编排器，等价于间接执行
	"execute_code":       true,
	"python":             true,
}

// execExploitTools 是主动利用与断言类工具。safe 拒绝、scan 拒绝。
var execExploitTools = map[string]bool{
	// 后渗透执行类：active/full 放行，safe/scan 拒（方案 §7）。
	"postex_session_register":  true,
	"postex_cmd_record":        true,
	"postex_credential_store":  true,
	"postex_foothold_register": true,
	"postex_loot_record":       true,
	"postex_channel_open":      true,
	"postex_evasion_assert":    true,
	// 关闭/清理是收尾动作，不主动利用，不进拒绝表（任何档位放行以完成清理）。
	"poc_scaffold":                true,
	"replay_finding_evidence":     true,
	"verify_control_differential": true,
	"validate_finding":            true,
	"race_burst":                  true,
	"browser_xss_assert":          true,
	"login_check":                 true,
	"waf_probe":                   true,
	"session_login":               true,
}

// execActiveTools 是 safe 档位额外拒绝的主动探测类工具（scan 起可用）。
var execActiveTools = map[string]bool{
	"subdomain_enum":   true, // 字典爆破
	"takeover_check":   true,
	"scan_source_tree": true, // 白盒源码审计：读取本地源码树，与 exec_mode 取交集（safe 档禁）
	"audit_diff":       true, // 同上：diff 内可含源码与凭据，按主动分析处理
}

// execSDKReadWrite 是 harness 固定挂载、不在内置目录里的文件工具。
var execSDKReadWrite = map[string]bool{
	"Bash": true, "Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"LS": true, "Glob": true, "Grep": true, "TaskOutput": true,
}

// sensitiveWriteTools 是会落盘、可能命中系统配置/启动项的工具。它们不是 shell
// 出口，但目标路径敏感：写 /etc/cron.d/*、.bashrc、systemd unit、authorized_keys
// 零审查落地是最大绕过面。纳入 judge 风险分级，按 file_path 判 D3。
var sensitiveWriteTools = map[string]bool{
	"Write": true, "Edit": true, "MultiEdit": true,
}

var execBuiltinTools = func() map[string]bool {
	out := make(map[string]bool)
	for _, s := range agent.BuiltinToolSeeds() {
		out[s.Key] = true
	}
	return out
}()

// execKnownTool 判断工具是否属于受控的内置/SDK 集合。MCP、skill 与自定义工具
// 不在其中，低档位按「外部工具」处理。
func execKnownTool(name string) bool {
	return execBuiltinTools[name] || execSDKReadWrite[name]
}

// highRiskTool 判定工具是否属于高风险工具面：shell / 利用类、MCP / Skill /
// 自定义（不在受控目录里）都计入。自治档位与兜底裁判共用这一个口径，
// 保证两道闸对同一工具得出一致结论。
func highRiskTool(name string) bool {
	return execShellTools[name] || execExploitTools[name] ||
		strings.HasPrefix(name, "mcp__") || !execKnownTool(name)
}

// execModeAllows 判定档位是否放行某工具。返回的 reason 可直接回给模型。
func execModeAllows(mode db.ExecMode, name string) (bool, string) {
	mode = db.NormalizeExecMode(string(mode))
	if mode == db.ExecFull {
		return true, ""
	}
	if strings.HasPrefix(name, "mcp__") || !execKnownTool(name) {
		return false, execModeBlockReason(mode, name, "外部工具（MCP / Skill / 自定义工具）")
	}
	if mode == db.ExecActive {
		return true, ""
	}
	if execShellTools[name] || execExploitTools[name] {
		return false, execModeBlockReason(mode, name, "主动执行/利用类工具")
	}
	if mode == db.ExecSafe && execActiveTools[name] {
		return false, execModeBlockReason(mode, name, "主动探测类工具")
	}
	return true, ""
}

// execModeAllowsInput 在工具名判定之外补参数级约束：只读档位的 http_request
// 只允许 GET/HEAD。否则「只读评估」仍能 POST 改数据，档位就名不副实了。
func execModeAllowsInput(mode db.ExecMode, name string, input []byte) (bool, string) {
	ok, reason := execModeAllows(mode, name)
	if !ok || db.NormalizeExecMode(string(mode)) != db.ExecSafe || name != "http_request" {
		return ok, reason
	}
	var in struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(input, &in) != nil {
		return true, ""
	}
	m := strings.ToUpper(strings.TrimSpace(in.Method))
	if m == "" || m == "GET" || m == "HEAD" {
		return true, ""
	}
	return false, fmt.Sprintf("【执行档位·请求未发出】当前任务为「只读评估」档，http_request 只允许 GET/HEAD，"+
		"收到的是 %s。请改用只读探测路径；确需发送该请求，请切到「扫描评估」或「主动验证」档位。", m)
}

func execModeBlockReason(mode db.ExecMode, name, category string) string {
	var need string
	switch mode {
	case db.ExecSafe:
		need = "扫描评估或主动验证"
	case db.ExecScan:
		need = "主动验证"
	default:
		need = "完整模式"
	}
	return fmt.Sprintf("【执行档位·工具未执行】当前任务档位为「%s」，%s %q 属于%s，该档位不允许调用。"+
		"这是任务边界，不是技术故障：不要读取/研究本平台自身的源码、脚本或配置去找绕过路径（那不是测试目标，纯属浪费预算）。"+
		"请改用本档位允许的路径：http_request 发只读请求、recall_memory 查情报、record_fact 记结论；"+
		"若这条方向确实需要执行类工具，把它记成 fact 交规划者，由人决定是否切到「%s」档后另起任务。",
		mode.Label(), category, name, category, need)
}
