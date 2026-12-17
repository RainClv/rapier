package server

import "strings"

// 哪些工具的输出算"外部不可信来源"。
//
// 判据不是"是不是我们写的"，而是"内容由谁决定"：目标系统返回的响应体、
// 命令的 stdout、MCP server 的实现、用户配的自定义 HTTP 端点——这些都可能是
// 攻击者投毒的文本。RAPIER 自己的领域工具（graph_overview / node_detail /
// record_fact / list_findings…）返回的是本系统生成的结构化数据，不算外部。
//
// 漏判的后果是"少包一层边界标签"（可接受，输出仍会被剥掉 ANSI/不可见字符）；
// 误判的后果是给系统消息加噪音。所以这里宁可宽一点。

// 明确属于"跑命令 / 开交互会话"的工具。SDK 内置的 bash 与 RAPIER 的 shell_* 都在内。
var commandToolNames = map[string]bool{
	"bash": true, "bash_output": true, "bash_kill": true,
	"shell_open": true, "shell_send": true, "shell_read": true,
	"shell_close": true, "shell_list": true,
}

// 这些领域工具把目标系统的响应原文或由它派生的判定带进输出。判定模板是我们写
// 的，但填入的指纹、正文片段、状态与观测值由目标决定，因此和 bash/traffic_* 同
// 样需要 <untrusted_output> 边界。本系统的纯图操作工具不在此列。
var targetDerivedToolNames = map[string]bool{
	"http_request": true, "waf_probe": true, "login_check": true,
	"validate_finding": true, "honeypot_probe": true, "browser_xss_assert": true,
	"passive_recon": true, "takeover_check": true,
	"subdomain_enum": true, "js_audit": true, "session_login": true,
	"scan_with_nuclei": true, "nuclei_parse": true, "import_scan": true,
	"import_assets": true, "replay_finding_evidence": true,
	"verify_control_differential": true, "race_burst": true, "scan_sensitive_data": true,
}

// derivedReadToolNames re-read text that was already persisted from target
// observations. The call is local and the tool itself is ours, but the payload
// can quote target output (node payloads, worker final messages, activity
// details), so the result gets a "derived" boundary instead of no boundary.
var derivedReadToolNames = map[string]bool{
	"node_detail": true, "get_worker_output": true, "get_worker_trace": true,
}

func (s *Server) isDerivedTool(name string) bool {
	if name == "" {
		return false
	}
	return derivedReadToolNames[strings.ToLower(name)]
}

func (s *Server) isExternalTool(name string) bool {
	if name == "" {
		return false
	}
	// 注册表里的命令工具名是 "Bash"（大写 B），而 shell_* 是小写。按大小写敏感
	// 查表会让最高频的 Bash 漏掉 <untrusted_output> 边界——实测就是这个口径漂移。
	// 这里统一按小写比较；自定义工具名仍按用户配置的原名精确匹配。
	low := strings.ToLower(name)
	if commandToolNames[low] || targetDerivedToolNames[low] {
		return true
	}
	// MCP 工具由 server/assembly.go 展开为 mcp__<server>__<tool>。
	if strings.HasPrefix(low, "mcp__") {
		return true
	}
	// 抓到的流量原文来自目标系统。
	if strings.HasPrefix(low, "traffic_") {
		return true
	}
	// 长期记忆（recall_memory）是模型从历次目标侧观察里抄下来的笔记，可能含
	// 目标投毒的文本：对它一律包边界标签，与「我们自己生成的结构化数据」不同。
	if low == "recall_memory" {
		return true
	}
	// 自定义工具（command / http 模板）：内容由用户配置的外部端点或命令决定。
	s.externalMu.RLock()
	custom := s.externalCustom[name]
	s.externalMu.RUnlock()
	return custom
}
