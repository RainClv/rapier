package server

import (
	"fmt"

	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// 任务级工作流阶段门控（V2.3.0）。
//
// 与 exec_mode 的分工：档位管「权限上限」（能不能碰 shell / 主动利用），
// 阶段管「流程顺序」（当前阶段该不该动手）。两者取交集，任一拒绝都不执行；
// 阶段为空（存量任务）时这层完全不介入，行为与 V2.2.4 一致。
//
// 设计取舍同样是不枚举「允许什么」：只列两个收敛阶段（资产发现、报告交付）
// 里不该出现的执行类能力。中间阶段保持宽松，避免把还没建模好的工具误伤成
// 默认关闭——阶段门控的价值在「不该动手时挡住」，不在穷举所有工具。

// phaseControlTools 必须在任何阶段可用，否则任务进入某阶段后无法再切出来。
var phaseControlTools = map[string]bool{
	"set_task_phase":          true,
	"check_phase_gate":        true,
	"advance_task_phase":      true,
	"recommend_next_phase":    true,
	"check_report_evidence":   true,
	"prepare_report_snapshot": true,
	"render_report":           true,
	// 后渗透的清理/关闭是收尾动作：窗口关闭或进入 report 后仍须可执行，
	// 否则会留下无法清理的立足点（方案 §5）。只读 status 也全程放行。
	"postex_foothold_cleanup": true,
	"postex_session_close":    true,
	"postex_status":           true,
}

// postexExecTools 是后渗透执行类工具。recon/scan 阶段与 report 阶段拦截
// （report 阶段只允许上面的清理/关闭/只读），postex 阶段放行。
// 这些工具登记句柄并把回显收证成工件，自身不下发命令。
var postexExecTools = map[string]bool{
	"postex_session_register":  true,
	"postex_cmd_record":        true,
	"postex_credential_store":  true,
	"postex_foothold_register": true,
	"postex_loot_record":       true,
	"postex_evasion_assert":    true,
	"postex_channel_open":      true,
}

// postexAllowedInPhase 判断某阶段是否允许后渗透执行类工具。
// 后渗透执行只在 postex（主战场）与 verify（取证复用工件）两个阶段放行；
// recon/scan/exploit/report 一律拦截。过去 exploit/scan 沿用"中间阶段宽松"
// 口径放行，导致 recon 阶段派一条 exploit 手法意图即可事后追认到 exploit
// 阶段并直接跑后渗透工具，阶段门形同虚设（审计 A4）。
func postexAllowedInPhase(p db.WorkflowPhase) bool {
	switch db.NormalizeWorkflowPhase(string(p)) {
	case db.WorkflowPostEx, db.WorkflowVerify:
		return true
	default:
		return false
	}
}

// phaseToolAllows 判定阶段是否放行某工具。返回 reason 可直接回给模型。
func phaseToolAllows(phase db.WorkflowPhase, name string) (bool, string) {
	p := db.NormalizeWorkflowPhase(string(phase))
	if p == db.WorkflowNone || phaseControlTools[name] {
		return true, ""
	}
	// 后渗透执行类工具：仅 recon/report 拦截，其余阶段（含 postex）放行。
	// phaseControlTools 里的清理/关闭/只读已在上面提前放行。
	if postexExecTools[name] && !postexAllowedInPhase(p) {
		return false, fmt.Sprintf("【工作流阶段·工具未执行】当前任务处于「%s」阶段，不允许调用后渗透执行工具 %q。"+
			"后渗透动作请用 advance_task_phase 推进到「后渗透与横向」阶段后再执行；"+
			"确需回退请用 set_task_phase，不要绕开门控。", p.Label(), name)
	}
	if p != db.WorkflowRecon && p != db.WorkflowReport {
		return true, ""
	}
	blocked := actool.CategoryOf(name) == actool.CategoryExecute ||
		execShellTools[name] || execExploitTools[name] || postexExecTools[name]
	if !blocked {
		return true, ""
	}
	return false, fmt.Sprintf("【工作流阶段·工具未执行】当前任务处于「%s」阶段，不允许调用执行类工具 %q。"+
		"本阶段只做%s。确认当前阶段工作已完成，请用 advance_task_phase 推进阶段后再执行；"+
		"确需回退阶段请用 set_task_phase 显式切换，不要绕开门控。",
		p.Label(), name, phaseAllowedWork(p))
}

func phaseAllowedWork(p db.WorkflowPhase) string {
	if db.NormalizeWorkflowPhase(string(p)) == db.WorkflowReport {
		return "报告编排与证据核对"
	}
	return "资产发现、被动情报与结论写回"
}
