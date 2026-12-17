package agent

import (
	"log"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 意图手法 phase → 任务工作流阶段 的映射与自动推进。
//
// 为什么需要它：workflow_phase（recon→scan→exploit→postex→verify→report）管
// 「现在允许做什么」，意图 payload 里的 phase（sqli/cmdi/…）管「这条意图用什么
// 手法」——两者正交。门控（server/phase_gate.go）只约束**工具调用**，不约束
// **意图派发**，于是 planner 可以无视阶段直接派高阶手法：实测 scan 阶段的任务
// 派出了 sqli / request-smuggling 意图，exploit 阶段的任务派出了 cmdi /
// path-traversal 意图。阶段标签与实际行为脱节，UI 上看着就像「没走流程」。
//
// 这里补的是「阶段追上行为」这一层：planner 派出某类手法的意图时，若该手法
// 属于更靠后的流程阶段，就把任务的 workflow_phase 推进到对应阶段。
// 只前进不回退——回退会让阶段倒退、清理类动作失去入口。
//
// 语义边界：这是**事后追认**，不是门控。阶段推进不拦任何动作，任务不会因此停下。

// WorkflowPhaseForMethod 返回某手法所属的流程阶段（host 侧自动推进用）。
// 未知手法返回 WorkflowNone。
func WorkflowPhaseForMethod(phase string) db.WorkflowPhase {
	return phaseToWorkflowPhase(phase)
}

// WorkflowPhaseOrder 返回阶段在推进顺序里的位次（0=最早）；未启用返回 -1。
func WorkflowPhaseOrder(p db.WorkflowPhase) int {
	return workflowPhaseOrder(p)
}

// phaseToWorkflowPhase 把方法学手法归到流程阶段。
//
// 归类依据是 methodology_phases 的 grp 分组（recon/inject/auth/host/…）：
//   - recon 组（指纹/子域/路径爆破/参数发现）→ 资产发现与扫描
//   - host 组（提权/横移/凭据/持久化）      → 后渗透
//   - 其余可利用手法（注入/认证/逻辑/…）     → 利用绕过
//   - 取证类（隐写/取证）                    → 验证取证
//
// 未知手法返回空串：不做推进（未知不等于靠后阶段，猜错会把任务推进到不该去的阶段）。
func phaseToWorkflowPhase(phase string) db.WorkflowPhase {
	p := strings.ToLower(strings.TrimSpace(phase))
	if p == "" {
		return db.WorkflowNone
	}
	switch p {
	// 资产发现/扫描类
	case "fingerprint", "subdomain", "subdomain-takeover", "port-scan",
		"path-brute", "param-discovery", "source-leak":
		return db.WorkflowScan
	// 后渗透类：提权、横移、凭据、持久化、域内
	case "host-privesc", "lateral-movement", "ad-attack", "postex",
		"persistence", "credential-access":
		return db.WorkflowPostEx
	// 取证类
	case "forensics-stego":
		return db.WorkflowVerify
	}
	// 注入/认证/逻辑/二进制/云/密码学/AI/移动端/反序列化等 → 利用绕过
	if _, ok := methodologyGroupOf(p); ok {
		return db.WorkflowExploit
	}
	return db.WorkflowNone
}

// methodologyGroupOf 返回手法在方法学清单里的分组；不在清单里返回 ("", false)。
func methodologyGroupOf(phase string) (string, bool) {
	switch phase {
	case "weak-cred", "auth-bypass", "session-abuse", "idor", "authz-misconfig",
		"api-abuse", "cors":
		return "auth", true
	case "sqli", "xss", "hpp", "cmdi", "nosql", "ssti", "graphql", "xxe",
		"deserialization", "file-upload", "crlf", "path-traversal",
		"open-redirect", "ssrf", "websocket", "request-smuggling",
		"prototype-pollution":
		return "inject", true
	case "logic-flaw", "cache-deception":
		return "logic", true
	case "binary-exploit", "reverse-analysis":
		return "binary", true
	case "cloud-container":
		return "cloud", true
	case "crypto-attack":
		return "crypto", true
	case "llm-app":
		return "ai", true
	case "mobile-app":
		return "mobile", true
	}
	return "", false
}

// workflowPhaseOrder 是阶段推进顺序，用于比较「当前阶段」与「目标阶段」。
func workflowPhaseOrder(p db.WorkflowPhase) int {
	switch db.NormalizeWorkflowPhase(string(p)) {
	case db.WorkflowRecon:
		return 0
	case db.WorkflowScan:
		return 1
	case db.WorkflowExploit:
		return 2
	case db.WorkflowPostEx:
		return 3
	case db.WorkflowVerify:
		return 4
	case db.WorkflowReport:
		return 5
	default:
		return -1
	}
}

// SetAutoAdvancePhase 注入「按意图手法自动推进任务阶段」的回调。
// 回调签名：(意图手法 phase) -> (是否推进, 新阶段)。nil = 关闭该行为。
//
// host 侧绑定到 setWorkflowPhase（server/phase_tools.go）：那边同时写 DB 与内存态。
// agent 包不依赖 server，保持既有分层（跟 postexWindowEnd 同一模式）。
func (t *ToolSet) SetAutoAdvancePhase(fn func(phase string) (bool, db.WorkflowPhase)) {
	t.autoAdvancePhase = fn
}

// maybeAutoAdvancePhase 在写入带 phase 的意图后调用：把任务阶段推进到该手法
// 所属的流程阶段（只前进）。planner 派高阶手法时阶段自动跟上实际行为。
//
// 失败不阻断意图写入：阶段推进是记账，不是业务动作，写不进去不该让整条意图丢失。
func (t *ToolSet) maybeAutoAdvancePhase(phase string) {
	if t == nil || t.autoAdvancePhase == nil || t.taskID == 0 {
		return
	}
	target := phaseToWorkflowPhase(phase)
	if target == db.WorkflowNone {
		return
	}
	advanced, next := t.autoAdvancePhase(phase)
	if advanced && next != db.WorkflowNone {
		log.Printf("[phase] task %d 阶段自动推进到 %s（意图手法 %s）", t.taskID, next.Label(), phase)
	}
}
