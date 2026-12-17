package db

import "strings"

// WorkflowPhase 是任务级工作流阶段，和 exploration_nodes.payload->>'phase'
// 里的方法学手法（sqli/xss/idor…）是两个正交概念：前者管「现在允许做什么」，
// 后者管「这条意图用的是什么手法」。历史上项目只有后者，所以这里另起一列
// tasks.workflow_phase，避免污染既有 phase 语义。
//
// 空字符串表示「未启用阶段门控」：存量任务与旧 API 的行为完全不变。
// 一旦显式设置阶段，执行期就会按阶段约束工具面（见 server/phase_gate.go）。
type WorkflowPhase string

const (
	WorkflowRecon   WorkflowPhase = "recon"   // 资产发现与被动情报
	WorkflowScan    WorkflowPhase = "scan"    // 主动扫描与指纹识别
	WorkflowExploit WorkflowPhase = "exploit" // 利用与绕过
	WorkflowPostEx  WorkflowPhase = "postex"  // 后渗透、持久化、凭据与横向
	WorkflowVerify  WorkflowPhase = "verify"  // 复现、证据绑定、结论确认
	WorkflowReport  WorkflowPhase = "report"  // 报告编排与交付
	WorkflowNone    WorkflowPhase = ""        // 未启用门控
)

// NormalizeWorkflowPhase 归一到合法阶段；未知值回落到「未启用」而不是锁死任务。
func NormalizeWorkflowPhase(v string) WorkflowPhase {
	switch WorkflowPhase(strings.ToLower(strings.TrimSpace(v))) {
	case WorkflowRecon, WorkflowScan, WorkflowExploit, WorkflowPostEx, WorkflowVerify, WorkflowReport:
		return WorkflowPhase(strings.ToLower(strings.TrimSpace(v)))
	default:
		return WorkflowNone
	}
}

// ValidWorkflowPhase 供 API 入参校验：拒绝未知值，不接受静默回落。
func ValidWorkflowPhase(v string) bool {
	return v != "" && NormalizeWorkflowPhase(v) != WorkflowNone
}

// WorkflowPhases 返回固定顺序的阶段列表，供工具返回给模型与前端展示。
func WorkflowPhases() []WorkflowPhase {
	return []WorkflowPhase{WorkflowRecon, WorkflowScan, WorkflowExploit, WorkflowPostEx, WorkflowVerify, WorkflowReport}
}

// Label 返回可直接写进 prompt 与拦截文案的中文名。
func (p WorkflowPhase) Label() string {
	switch NormalizeWorkflowPhase(string(p)) {
	case WorkflowRecon:
		return "资产发现"
	case WorkflowScan:
		return "扫描识别"
	case WorkflowExploit:
		return "利用绕过"
	case WorkflowPostEx:
		return "后渗透与横向"
	case WorkflowVerify:
		return "验证取证"
	case WorkflowReport:
		return "报告交付"
	default:
		return "未设阶段"
	}
}

// Next 返回顺序上的下一阶段；末尾阶段返回自身，供 recommend_next_phase 使用。
func (p WorkflowPhase) Next() WorkflowPhase {
	phases := WorkflowPhases()
	for i, phase := range phases {
		if phase == p && i+1 < len(phases) {
			return phases[i+1]
		}
	}
	return p
}
