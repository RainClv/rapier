package db

// ExecMode 是任务级的执行权限档位。它是一把总闸：在逐条 intercept 规则之外，
// 用一个档位一次切换 agent 能碰的工具面，对标 AutoRedTeam-Orchestrator 的
// safe → scan → active-lab → full 四级权限。
//
// 默认 full，保证存量任务与旧 API 的行为完全不变（见 NormalizeExecMode）。
type ExecMode string

const (
	// ExecSafe 只读评估：被动情报、图读写与结论写回可用；主动扫描、利用与
	// 任意 shell 一律拒绝。
	ExecSafe ExecMode = "safe"
	// ExecScan 扫描评估：在 safe 之上放开扫描/探测类工具；仍拒绝利用与
	// 任意 shell。
	ExecScan ExecMode = "scan"
	// ExecActive 主动验证：放开 shell 与漏洞验证类工具，仍拒绝外部工具
	// （MCP / 自定义工具）的自动放行。
	ExecActive ExecMode = "active"
	// ExecFull 完整模式：不额外限制，沿用 intercept 逐条规则。
	ExecFull ExecMode = "full"
)

// NormalizeExecMode 把外部输入归一到合法档位。空值/未知值一律回落到 full：
// 权限档位是新增的约束，不能因为拼错一个字就悄悄把老任务锁死。
func NormalizeExecMode(v string) ExecMode {
	switch ExecMode(v) {
	case ExecSafe, ExecScan, ExecActive, ExecFull:
		return ExecMode(v)
	default:
		return ExecFull
	}
}

// Label 返回可直接展示/写进 prompt 的中文名。
func (m ExecMode) Label() string {
	switch NormalizeExecMode(string(m)) {
	case ExecSafe:
		return "只读评估"
	case ExecScan:
		return "扫描评估"
	case ExecActive:
		return "主动验证"
	default:
		return "完整模式"
	}
}

// ValidExecMode 供 API 入参校验使用：拒绝未知档位，不接受静默回落。
func ValidExecMode(v string) bool {
	switch ExecMode(v) {
	case ExecSafe, ExecScan, ExecActive, ExecFull:
		return true
	default:
		return false
	}
}
