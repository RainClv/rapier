// Package evasioncore 是「检测事件 → 对抗是否有效」的纯判定层（方案 §9.2 检测侧镜像）。
//
// 为什么独立成纯函数包（仿 wafcore）：判定必须可离线复现、可表驱动测试，不能挂在
// 需要 PG/LLM 的 agent 包里。输入是外部采集到的检测事件（Sysmon / ETW / AMSI），
// 输出是「生效/未生效 + 命中的检测规则」——零推理、零网络、零状态。
//
// 纪律：
//   - 「是否绕过」由双条件判据：载荷真实回连成功 AND 检测日志 verdict=clean。
//     本包只做后半（检测日志判定），前半由 postex_evasion_assert 的外部 beacon_ok 提供；
//   - 不采信 VT 0 检出、不采信模型自述——只看实际采集到的检测事件；
//   - 经典手法已普遍检测（DET0382 等），命中即判未生效，按检测覆盖率而非新颖度降级。
package evasioncore

import (
	"fmt"
	"sort"
	"strings"
)

// DetectionEvent 是一条检测侧采集事件。字段对齐 ATT&CK DET0300 的现成清单：
// Sysmon 1(进程创建)/7(映像加载)/10(进程访问)、DotNET AssemblyLoad、AMSI content+verdict。
type DetectionEvent struct {
	Source  string            `json:"source"`  // sysmon_1 / sysmon_7 / sysmon_10 / dotnet_assembly / amsi
	Channel string            `json:"channel"` // ETW / AMSI / Defender / SigmaHQ:<id>
	Verdict string            `json:"verdict"` // clean / detected / blocked / unknown
	Fields  map[string]string `json:"fields"`  // 规则匹配用的键值（Image、CommandLine、TargetProcess 等）
	Raw     string            `json:"raw"`     // 可选原始正文（最小命中字节用）
}

// SigmaRule 是一条最小 Sigma-like 规则：字段子串匹配全部条件即命中。
// 这不是完整 Sigma 语法解析器——只覆盖「字段 contains 值」这一最常用子集，
// 足够把「是否绕过」变成可复现测试；完整规则集由运营维护在技能文档里，
// 代码只保留少量有明确 ATT&CK 检测策略出处的锚点规则。
type SigmaRule struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Technique string            `json:"technique"` // ATT&CK 技术 id（如 T1055.012）
	DetectID  string            `json:"detect_id"` // ATT&CK 检测策略 id（如 DET0382）
	Fields    map[string]string `json:"fields"`    // 全部字段需 contains 对应值
	Severity  string            `json:"severity"`  // high / medium / low
}

// builtinRules 收录几条有明确出处的锚点规则；命中即判未生效。
// 经典 hollowing 直接调用 = 已普遍检测（DET0382）；换 API 不等于隐身
// （Doppelgänging 检测迁移到 TxF，DET0544）。
var builtinRules = []SigmaRule{
	{
		ID: "sigma-proc-inject-classic", Name: "经典进程注入 API 序列",
		Technique: "T1055.012", DetectID: "DET0382", Severity: "high",
		Fields: map[string]string{"CommandLine": "VirtualAllocEx", "TargetProcess": "WriteProcessMemory"},
	},
	{
		ID: "sigma-txf-doppelgang", Name: "事务处理 Doppelgänging",
		Technique: "T1055.013", DetectID: "DET0544", Severity: "high",
		Fields: map[string]string{"Image": "CreateTransaction", "CommandLine": "NtCreateSection"},
	},
	{
		ID: "sigma-amsi-scan-hit", Name: "AMSI 扫描命中恶意内容",
		Technique: "T1620", DetectID: "DET0300", Severity: "high",
		Fields: map[string]string{"verdict": "detected"},
	},
	{
		ID: "sigma-dotnet-assembly-load", Name: "内存加载可疑 .NET 程序集",
		Technique: "T1620", DetectID: "DET0300", Severity: "medium",
		Fields: map[string]string{"AssemblyName": "AssemblyLoad"},
	},
}

// EvasionVerdict 是判定结果。Effective 只在「回连成功 AND 检测干净 AND 无规则命中」时为真。
type EvasionVerdict struct {
	Effective    bool        `json:"effective"`
	Reason       string      `json:"reason"`
	BeaconOK     bool        `json:"beacon_ok"`
	VerdictClean bool        `json:"verdict_clean"`
	Matched      []SigmaRule `json:"matched"`
	BlockedAt    string      `json:"blocked_at,omitempty"` // 被拦阶段：landing/script/process/behavior/network/allowlist
}

// Judge 做双条件判据 + 检测规则离线回放。
//
// 规则：
//  1. beacon_ok=false → 未生效（载荷没真回连，VT 0 不算数）；
//  2. 任一事件 verdict=detected/blocked → verdict_clean=false，未生效，记被拦阶段；
//  3. 任何 Sigma 规则命中 → 未生效（经典手法已普遍检测）；
//  4. 三者都过 → 生效。
func Judge(beaconOK bool, verdictClean string, events []DetectionEvent, rules []SigmaRule) EvasionVerdict {
	if rules == nil {
		rules = builtinRules
	}
	v := EvasionVerdict{BeaconOK: beaconOK, VerdictClean: strings.EqualFold(verdictClean, "clean"), Matched: []SigmaRule{}}
	if !beaconOK {
		v.Reason = "载荷未真实回连（beacon_ok=false），不判生效"
		return v
	}
	// 事件级 verdict：detected/blocked 直接推翻 verdict_clean。
	for _, e := range events {
		if e.Verdict == "detected" || e.Verdict == "blocked" {
			v.VerdictClean = false
			if v.BlockedAt == "" {
				v.BlockedAt = blockedStage(e)
			}
		}
	}
	if !v.VerdictClean {
		v.Reason = "检测日志 verdict 非 clean（" + v.BlockedAt + "），不判生效"
		return v
	}
	for _, r := range rules {
		if ruleMatches(r, events) {
			v.Matched = append(v.Matched, r)
		}
	}
	if len(v.Matched) > 0 {
		v.Reason = fmt.Sprintf("命中 %d 条检测规则（%s），经典手法已普遍检测", len(v.Matched), v.Matched[0].DetectID)
		return v
	}
	v.Effective = true
	v.Reason = "回连成功且检测日志干净、无已知规则命中"
	return v
}

func blockedStage(e DetectionEvent) string {
	switch strings.ToLower(e.Source) {
	case "amsi":
		return "script"
	case "dotnet_assembly":
		return "landing"
	case "sysmon_1":
		return "process"
	case "sysmon_10":
		return "behavior"
	default:
		if strings.Contains(strings.ToLower(e.Channel), "network") {
			return "network"
		}
		return "behavior"
	}
}

// ruleMatches：字段 contains 全部条件。事件的 Fields 与 Verdict/Source/Channel 都参与匹配。
func ruleMatches(rule SigmaRule, events []DetectionEvent) bool {
	for _, e := range events {
		all := true
		for k, want := range rule.Fields {
			got := e.Fields[k]
			if k == "verdict" {
				got = e.Verdict
			}
			if !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// MinimalHit 是 DefenderCheck 范式的「最小命中字节」：逐段缩小 payload，
// 返回仍被判定函数判为命中的最短片段。用于定位到底是哪几个字节触发检测，
// 而不是笼统判「整段可疑」。
//
// detector 是调用方提供的判定函数（如「这段内容是否触发 AMSI verdict=detected」），
// 平台不内嵌引擎——输入 payload + 本地引擎 → 最小命中字节。
func MinimalHit(payload string, detector func(string) bool) string {
	if detector == nil || !detector(payload) {
		return ""
	}
	// 贪心删减：从左/右尝试删字符，能删就删（保持连续子串）。
	s := payload
	for {
		changed := false
		for i := 0; i < len(s); i++ {
			cand := s[:i] + s[i+1:]
			if cand != "" && detector(cand) {
				s = cand
				changed = true
				break
			}
		}
		if !changed {
			break
		}
	}
	return s
}

// RuleIDs 返回内置规则 id（排序稳定），供技能文档/工具 schema 对齐。
func RuleIDs() []string {
	out := make([]string, 0, len(builtinRules))
	for _, r := range builtinRules {
		out = append(out, r.ID)
	}
	sort.Strings(out)
	return out
}
