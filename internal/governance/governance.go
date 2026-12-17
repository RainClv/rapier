// Package internal/governance 是治理能力的纯逻辑层（P0 安全底线）。
//
// 包含四组正交能力，全部为纯函数/数据结构，无 IO、无 PG、无 HTTP——可表驱动单测：
//   1. 审计链 HMAC 签名：在已有 sha256 哈希链之上加本地密钥签名，让"有库权限删改"也可发现；
//   2. 授权凭证：授权书/工单号/授权人/范围/时间窗的规范化与签名哈希，报告导出用；
//   3. 自治档位：Manual/Smart/Autonomous 三档对"工具是否需要人工审批"的判定 + 抗审批疲劳；
//   4. 反馈字段：feedback 作为结构化裁决输入（复用 intercept 骨架，不新建提示词体系）。
//
// 全部是可选治理能力（greenfield §4.11）：默认不改变存量行为，调用方决定是否启用。
package governance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// --- 1. 审计链 HMAC -------------------------------------------------------

// SignEvent 用本地密钥对事件哈希做 HMAC-SHA256。key 为空时返回空串（未启用签名，
// 存量行为不变）。签名与 event_hash 分开存，验签失败说明有人改了事件或换了密钥。
func SignEvent(key []byte, eventHash string) string {
	if len(key) == 0 || eventHash == "" {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(eventHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyEvent 常量时间比较验签。未启用（sig 空）时返回 true。
func VerifyEvent(key []byte, eventHash, sig string) bool {
	if sig == "" {
		return true
	}
	if len(key) == 0 {
		return false
	}
	want := SignEvent(key, eventHash)
	return hmac.Equal([]byte(strings.ToLower(sig)), []byte(strings.ToLower(want)))
}

// --- 2. 授权凭证 ---------------------------------------------------------

// Authorization 是一次测试授权的凭证记录。报告导出时嵌入声明与哈希。
type Authorization struct {
	ID           int64    `json:"id"`
	TaskID       string   `json:"task_id"`
	DocumentRef  string   `json:"document_ref"`  // 授权书编号/工单号
	Authorizer   string   `json:"authorizer"`    // 授权人
	ScopeText    string   `json:"scope_text"`    // 授权范围描述
	ScopeAssets  []string `json:"scope_assets"`  // 授权目标（域名/IP/CIDR）
	WindowStart  int64    `json:"window_start"`  // unix 秒，0=不限
	WindowEnd    int64    `json:"window_end"`    // unix 秒，0=不限
	ApproverSig  string   `json:"approver_sig"`  // 审批签名哈希外部凭证的指纹
	CreatedAt    int64    `json:"created_at"`
	AuthHash     string   `json:"auth_hash,omitempty"` // 固化哈希（DB 层计算，防篡改）
}

// AuthorizationHash 返回凭证的规范化哈希（字段排序稳定，空值参与）。
// 签名哈希存证后，任何对授权书内容的改动都会让哈希对不上。
func AuthorizationHash(a Authorization) string {
	assets := append([]string(nil), a.ScopeAssets...)
	sort.Strings(assets)
	parts := []string{
		a.TaskID, a.DocumentRef, a.Authorizer, a.ScopeText,
		strings.Join(assets, ","),
		fmt.Sprintf("%d", a.WindowStart), fmt.Sprintf("%d", a.WindowEnd),
		a.ApproverSig, fmt.Sprintf("%d", a.CreatedAt),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])
}

// AuthorizationActive 判断授权凭证在 at 时刻是否仍有效。
func AuthorizationActive(a Authorization, at int64) bool {
	if a.WindowStart > 0 && at < a.WindowStart {
		return false
	}
	if a.WindowEnd > 0 && at > a.WindowEnd {
		return false
	}
	return strings.TrimSpace(a.DocumentRef) != ""
}

// AuthorizationStatement 生成报告里嵌的可读授权声明（含哈希）。
func AuthorizationStatement(a Authorization) string {
	if strings.TrimSpace(a.DocumentRef) == "" {
		return "授权声明：本次测试未绑定授权凭证（操作者知情接受）。"
	}
	window := "不限时间"
	if a.WindowStart > 0 || a.WindowEnd > 0 {
		window = fmt.Sprintf("%s ~ %s",
			unixLabel(a.WindowStart, "不限"), unixLabel(a.WindowEnd, "不限"))
	}
	return fmt.Sprintf("授权声明：凭证 %s（授权人 %s），范围 %s，有效期 %s。凭证哈希 %s。",
		a.DocumentRef, orUnknown(a.Authorizer), orUnknown(a.ScopeText), window, AuthorizationHash(a))
}

func unixLabel(ts int64, fallback string) string {
	if ts <= 0 {
		return fallback
	}
	return time.Unix(ts, 0).UTC().Format("2006-01-02")
}
func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "未填写"
	}
	return s
}

// --- 3. 自治档位与抗审批疲劳 ---------------------------------------------

type Autonomy = string

const (
	AutonomyManual     Autonomy = "manual"     // 每个高风险动作都问
	AutonomySmart      Autonomy = "smart"      // 仅新手法/越界时问（默认）
	AutonomyAutonomous Autonomy = "autonomous" // 授权范围内不问，Kill Switch 兜底
)

// NormalizeAutonomy 归一档位，未知值回落 smart（保守但不阻断）。
func NormalizeAutonomy(v string) Autonomy {
	// 返回归一后的规范常量，不能返回原始 v——否则 " MANUAL " / "Manual" 等
	// 非全小写输入通过校验后仍带着原始大小写，调用方与 AutonomyManual 常量的
	// 相等判断失败，manual 档会静默退化成 smart 行为。
	switch Autonomy(strings.ToLower(strings.TrimSpace(v))) {
	case AutonomyManual:
		return AutonomyManual
	case AutonomyAutonomous:
		return AutonomyAutonomous
	case AutonomySmart:
		return AutonomySmart
	default:
		return AutonomySmart
	}
}

// AskDecision 判定一个工具调用是否需要人工审批。
//   - highRisk：是否命中高风险工具面（postex_*/外带/shell 等，由调用方传入）；
//   - novel：是否是本次任务首次出现的手法/目标（Smart 档只对这类问）；
//   - fatigueHits：同一规则的连续自动放行次数，达到阈值后强制问一次（抗审批疲劳）。
func AskDecision(level Autonomy, highRisk, novel bool, fatigueHits int) bool {
	level = NormalizeAutonomy(level)
	switch level {
	case AutonomyManual:
		return highRisk
	case AutonomyAutonomous:
		// 抗疲劳：即使全自动，连续放行过多也强制回问一次。
		return fatigueHits >= FatigueThreshold
	case AutonomySmart:
		if fatigueHits >= FatigueThreshold {
			return true
		}
		return highRisk && novel
	default:
		return true
	}
}

// FatigueThreshold 连续自动放行多少次后强制回问一次。
const FatigueThreshold = 20

// --- 4. 反馈裁决字段 -----------------------------------------------------

// Feedback 是人对一次工具调用/意图的结构化反馈，作为裁决输入字段进入 intercept，
// 复用现有 Decision 骨架，不新建提示词体系。
type Feedback struct {
	Kind      string `json:"kind"`      // approve_once / deny / steer / scope_note
	Target    string `json:"target"`    // tool key / intent id
	Reason    string `json:"reason"`
	ScopeNote string `json:"scope_note,omitempty"` // 人补充的范围说明（不进模型不可信边界）
	CreatedAt int64  `json:"created_at"`
}

// ValidFeedbackKind 校验反馈类型白名单。
func ValidFeedbackKind(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "approve_once", "deny", "steer", "scope_note":
		return true
	}
	return false
}
