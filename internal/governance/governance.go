// Package internal/governance 是治理能力的纯逻辑层（P0 安全底线）。
//
// 包含四组正交能力，全部为纯函数/数据结构，无 IO、无 PG、无 HTTP——可表驱动单测：
//  1. 审计链 HMAC 签名：在已有 sha256 哈希链之上加本地密钥签名，让"有库权限删改"也可发现；
//  2. 授权凭证：授权书/工单号/授权人/范围/时间窗的规范化与签名哈希，报告导出用；
//  3. 自治档位：Manual/Smart/Autonomous 三档对"工具是否需要人工审批"的判定 + 抗审批疲劳；
//  4. 反馈字段：feedback 作为结构化裁决输入（复用 intercept 骨架，不新建提示词体系）。
//
// 全部是可选治理能力（greenfield §4.11）：默认不改变存量行为，调用方决定是否启用。
package governance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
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
	ID          int64    `json:"id"`
	TaskID      string   `json:"task_id"`
	DocumentRef string   `json:"document_ref"` // 授权书编号/工单号
	Authorizer  string   `json:"authorizer"`   // 授权人
	ScopeText   string   `json:"scope_text"`   // 授权范围描述
	ScopeAssets []string `json:"scope_assets"` // 授权目标（域名/IP/CIDR）
	WindowStart int64    `json:"window_start"` // unix 秒，0=不限
	WindowEnd   int64    `json:"window_end"`   // unix 秒，0=不限
	ApproverSig string   `json:"approver_sig"` // 审批签名哈希外部凭证的指纹
	CreatedAt   int64    `json:"created_at"`
	AuthHash    string   `json:"auth_hash,omitempty"` // 固化哈希（DB 层计算，防篡改）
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
	AutonomyAutonomous Autonomy = "autonomous" // 授权范围内不问，由拦截档位与人工审批兜底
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

// Verdict 是模型兜底裁决的归一化结果。Action 只允许 allow/ask/deny，
// 空值表示裁决不可解析，由调用方按失败策略处理。Reason 供审计展示。
type Verdict struct {
	Action string `json:"decision"`
	Reason string `json:"comment"`
}

// NormalizeVerdict 归一模型裁决：空白兜底 + 白名单校验。返回 ok=false 表示
// 裁决不可解析。早期实现把"decision 合法与否"的判定散在消费端，这里是唯一口径，
// 保证 deny 永远不会因为换行/大小写/前后空白被误读成 allow（fail-closed）。
func NormalizeVerdict(action string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "allow", "ask", "deny":
		return strings.ToLower(strings.TrimSpace(action)), true
	default:
		return "", false
	}
}

// IsVerdictAllow/Ask/Deny 是裁决枚举的便捷判定，避免消费端到处写字符串比较。
func IsVerdictAllow(action string) bool { return action == "allow" }
func IsVerdictAsk(action string) bool   { return action == "ask" }
func IsVerdictDeny(action string) bool  { return action == "deny" }

// ScopeTarget 是一次工具调用解析出的目标候选。Bash 命令与 HTTP 请求都可能
// 携带目标主机/域名，越界判定靠它把"这次动作打向谁"从原始入参里抽出来。
type ScopeTarget struct {
	Host    string // 域名或 IP（不含端口）
	IsIP    bool   // 是否为 IP 字面量
	InScope bool   // 是否落在授权范围内（由调用方填充）
}

// InScopeTarget 判定目标是否落在授权范围集合内（纯函数，表驱动可测）。
// 范围条目可以是域名、IP 或 CIDR；域名按"精确或子域后缀"匹配，IP 按
// CIDR 包含匹配。目标是 IP 字面量时只对 CIDR/IP 条目做包含判定，不拿域名
// 条目去比对——避免"example.com"条目误放行任意 IP。
func InScopeTarget(target string, scope []string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false // 无目标视为越界，交模型按信息不足处理
	}
	// 拆端口：host:port 只取 host。IPv6 字面量带方括号，拆法不同。
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	host = strings.ToLower(host)

	isIP := net.ParseIP(host) != nil
	for _, s := range scope {
		s = strings.TrimSpace(strings.TrimPrefix(s, "["))
		s = strings.TrimSuffix(s, "]")
		if s == "" {
			continue
		}
		// CIDR 条目：目标必须是 IP 且被包含。
		if _, ipnet, err := net.ParseCIDR(s); err == nil {
			if isIP {
				if ipnet.Contains(net.ParseIP(host)) {
					return true
				}
			}
			continue
		}
		// 裸 IP 条目：目标必须是同一 IP 字面量。
		if net.ParseIP(s) != nil {
			if isIP && net.ParseIP(host).Equal(net.ParseIP(s)) {
				return true
			}
			continue
		}
		// 域名条目：目标不是 IP 时按子域后缀匹配。
		if !isIP {
			d := strings.ToLower(s)
			if host == d || strings.HasSuffix(host, "."+d) {
				return true
			}
		}
	}
	return false
}

// ScopeHost 从 Bash 命令文本中提取最可能的目标主机（首个 URL/域名/IP 形貌
// 的 token）。这是启发式抽取，不是完整解析——只用于给越界判定一个候选，
// 判不清时返回空串，由调用方按信息不足处理，不据此阻断。
func ScopeHost(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	// URL 形态：http(s)://host 优先。
	for _, re := range []*regexp.Regexp{urlHostRe, ipHostRe} {
		if m := re.FindStringSubmatch(cmd); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

var (
	urlHostRe = regexp.MustCompile(`(?i)https?://\[?([0-9A-Za-z.-]+)`)
	ipHostRe  = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
)

// FatigueTracker 是进程内、按任务键的连续自动放行计数器（并发安全）。
// 旧实现按工具名全局累计，跨任务/跨会话串味：任务 A 连续放行 20 次会
// 让任务 B 的第一次高风险动作被误强制回问。这里按 key（建议 taskID+tool）
// 分桶，key 为空时回落到工具名（保持单任务旧行为可读）。
type FatigueTracker struct {
	mu sync.Mutex
	m  map[string]int
}

// NewFatigueTracker 返回空计数器的引用。
func NewFatigueTracker() *FatigueTracker {
	return &FatigueTracker{m: make(map[string]int)}
}

// Hits 返回 key 当前的连续自动放行次数。
func (t *FatigueTracker) Hits(key string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[key]
}

// Record 累加一次连续放行（delta>0）或清零（delta<0）。清零用 delete 而非
// 置零，避免长会话里 map 无限膨胀。
func (t *FatigueTracker) Record(key string, delta int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if delta < 0 {
		delete(t.m, key)
		return
	}
	t.m[key]++
}

// Reset 清空全部计数（进程级自治档位变更时调用，避免旧计数污染新档位）。
func (t *FatigueTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.m = make(map[string]int)
}

// --- 4. 反馈裁决字段 -----------------------------------------------------

// Feedback 是人对一次工具调用/意图的结构化反馈，作为裁决输入字段进入 intercept，
// 复用现有 Decision 骨架，不新建提示词体系。
type Feedback struct {
	Kind      string `json:"kind"`   // approve_once / deny / steer / scope_note
	Target    string `json:"target"` // tool key / intent id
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
