// Package wafcore 是「响应 → 拦截形态」的纯判定层（来源：ARTEX 二开分支 L5，
// 经蒸馏：只取判定与换层动作，不搬绕过矩阵）。
//
// 为什么独立成包、且不带任何 IO/状态：
//
//	判定逻辑挂在 agent 包里时，测「正常 200 页会不会被误判成拦截」要拖整个 agent
//	的依赖（PG、LLM provider、工具注册）。抽出来之后这一层只吃 (status, headers,
//	body) 三个值，误判反例可以当普通表驱动测试跑。
//
// 与原实现的两处刻意差异（蒸馏结论）：
//
//  1. **不搬绕过矩阵**。原项目的 BypassPlan 把「双编码/内联注释/分块传输」等 12 条
//     变形连同可执行命令写进 Go 代码；RAPIER 侧这类知识维护在
//     skills/waf-bypass-techniques/WAF_PRODUCT_MATRIX.md（加厂商不用改代码），
//     而 agent/domain_waf.go 的 waf_probe 已经把「变形 × 对照」做成确定性执行。
//     判定层再抄一份矩阵，等于同一件事三个真值源。
//  2. **保留「判定之后的动作」**，但只保留换层：同一入口连续被拦时，有效动作是
//     换入口/换协议/换层/换载体，而不是第 4 个编码变体。这里给结构化步骤
//     （layer/action/why），不给现成命令——RAPIER 的执行层是 http_request 与
//     Bash，塞一份带 T 占位符的 curl 反而容易跑错目标。
//
// 硬约束：厂商指纹只用于「告诉模型前面站的是谁」，**不能单独判成拦截**。
// 大量正常站点挂着 Cloudflare（cf-ray 头），若见指纹就判拦截，误判率会高到
// 让 waf_probe 的结论不可用。判定必须由状态码或正文语义给出证据。
package wafcore

import (
	"fmt"
	"sort"
	"strings"
)

// Kind 是拦截形态。
const (
	KindNone      = "none"
	KindWAF       = "waf"           // 有厂商指纹且有拦截证据
	KindBlockPage = "block-page"    // 拦截页/拒绝页（403/406/418/501/503 + 拒绝语义）
	KindCDNChal   = "cdn-challenge" // CDN 人机挑战（Cloudflare 1020/1015、cf-mitigated）
	KindCaptcha   = "captcha"       // 验证码/滑块
	KindRateLimit = "rate-limit"    // 限流（429 / too many requests）
	KindIPBan     = "ip-ban"        // 连不上（重置/超时）——IP 层封禁
	KindAuthProxy = "auth-proxy"    // 407 代理认证
)

// Interception 是一次拦截判定结果。
type Interception struct {
	Kind       string   `json:"kind"`       // 见上方常量
	Vendor     string   `json:"vendor"`     // cloudflare/akamai/... 空 = 未识别
	Confidence string   `json:"confidence"` // observed（有明确指纹或状态码证据）| inferred（靠泛化语义）
	Evidence   []string `json:"evidence"`   // 判据：哪条头 / 哪段正文 / 哪个状态码
	Retryable  bool     `json:"retryable"`  // 换参数/换路径是否有意义（ip-ban 时 false）
}

// IsIntercepted 报告这是不是一次拦截。
func (i Interception) IsIntercepted() bool { return i.Kind != "" && i.Kind != KindNone }

// Summary 一行摘要，直接进工具返回与 activity。
func (i Interception) Summary() string {
	if !i.IsIntercepted() {
		if i.Vendor != "" {
			return "未被拦截（前面有 " + i.Vendor + "，但本次没有拦截证据）"
		}
		return "未被拦截"
	}
	v := i.Vendor
	if v == "" {
		v = "unknown"
	}
	return fmt.Sprintf("%s / 厂商 %s / 置信 %s / 可重试 %v / 判据 %s",
		i.Kind, v, i.Confidence, i.Retryable, strings.Join(i.Evidence, "; "))
}

// vendorFingerprints 是厂商指纹：在 头（小写）或 正文（小写）里搜到即记录，
// 顺序即优先级，先命中先记。**记录不等于拦截**，见包注释。
var vendorFingerprints = []struct {
	vendor string
	needle []string
}{
	{"cloudflare", []string{"cf-ray", "cf-mitigated", "cf-chl", "__cf_bm", "cloudflare", "just a moment", "attention required! | cloudflare", "checking your browser"}},
	{"akamai", []string{"akamai-ghost", "ak_bmsc", "_abck", "akamai reference"}},
	{"imperva", []string{"incapsula", "_incap_ses", "visid_incap", "incident id"}},
	{"f5", []string{"bigipserver", "the requested url was rejected"}},
	{"aws-waf", []string{"x-amzn-waf", "awselb", "aws-waf-token"}},
	{"aliyun", []string{"errors.aliyun.com", "aliyun_waf", "acw_sc__v2", "aliyungfw"}},
	{"tencent", []string{"waf.tencent", "tencent_waf", "waf.qq.com"}},
	{"safedog", []string{"safedog"}},
	{"sinesafe", []string{"sinesafe", "sinasafe"}},
	{"360waf", []string{"wangzhan.360", "360wzws", "360waf"}},
	{"modsecurity", []string{"mod_security", "modsecurity", "not acceptable!"}},
	{"wallarm", []string{"wallarm"}},
	{"sucuri", []string{"sucuri_cloudproxy", "sucuri website firewall"}},
}

// blockBodyPatterns 是「拒绝访问」语义。只在【非 2xx】上生效——正常页面里出现
// forbidden / 安全防护 / 禁止访问 这类词太常见（文档、博客、报错页），
// 在 200 上用它会把正常响应误判成拦截。
var blockBodyPatterns = []string{
	"access denied", "request blocked", "blocked by", "forbidden", "not acceptable",
	"security policy", "has been blocked", "suspicious activity",
	"your ip has been", "ip 已被", "拦截", "非法请求", "安全防护", "禁止访问",
	"请求被拒绝", "访问受限",
}

// rateLimitPatterns / captchaPatterns 在任意状态码上生效：这两类词极少出现在
// 正常业务正文里，且限流页/验码页常以 200 返回（Cloudflare 挑战页就是 200）。
var (
	rateLimitPatterns = []string{"too many requests", "rate limit", "访问过于频繁", "请求过于频繁", "频率限制", "slow down"}
	captchaPatterns   = []string{"recaptcha", "hcaptcha", "geetest", "slide to verify", "滑动验证", "turnstile"}
)

// bodyScanLimit 是正文判定的扫描上限：拦截页的特征都在首屏，扫全量只会拖慢。
const bodyScanLimit = 8192

// NormalizeResp 把一次响应压成判定所需的三个面：状态码、头流（小写、稳定排序）、
// 正文（小写、截断）。稳定排序是为了让判据字符串（evidence）可复算、可回归比对。
func NormalizeResp(status int, headers map[string]string, body string) (int, string, string) {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(strings.ToLower(k))
		b.WriteString(": ")
		b.WriteString(strings.ToLower(headers[k]))
		b.WriteString("\n")
	}
	bodyLower := strings.ToLower(body)
	if len(bodyLower) > bodyScanLimit {
		bodyLower = bodyLower[:bodyScanLimit]
	}
	return status, b.String(), bodyLower
}

// Detect 判一次响应是否被拦、被谁拦、能不能重试。
//
// 判据顺序（先状态码、后正文语义）保证结论可复算：同一 (status, headers, body)
// 永远得到同一结果，不使用任何随机或时间因素。
func Detect(status int, headers map[string]string, body string) Interception {
	status, head, bodyLower := NormalizeResp(status, headers, body)
	in := Interception{Kind: KindNone, Confidence: "observed", Retryable: true}

	// ① 厂商指纹：只记录「前面站着谁」，不直接判拦截。
	hay := head + "\n" + bodyLower
	for _, fp := range vendorFingerprints {
		for _, n := range fp.needle {
			if strings.Contains(hay, n) {
				in.Vendor = fp.vendor
				in.Evidence = append(in.Evidence, "vendor: "+n)
				break
			}
		}
		if in.Vendor != "" {
			break
		}
	}

	// ② 状态码分流。
	switch {
	case status == 0:
		in.Kind = KindIPBan
		in.Confidence = "inferred"
		in.Evidence = append(in.Evidence, "no response (connection reset / timeout)")
	case status == 429:
		in.Kind = KindRateLimit
		in.Evidence = append(in.Evidence, "status 429")
	case status == 407:
		in.Kind = KindAuthProxy
		in.Evidence = append(in.Evidence, "status 407")
	case status == 1020 || status == 1015 || status == 1010:
		in.Kind = KindCDNChal
		in.Evidence = append(in.Evidence, fmt.Sprintf("status %d (cdn challenge)", status))
	case status == 403 || status == 406 || status == 418 || status == 501 || status == 503:
		in.Kind = KindBlockPage
		in.Evidence = append(in.Evidence, fmt.Sprintf("status %d", status))
	}

	// ③ 正文语义覆盖：限流/验码在任意状态码上都生效。
	for _, p := range rateLimitPatterns {
		if strings.Contains(bodyLower, p) {
			in.Kind = KindRateLimit
			in.Evidence = append(in.Evidence, "body: "+p)
			break
		}
	}
	for _, p := range captchaPatterns {
		if strings.Contains(bodyLower, p) {
			if in.Kind == KindNone || in.Kind == KindBlockPage {
				in.Kind = KindCaptcha
			}
			in.Evidence = append(in.Evidence, "body: "+p)
			break
		}
	}
	// CDN 挑战头：比状态码更硬（Cloudflare 挑战页常是 200）。
	if strings.Contains(head, "cf-mitigated") || strings.Contains(head, "cf-chl") {
		in.Kind = KindCDNChal
		in.Evidence = append(in.Evidence, "header: cf-mitigated/cf-chl")
	}

	// ④ 泛化拒绝语义：**只在非 2xx 上生效**（见 blockBodyPatterns 注释）。
	if in.Kind == KindNone && (status >= 300 || status == 0) {
		for _, p := range blockBodyPatterns {
			if strings.Contains(bodyLower, p) {
				in.Kind = KindBlockPage
				in.Evidence = append(in.Evidence, "body: "+p)
				if in.Vendor == "" {
					in.Confidence = "inferred"
				}
				break
			}
		}
	}

	// ⑤ 有厂商指纹 + 已判出拦截 → 归一到 waf（比 block-page 更具体）。
	if in.Vendor != "" && in.IsIntercepted() && in.Kind == KindBlockPage {
		in.Kind = KindWAF
	}

	// ⑥ 可重试性：IP 层封了，同 IP 重打只会延长封禁。
	if in.Kind == KindIPBan {
		in.Retryable = false
	}

	// 未判出拦截时清掉 evidence，避免把「指纹命中」当成「有判据」误导模型。
	if !in.IsIntercepted() {
		in.Evidence = nil
		in.Confidence = "observed"
	}
	return in
}

// Step 是硬封之后的一条换层动作（不是第 N 个编码变体）。
type Step struct {
	Layer  string `json:"layer"`  // entry | protocol | egress | carrier | timing | sibling
	Action string `json:"action"` // 要做什么（一句话）
	Why    string `json:"why"`    // 为什么这条可能有效
}

// Escalation 返回同一入口连续被拦时的换层顺序。顺序即优先级：
// 先换便宜的（换入口），再换贵的（换出口/换链路）。
//
// 输入是判定结果，用于按形态裁剪：ip-ban 只剩换出口与换协议，其余层没意义。
func Escalation(in Interception) []Step {
	all := []Step{
		{Layer: "entry", Action: "换同一目标上的另一个入口：path / method / 参数位，优先旧版本与备份路径（/api/v1/ vs /api/v2/、/old/、/backup/、/index.php 直连）",
			Why: "规则按入口覆盖，老路径与新接口往往不在同一套规则里"},
		{Layer: "protocol", Action: "换协议层：HTTP/1.1 ↔ HTTP/2 ↔ WebSocket（wss 握手常不过正文规则）",
			Why: "首部顺序、伪头与分块语义在不同协议下规则覆盖不同"},
		{Layer: "egress", Action: "换出口：走已配置的代理/跳板换源 IP 再打同一入口",
			Why: "IP 级封禁与按 IP 计的限流只有换出口才解，同 IP 重打只会延长封禁"},
		{Layer: "carrier", Action: "换载体：把同一注入放进 header（X-Forwarded-For / Referer / Cookie / 文件名 / JSON 深层键）",
			Why: "多数规则集只覆盖 query/body，头与文件名是常见漏检面"},
		{Layer: "timing", Action: "换时序：分块慢速发送；或先建立合法会话（登录态流量白名单更宽）再打",
			Why: "部分 WAF 不做 full body inspection；已认证流量通常规则更松"},
		{Layer: "sibling", Action: "换同级目标：同指纹的兄弟资产（同 C 段 / 同证书 / 同 favicon hash），或直打源站 IP 绕 CDN",
			Why: "同一栈的兄弟实例防护强度常不一致；绕开 CDN 即绕开整层挑战"},
	}
	if !in.IsIntercepted() {
		return nil
	}
	if in.Kind == KindIPBan {
		// 连不上时「换入口/换载体」都是空转：只剩换出口与换协议（有的封禁按 TLS 会话记）。
		return []Step{all[2], all[1]}
	}
	return all
}
