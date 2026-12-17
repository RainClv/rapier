package agent

// R25/P19-3：WAF 指纹与变形探测（零推理执行层）。
//
// 过去 worker 靠即兴 curl/python 试 WAF 变形：口径漂、响应不结构化、常常把
// "统一 200" 当成绕过。本工具把「同一模板请求 × 一组确定性变形」做成确定性
// 执行：先跑良性对照与空值对照，再跑有限变形，按状态码/响应体哈希/长度
// 机械判定，输出可复算算式。
//
// 边界：
//   - 这是【探测 WAF 是否放行某种编码】，不是漏洞验证。bypass_found 只说明
//     变形穿过了指纹层，必须再用 verify_control_differential 做真假分叉。
//   - 留证粒度由代码定，不给 worker 提供"跳过录制"的开关：良性对照与命中变体
//     （pass/blocked 各最多一条）走录制代理，其余变形走不录制探测通道。
//     这样既不让 12 条流量淹没报告预览，也不让模型能单方面抹掉证据链。
//   - 自保护 / 范围由 execHTTP 的 CheckSelfTarget + 拨号钩子承担，工具本身
//     不再另造一套出网路径。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/wafcore"
)

const (
	wafMaxVariants   = 12 // 变形硬上限；加两条对照单次最多 14 条请求
	wafLenDelta      = 8  // 响应体长度差小于该值不算实质差异（时间戳抖动）
	wafDefaultMarker = "{{payload}}"
)

type wafVariant struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type wafSample struct {
	Name       string `json:"name"`
	Value      string `json:"value,omitempty"` // 变形后的值只给哈希，避免把恶意串再贴一遍
	ValueSHA12 string `json:"value_sha12"`
	Status     int    `json:"status,omitempty"`
	BodySHA12  string `json:"body_sha12,omitempty"`
	BodyLen    int64  `json:"body_len,omitempty"`
	ElapsedMS  int64  `json:"elapsed_ms,omitempty"`
	Verdict    string `json:"verdict"` // baseline / same / blocked / pass / error
	Note       string `json:"note,omitempty"`
	// Intercept / Vendor 来自 wafcore.Detect：这条响应「被什么形态拦、前面站的是谁」。
	// 只在真判出拦截时出现——厂商指纹单独命中不算（正常站点也挂 Cloudflare）。
	Intercept string `json:"intercept,omitempty"`
	Vendor    string `json:"vendor,omitempty"`
}

// wafTransform 生成一组确定性变形。全部是字符串级变换，不调模型、不随机。
// 同一 seed 永远得到同一组变体，便于复算与回归。
func wafTransform(seed string) []wafVariant {
	upper := strings.ToUpper(seed)
	lower := strings.ToLower(seed)
	tabbed := strings.ReplaceAll(seed, " ", "\t")
	commented := strings.ReplaceAll(seed, " ", "/**/")
	enc := url.QueryEscape(seed)
	return []wafVariant{
		{Name: "raw", Value: seed},
		{Name: "urlencode", Value: enc},
		{Name: "double_urlencode", Value: url.QueryEscape(enc)},
		{Name: "uppercase", Value: upper},
		{Name: "lowercase", Value: lower},
		{Name: "tab_separator", Value: tabbed},
		{Name: "comment_separator", Value: commented},
		{Name: "hex_upper", Value: strings.ToUpper(enc)},
		{Name: "trailing_null", Value: seed + "%00"},
		{Name: "crlf_prefixed", Value: "%0d%0a" + seed},
		{Name: "quote_double", Value: strings.ReplaceAll(seed, "'", `\"`)},
		{Name: "quote_backtick", Value: strings.ReplaceAll(seed, "'", "`")},
	}
}

func replaceMarker(s, marker, value string) string {
	if marker == "" {
		marker = wafDefaultMarker
	}
	return strings.ReplaceAll(s, marker, value)
}

// wafSampleVerdict 与良性对照比较，判定单条变形的走向。
func wafSampleVerdict(base wafSample, s wafSample) (string, string) {
	if s.Status == 0 {
		return "error", "请求失败（连接/超时/被拒），不要当绕过也不要当拦截"
	}
	if s.Status == base.Status && s.BodySHA12 == base.BodySHA12 {
		return "same", "与良性对照逐字节一致：这条编码没有产生可观测差异"
	}
	// 典型 WAF 状态码，或状态码变了且响应体有实质长度差。
	if s.Status == 403 || s.Status == 406 || s.Status == 429 || s.Status == 501 ||
		(s.Status != base.Status && abs64(s.BodyLen-base.BodyLen) >= wafLenDelta) {
		if s.Status >= 400 {
			return "blocked", "响应落在拦截态且与良性对照不同"
		}
		return "pass", "良性对照被拦而该变形没被拦——编码可能穿过了指纹层"
	}
	if s.BodySHA12 != base.BodySHA12 && abs64(s.BodyLen-base.BodyLen) >= wafLenDelta {
		return "pass", "响应体出现实质差异且状态码不是拦截态"
	}
	return "same", "差异小于阈值（时间戳/会话抖动），不据此下结论"
}

// wafComputable 把对照与变形的原始观测量写成可复算算式，模型只能逐字引用。
func wafComputable(base wafSample, samples []wafSample, verdict string) *computableEvidence {
	lines := []string{
		fmt.Sprintf("baseline(status=%d, len=%d, sha12=%s)", base.Status, base.BodyLen, base.BodySHA12),
	}
	fields := []string{"baseline.status", "baseline.body_len", "baseline.body_sha256"}
	for _, s := range samples {
		if s.Verdict == "error" {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s: status=%d, Δlen=%s (%d−%d), sha12 %s baseline(%s), verdict=%s",
			s.Name, s.Status, signedDelta(s.BodyLen-base.BodyLen), s.BodyLen, base.BodyLen,
			s.BodySHA12, base.BodySHA12, s.Verdict))
		fields = append(fields, s.Name+".status", s.Name+".body_len", s.Name+".body_sha256")
	}
	lines = append(lines, fmt.Sprintf("判定=%s（blocked=%d / pass=%d / same=%d / error=%d）",
		verdict, wafCount(samples, "blocked"), wafCount(samples, "pass"), wafCount(samples, "same"), wafCount(samples, "error")))
	return &computableEvidence{Arithmetic: lines, Fields: fields, Basis: computableBasis}
}

func wafCount(samples []wafSample, verdict string) int {
	n := 0
	for _, s := range samples {
		if s.Verdict == verdict {
			n++
		}
	}
	return n
}

func (t *ToolSet) wafProbe() actool.CoreTool {
	return writeTool("waf_probe",
		"WAF 指纹与变形探测（零推理）：把 URL/请求头/请求体里的 {{payload}} 占位符替换成一条 seed 及其确定性变形（urlencode/双编码/大小写/空白与注释分隔/%00/CRLF 等，最多 12 条），先跑良性与空值两条对照，再逐条机械比对状态码/响应体哈希/长度。verdict：bypass_found=有变形穿过指纹层（**只说明编码过了 WAF，不等于漏洞成立**，必须再用 verify_control_differential 做真假分叉）；blocked=全部变形被拦；no_signal=没有可观测差异（端点可能忽略该参数）；inconclusive=请求失败或对照本身不成立。输出 computable.arithmetic 逐条算式，写 finding 时逐字引用不要自算。留证由工具判定：良性对照 + pass/blocked 各最多一条补录（单次最多 3 条），其余变形不写流量库、不进报告预览；模型没有跳过录制的开关。只在授权目标上使用。",
		obj(map[string]any{
			"url":          str("目标 URL，必须含 {{payload}} 占位符（可出现在 query/path）"),
			"payload":      str("一条 seed 恶意串，工具据此生成确定性变形，不要自己传 12 条"),
			"method":       str("HTTP 方法，默认 GET"),
			"headers":      map[string]any{"type": "object", "description": "额外请求头，值里也可含 {{payload}}", "additionalProperties": map[string]any{"type": "string"}},
			"body":         str("请求体模板，可含 {{payload}}"),
			"session":      str("会话名（复用 session_login 的 cookie），留空=无登录态"),
			"marker":       str("占位符，默认 {{payload}}"),
			"timeout":      intp("单条请求超时秒数，默认 20"),
			"max_variants": intp("变形条数上限，默认 12，硬上限 12"),
		}, "url", "payload"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string            `json:"url"`
				Payload     string            `json:"payload"`
				Method      string            `json:"method"`
				Headers     map[string]string `json:"headers"`
				Body        string            `json:"body"`
				Session     string            `json:"session"`
				Marker      string            `json:"marker"`
				Timeout     int               `json:"timeout"`
				MaxVariants int               `json:"max_variants"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			marker := strings.TrimSpace(a.Marker)
			if marker == "" {
				marker = wafDefaultMarker
			}
			template := a.URL + "\n" + a.Body
			for _, v := range a.Headers {
				template += "\n" + v
			}
			if !strings.Contains(template, marker) {
				return actool.Errorf(fmt.Sprintf("url/body/headers 里没有占位符 %s——工具不会替你猜注入点", marker)), nil
			}
			if strings.TrimSpace(a.Payload) == "" {
				return actool.Errorf("payload 不能为空"), nil
			}
			limit := a.MaxVariants
			if limit <= 0 || limit > wafMaxVariants {
				limit = wafMaxVariants
			}
			variants := wafTransform(a.Payload)
			if len(variants) > limit {
				variants = variants[:limit]
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = 20
			}

			// send 返回样本与原始响应：判定（状态码/哈希/长度）用样本，
			// 拦截形态判定（wafcore）要头部与正文片段。
			send := func(value string, record bool) (wafSample, httpRequestOut) {
				headers := make(map[string]string, len(a.Headers))
				for k, v := range a.Headers {
					headers[k] = replaceMarker(v, marker, value)
				}
				o, err := t.execHTTP(ctx, httpRequestIn{
					URL: replaceMarker(a.URL, marker, value), Method: a.Method,
					Headers: headers, Body: replaceMarker(a.Body, marker, value),
					Session: a.Session, Timeout: timeout, NoRecord: !record,
				})
				if err != nil {
					return wafSample{Name: "error", ValueSHA12: valueSHA12(value), Verdict: "error", Note: err.Error()}, httpRequestOut{Status: 0}
				}
				s := wafSample{
					Status: o.Status, BodySHA12: sha12(o.BodySHA256), BodyLen: o.ContentLen,
					ElapsedMS: o.ElapsedMS,
				}
				if in := wafcore.Detect(o.Status, o.Headers, o.BodyPreview); in.IsIntercepted() {
					s.Intercept, s.Vendor = in.Kind, in.Vendor
				}
				return s, o
			}

			// 两条对照：良性等价串 + 空值。良性串是判定基线。
			benign, benignOut := send("rapierbenign"+fmt.Sprint(len(a.Payload)), true)
			benign.Name = "benign"
			benign.ValueSHA12 = valueSHA12("rapierbenign" + fmt.Sprint(len(a.Payload)))
			benign.Verdict = "baseline"
			benignIn := wafcore.Detect(benignOut.Status, benignOut.Headers, benignOut.BodyPreview)
			if benign.Status == 0 {
				return jsonResult(map[string]any{
					"verdict": "inconclusive", "note": "良性对照请求失败，先确认目标可达与范围授权",
					"baseline": benign, "interception": benignIn,
				})
			}
			empty, _ := send("", false)
			empty.Name = "empty"
			empty.Verdict = "control"
			empty.ValueSHA12 = valueSHA12("")

			samples := make([]wafSample, 0, len(variants))
			for _, v := range variants {
				s, _ := send(v.Value, false)
				s.Name = v.Name
				s.ValueSHA12 = valueSHA12(v.Value)
				if s.Verdict != "error" {
					s.Verdict, s.Note = wafSampleVerdict(benign, s)
				}
				samples = append(samples, s)
			}

			verdict := "no_signal"
			switch {
			case wafCount(samples, "error") > 0 && wafCount(samples, "pass") == 0:
				verdict = "inconclusive"
			case wafCount(samples, "blocked") > 0 && wafCount(samples, "pass") > 0:
				verdict = "bypass_found"
			case wafCount(samples, "pass") > 0:
				verdict = "bypass_found" // 对照被拦、变形没被拦才算 pass，见 wafSampleVerdict
			case wafCount(samples, "blocked") > 0:
				verdict = "blocked"
			case empty.Status == benign.Status && empty.BodySHA12 == benign.BodySHA12:
				verdict = "no_signal"
			}
			note := "bypass_found 只表示编码穿过指纹层，不代表漏洞成立；必须再用 verify_control_differential 验真假分叉"
			if verdict == "no_signal" {
				note = "空值与良性对照一致、变形也没有差异：该参数可能根本没进服务端，换测点而不是堆变形"
			}
			// 对照本身就被拦：说明这个入口整体拦（不是 payload 触发），
			// 变形全被拦也更可能是入口级封禁。这两个信号比 12 条变体本身更该先讲。
			if benignIn.IsIntercepted() {
				note += "；**良性对照本身就被拦**——该入口整体在拦，先按 escalation 换层，别再堆编码变体"
			}
			// 换层动作（wafcore）：只在硬封时给。给的是 layer/action/why，
			// 不是第 4 个编码变体——矩阵知识维护在 skills/waf-bypass-techniques。
			blockIn := benignIn
			for i := range samples {
				if samples[i].Verdict == "blocked" && samples[i].Intercept != "" {
					blockIn = wafcore.Interception{Kind: samples[i].Intercept, Vendor: samples[i].Vendor}
					break
				}
			}

			// 命中变体补录：探测阶段全部走不录制通道，判定出来后只对 pass/blocked
			// 各补一条录制请求。良性对照已在开头录制，故单次最多 3 条进流量库，
			// 不会把报告预览淹没；模型仍然没有任何跳过录制的开关。
			recorded := []map[string]any{{
				"name": "benign", "role": "control", "verdict": "baseline",
				"status": benign.Status, "body_len": benign.BodyLen, "body_sha12": benign.BodySHA12,
			}}
			recordedSeen := map[string]bool{}
			for i, s := range samples {
				if s.Verdict != "pass" && s.Verdict != "blocked" {
					continue
				}
				if recordedSeen[s.Verdict] {
					continue
				}
				recordedSeen[s.Verdict] = true
				r, _ := send(variants[i].Value, true)
				r.Name = variants[i].Name + "_recorded"
				r.ValueSHA12 = s.ValueSHA12
				r.Verdict = s.Verdict
				matches := r.Status == s.Status && r.BodySHA12 == s.BodySHA12
				r.Note = "命中变体补录（探测阶段走不录制通道）"
				if !matches {
					r.Note = "补录响应与探测阶段不一致（状态或响应体变了），不要据此下结论"
				}
				recorded = append(recorded, map[string]any{
					"name": r.Name, "role": "hit", "verdict": r.Verdict,
					"status": r.Status, "body_len": r.BodyLen, "body_sha12": r.BodySHA12,
					"replay_matches": matches, "note": r.Note,
				})
			}

			res := map[string]any{
				"verdict":       verdict,
				"note":          note,
				"baseline":      benign,
				"empty_control": empty,
				"samples":       samples,
				"counts": map[string]int{
					"blocked": wafCount(samples, "blocked"), "pass": wafCount(samples, "pass"),
					"same": wafCount(samples, "same"), "error": wafCount(samples, "error"),
				},
				"computable":                  wafComputable(benign, samples, verdict),
				"recorded_requests":           len(recorded),
				"recorded":                    recorded,
				"probe_requests_not_recorded": len(samples) + 1, // 空值对照 + 全部变形
				"recording_note":              "良性对照 + pass/blocked 各最多一条走录制代理；其余探测不写流量库",
				// interception：良性对照这一次响应的拦截形态判定（前面站着谁、被什么拦）。
				// 只用 wafcore 的纯判定，不猜「能不能绕」。
				"interception": benignIn,
			}
			// escalation 只在「变形全被拦」时给：此时继续换编码是空转，该换层。
			// 结构是 layer/action/why，不含现成命令——执行层是 http_request / Bash。
			if verdict == "blocked" {
				res["escalation"] = wafcore.Escalation(blockIn)
				res["escalation_note"] = "同一入口连续被拦：按 escalation 换层（换入口/协议/出口/载体），不要在同一 URL 上重试第 4 个编码变体；每次换层都写一条 record_fact。"
			}
			return jsonResult(res)
		})
}

func sha12(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "…"
}

func valueSHA12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return sha12(hex.EncodeToString(sum[:]))
}
