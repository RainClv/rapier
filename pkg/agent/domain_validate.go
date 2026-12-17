package agent

// P14-1：按洞类分岔的程序化断言集。
//
// 与 verify_control_differential 的分工：那个拿着已绑定证据做通用良性替换差分，
// 这个从 URL 出发按洞类给专门的机械断言（RCE 回显/时延、XSS 反射+CSP、SSRF
// 云元数据+OOB token）。两者都不写库、不升格 finding——输出只答「断言是否成立」，
// 真正的 finding 仍须带证据走 report_finding。
//
// 纪律：报错 ≠ 注入、200 ≠ 打通、版本命中 ≠ 漏洞。所有判定只来自本次实测的
// 状态码/响应体/耗时/响应头，不引入概率置信度，不替模型下影响等级。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	validateDefaultDelayMS = 3000
	validateMaxDelayMS     = 30000
)

type validateAssertion struct {
	Name     string `json:"name"`
	Observed string `json:"observed"`
	Pass     bool   `json:"pass"`
}

type validateSample struct {
	Role      string   `json:"role"` // attack / control
	Probe     string   `json:"probe"`
	Status    int      `json:"status"`
	BodySHA12 string   `json:"body_sha12,omitempty"`
	BodyLen   int64    `json:"body_len"`
	ElapsedMS int64    `json:"elapsed_ms"`
	Markers   []string `json:"markers,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type validateResult struct {
	VulnType   string              `json:"vuln_type"`
	Verdict    string              `json:"verdict"`
	Assertions []validateAssertion `json:"assertions"`
	Samples    []validateSample    `json:"samples"`
	Computable *computableEvidence `json:"computable,omitempty"`
	OOB        map[string]any      `json:"oob,omitempty"`
	Note       string              `json:"note"`
}

// probeMarker 由洞类 + 种子确定性生成，同输入同标记，便于复算与对照。
func probeMarker(vulnType, seed string) string {
	sum := sha256.Sum256([]byte(vulnType + "\x00" + seed))
	return "RAPIER_" + strings.ToUpper(vulnType) + "_" + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

// renderValidate 把 {{payload}} 占位符换成探针串；头/体保持原样。
func renderValidate(raw, payload string) string {
	return strings.ReplaceAll(raw, "{{payload}}", payload)
}

// renderValidateURL 对 URL 里的占位符做查询编码：payload 常含空格/尖括号/引号，
// 原样拼进 RawQuery 会让服务端拿到截断的串，反射与时延断言都会假阴性。
func renderValidateURL(raw, payload string) string {
	return strings.ReplaceAll(raw, "{{payload}}", url.QueryEscape(payload))
}

func validateSampleFrom(s validateSample, out httpResult, markers []string) validateSample {
	s.Status = out.Status
	s.BodySHA12 = sha12(out.BodySHA256)
	s.BodyLen = out.ContentLen
	s.ElapsedMS = out.ElapsedMS
	s.Markers = markers
	return s
}

// httpResult 收窄 execHTTP 输出，避免断言逻辑依赖整个 httpRequestOut。
type httpResult = httpRequestOut

// rceVerdict 回显命中或时延超阈值即成立；两者都必须有良性对照不命中。
func rceVerdict(echo, echoControl, delay, delayControl validateSample, marker string, delayMS int64) (string, []validateAssertion) {
	echoHit := strings.Contains(strings.Join(echo.Markers, " "), "marker:"+marker) &&
		!strings.Contains(strings.Join(echoControl.Markers, " "), "marker:"+marker)
	delayHit := delay.ElapsedMS >= delayMS && delayControl.ElapsedMS < delayMS/2
	assertions := []validateAssertion{
		{Name: "rce.echo", Observed: fmt.Sprintf("attack=%t, control=%t, marker=%s", echoHit,
			strings.Contains(strings.Join(echoControl.Markers, " "), "marker:"+marker), marker), Pass: echoHit},
		{Name: "rce.delay", Observed: fmt.Sprintf("Δt=%s (%dms − %dms), threshold=%dms",
			signedDelta(delay.ElapsedMS-delayControl.ElapsedMS), delay.ElapsedMS, delayControl.ElapsedMS, delayMS), Pass: delayHit},
	}
	for _, s := range []validateSample{echo, echoControl, delay, delayControl} {
		if s.Error != "" {
			return "inconclusive", assertions
		}
	}
	if !echoHit && !delayHit {
		return "not_holds", assertions
	}
	return "holds", assertions
}

// xssVerdict 只有 payload 逐字反射且没有拦截型 CSP 才成立。
// 反射但 CSP 存在 → inconclusive：能否执行要浏览器断言，本工具不替它下结论。
func xssVerdict(attack, control validateSample, payload, marker string) (string, []validateAssertion, bool) {
	reflected := strings.Contains(strings.Join(attack.Markers, " "), "marker:"+marker) &&
		strings.Contains(strings.Join(attack.Markers, " "), "marker:"+payload)
	csp := ""
	for _, m := range attack.Markers {
		if strings.HasPrefix(m, "csp:") {
			csp = strings.TrimPrefix(m, "csp:")
		}
	}
	lower := strings.ToLower(csp)
	cspBlocks := csp != "" && !strings.Contains(lower, "unsafe-inline") &&
		!strings.Contains(lower, "'nonce-") && !strings.Contains(lower, "'sha")
	assertions := []validateAssertion{
		{Name: "xss.reflect", Observed: fmt.Sprintf("attack=%t, control=%t", reflected,
			strings.Contains(strings.Join(control.Markers, " "), "marker:"+marker)), Pass: reflected},
		{Name: "xss.csp", Observed: fmt.Sprintf("csp=%q, blocks_inline=%t", csp, cspBlocks), Pass: !cspBlocks},
	}
	for _, s := range []validateSample{attack, control} {
		if s.Error != "" {
			return "inconclusive", assertions, false
		}
	}
	if !reflected {
		return "not_holds", assertions, false
	}
	if cspBlocks {
		return "inconclusive", assertions, true
	}
	return "holds", assertions, false
}

// ssrfVerdict 云元数据特征命中且良性路径不命中才成立；OOB 只发 token，
// 回调是否收到必须调用方到自己的 OOB 服务查——本工具不伪造外部证据。
func ssrfVerdict(meta, metaControl validateSample, marker string) (string, []validateAssertion) {
	hit := strings.Contains(strings.Join(meta.Markers, " "), "marker:"+marker)
	controlHit := strings.Contains(strings.Join(metaControl.Markers, " "), "marker:"+marker)
	assertions := []validateAssertion{
		{Name: "ssrf.metadata", Observed: fmt.Sprintf("attack=%t, control=%t, marker=%s", hit, controlHit, marker), Pass: hit && !controlHit},
	}
	for _, s := range []validateSample{meta, metaControl} {
		if s.Error != "" {
			return "inconclusive", assertions
		}
	}
	if !hit {
		return "not_holds", assertions
	}
	if controlHit {
		return "inconclusive", assertions
	}
	return "holds", assertions
}

func validateComputable(v validateResult, lines []string) *computableEvidence {
	fields := []string{"status", "body_len", "elapsed_ms", "marker_hit"}
	lines = append(lines, fmt.Sprintf("verdict=%s", v.Verdict))
	return &computableEvidence{Arithmetic: lines, Fields: fields, Basis: computableBasis}
}

func validateNote(verdict string) string {
	switch verdict {
	case "holds":
		return "断言成立只说明该类探针的正向信号存在，不等于影响等级成立：把本结果连同请求/响应证据交 report_finding，由人按四级影响台阶确认"
	case "not_holds":
		return "本次探针没有拿到成立所需的正向信号——按 playbook 止损转向，别原地堆同类请求；这不等于目标绝对没有该问题"
	default:
		return "判据不足：请求失败、反射被 CSP 挡住无法自证、或对照不成立。先补条件再验，不要据此下结论"
	}
}

// validateFinding 工具：按洞类跑机械断言集，零推理给出成立/不成立/inconclusive。
func (t *ToolSet) validateFinding() actool.CoreTool {
	return writeTool("validate_finding",
		"按洞类程序化验证（零推理）：url 里的 {{payload}} 会被换成工具生成的确定性探针，rce 查回显+时延、xss 查逐字反射+CSP、ssrf 查云元数据特征；每类都带良性对照，只有正向信号在对照上不出现才判 holds。verdict：holds=该类断言成立（仍不等于影响等级，须带证据走 report_finding）；not_holds=本次没拿到正向信号（不等于绝对安全）；inconclusive=请求失败/反射被 CSP 挡住/对照不成立。SSRF 若给 oob_url，只输出 token 供你到自己的 OOB 服务查询，本工具不声称收到回调。输出 computable.arithmetic 逐字引用，不要自己另算；报错≠注入、200≠打通、版本命中≠漏洞。所有请求走录制代理，只在授权目标上使用，单次最多 6 条请求。",
		obj(map[string]any{
			"url":       str("目标 URL，必须含 {{payload}} 占位符"),
			"vuln_type": str("rce | xss | ssrf"),
			"payload":   str("种子串（可选）：用于生成确定性 marker；不传则由洞类+url 派生"),
			"marker":    str("回显/反射/元数据特征字串（可选）：rce/xss 建议给，ssrf 默认查 ami-id/instance-id"),
			"oob_url":   str("SSRF 外部回调接收地址（可选）：工具只在请求里嵌 token，不自行确认收到"),
			"delay_ms":  intp("RCE 时延判定阈值，默认 3000，上限 30000"),
			"method":    str("HTTP 方法，默认 GET"),
			"body":      str("请求体，值里也可含 {{payload}}"),
			"headers":   map[string]any{"type": "object", "description": "额外请求头，值里也可含 {{payload}}", "additionalProperties": map[string]any{"type": "string"}},
			"session":   str("会话名，留空=无登录态"),
			"timeout":   intp("单条请求超时秒数，默认 20"),
		}, "url", "vuln_type"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string            `json:"url"`
				VulnType string            `json:"vuln_type"`
				Payload  string            `json:"payload"`
				Marker   string            `json:"marker"`
				OOBURL   string            `json:"oob_url"`
				DelayMS  int               `json:"delay_ms"`
				Method   string            `json:"method"`
				Body     string            `json:"body"`
				Headers  map[string]string `json:"headers"`
				Session  string            `json:"session"`
				Timeout  int               `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if !strings.Contains(a.URL, "{{payload}}") {
				return actool.Errorf("url 必须含 {{payload}} 占位符，否则构造不出对照"), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.VulnType))
			if kind != "rce" && kind != "xss" && kind != "ssrf" {
				return actool.Errorf("vuln_type 只支持 rce / xss / ssrf"), nil
			}
			delayMS := int64(a.DelayMS)
			if delayMS <= 0 {
				delayMS = validateDefaultDelayMS
			}
			if delayMS > validateMaxDelayMS {
				return actool.Errorf(fmt.Sprintf("delay_ms 上限 %d", validateMaxDelayMS)), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = http.MethodGet
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = 20
			}
			marker := strings.TrimSpace(a.Marker)
			if marker == "" {
				marker = probeMarker(kind, a.Payload+"|"+a.URL)
			}
			token := probeMarker("oob", a.Payload+"|"+a.URL)

			send := func(role, probe, payload string) validateSample {
				s := validateSample{Role: role, Probe: probe}
				headers := make(map[string]string, len(a.Headers)+1)
				for k, v := range a.Headers {
					headers[k] = renderValidate(v, payload)
				}
				o, err := t.execHTTP(ctx, httpRequestIn{
					URL: renderValidateURL(a.URL, payload), Method: method, Headers: headers,
					Body: renderValidate(a.Body, payload), Session: a.Session, Timeout: timeout,
				})
				if err != nil {
					s.Error = err.Error()
					return s
				}
				marks := validateMarkers(o.BodyPreview, marker, payload)
				if csp := o.Headers["Content-Security-Policy"]; csp != "" && kind == "xss" {
					marks = append(marks, "csp:"+csp)
				}
				return validateSampleFrom(s, o, marks)
			}

			out := validateResult{VulnType: kind, Note: validateNote("inconclusive")}
			var lines []string
			switch kind {
			case "rce":
				echoPayload := marker
				controlPayload := marker + "X"
				sleepSecs := int(delayMS / 1000)
				delayPayload := fmt.Sprintf("sleep %d", sleepSecs)
				echo := send("attack", "echo", echoPayload)
				ec := send("control", "echo-control", controlPayload)
				delay := send("attack", "delay", delayPayload)
				dc := send("control", "delay-control", "echo benign")
				v, assertions := rceVerdict(echo, ec, delay, dc, marker, delayMS)
				out.Verdict, out.Assertions = v, assertions
				out.Samples = []validateSample{echo, ec, delay, dc}
				lines = []string{
					fmt.Sprintf("echo_marker=%q, attack_hit=%t, control_hit=%t", marker,
						strings.Contains(strings.Join(echo.Markers, " "), "marker:"+marker),
						strings.Contains(strings.Join(ec.Markers, " "), "marker:"+marker)),
					fmt.Sprintf("Δt=%s (%dms − %dms), threshold=%dms",
						signedDelta(delay.ElapsedMS-dc.ElapsedMS), delay.ElapsedMS, dc.ElapsedMS, delayMS),
				}
			case "xss":
				payload := "<img src=x onerror=\"" + marker + "\">"
				if s := strings.TrimSpace(a.Payload); s != "" {
					payload = s
				}
				attack := send("attack", "reflection", payload)
				control := send("control", "reflection-control", "benign-text")
				v, assertions, cspHeld := xssVerdict(attack, control, payload, marker)
				out.Verdict, out.Assertions = v, assertions
				out.Samples = []validateSample{attack, control}
				if cspHeld {
					out.OOB = map[string]any{"note": "payload 已反射但 CSP 存在，能否执行需浏览器断言，本工具不下结论"}
				}
				lines = []string{
					fmt.Sprintf("reflected_verbatim=%t, control_reflected=%t",
						strings.Contains(strings.Join(attack.Markers, " "), "marker:"+payload),
						strings.Contains(strings.Join(control.Markers, " "), "marker:"+marker)),
					fmt.Sprintf("csp=%q", func() string {
						for _, m := range attack.Markers {
							if strings.HasPrefix(m, "csp:") {
								return strings.TrimPrefix(m, "csp:")
							}
						}
						return ""
					}()),
				}
			case "ssrf":
				metaMarker := marker
				if strings.TrimSpace(a.Marker) == "" {
					metaMarker = "ami-id"
				}
				metaPayload := "http://169.254.169.254/latest/meta-data/ami-id"
				controlPayload := "http://169.254.169.254/latest/meta-data/nonexistent-rapier-probe"
				meta := send("attack", "cloud-metadata", metaPayload)
				mc := send("control", "cloud-metadata-control", controlPayload)
				v, assertions := ssrfVerdict(meta, mc, metaMarker)
				out.Verdict, out.Assertions = v, assertions
				out.Samples = []validateSample{meta, mc}
				if a.OOBURL != "" {
					oobPayload := strings.TrimSuffix(a.OOBURL, "/") + "/" + token
					oob := send("attack", "oob", oobPayload)
					out.Samples = append(out.Samples, oob)
					out.OOB = map[string]any{
						"token": token, "callback": oobPayload,
						"note": "工具未确认收到回调；请到你的 OOB 服务按 token 查询，别把本条当成收到证据",
					}
				}
				lines = []string{
					fmt.Sprintf("metadata_marker=%q, attack_hit=%t, control_hit=%t", metaMarker,
						strings.Contains(strings.Join(meta.Markers, " "), "marker:"+metaMarker),
						strings.Contains(strings.Join(mc.Markers, " "), "marker:"+metaMarker)),
				}
			}
			out.Note = validateNote(out.Verdict)
			out.Computable = validateComputable(out, lines)
			return jsonResult(out)
		})
}

// validateMarkers 逐字包含判定：marker 与 payload 原样命中才记，编码后的不算。
func validateMarkers(body, marker, payload string) []string {
	out := []string{}
	for _, m := range []string{marker, payload} {
		if m != "" && strings.Contains(body, m) {
			out = append(out, "marker:"+m)
		}
	}
	return out
}
