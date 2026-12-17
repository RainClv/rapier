package agent

// R25/P19-4：登录/弱口令【验证】工具（零推理、非爆破）。
//
// 现状：RAPIER 只有 path-brute 阶段名，worker 靠手搓 curl 判断"登进去没有"，
// 常把统一 200 的失败页当成功。本工具把"同一账号的错口令对照 vs 待测口令"
// 做成机械差分：状态码/重定向/响应体哈希/长度 + 可选成功/失败标记，
// 零 LLM 判定。
//
// 刻意不做爆破：credentials 必须显式给出（≤3 组），命中成功或锁定即停，
// 单次最多 6 条请求。要做密码喷洒请先由人授权、另走专门流程。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	loginMaxCredentials = 3
	loginLenDelta       = 8
)

type loginCredential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginSample struct {
	Username   string   `json:"username"`
	Role       string   `json:"role"` // control / attack
	Status     int      `json:"status"`
	RedirectTo string   `json:"redirect_to,omitempty"`
	BodySHA12  string   `json:"body_sha12,omitempty"`
	BodyLen    int64    `json:"body_len,omitempty"`
	ElapsedMS  int64    `json:"elapsed_ms,omitempty"`
	Markers    []string `json:"markers,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// loginMarkers 只做逐字包含判定，不做语义推断；marker 由调用方给出。
func loginMarkers(body string, success, failure string) []string {
	out := []string{}
	for _, m := range []struct{ name, needle string }{{"success", success}, {"failure", failure}} {
		if m.needle != "" && strings.Contains(body, m.needle) {
			out = append(out, m.name+":"+m.needle)
		}
	}
	return out
}

func hasMarker(s loginSample, name string) bool {
	for _, m := range s.Markers {
		if strings.HasPrefix(m, name+":") {
			return true
		}
	}
	return false
}

func loginLooksLocked(s loginSample) bool {
	if s.Status == 429 || s.Status == 423 {
		return true
	}
	for _, needle := range []string{"账号锁定", "账户锁定", "too many attempts", "account locked", "尝试次数过多"} {
		if strings.Contains(strings.Join(s.Markers, " "), needle) {
			return true
		}
	}
	return false
}

// loginComputable 把一次对照的原始观测量写成算式，模型只逐字引用。
func loginComputable(c, a loginSample, verdict string) *computableEvidence {
	lines := []string{
		fmt.Sprintf("control(status=%d, len=%d, sha12=%s, redirect=%q)", c.Status, c.BodyLen, c.BodySHA12, c.RedirectTo),
		fmt.Sprintf("attack(status=%d, len=%d, sha12=%s, redirect=%q)", a.Status, a.BodyLen, a.BodySHA12, a.RedirectTo),
		fmt.Sprintf("Δlen=%s (%d−%d)", signedDelta(a.BodyLen-c.BodyLen), a.BodyLen, c.BodyLen),
		fmt.Sprintf("attack markers=%v; control markers=%v; verdict=%s", a.Markers, c.Markers, verdict),
	}
	return &computableEvidence{
		Arithmetic: lines,
		Fields:     []string{"control.status", "control.body_len", "control.body_sha256", "attack.status", "attack.body_len", "attack.body_sha256"},
		Basis:      computableBasis,
	}
}

func (t *ToolSet) loginCheck() actool.CoreTool {
	return writeTool("login_check",
		"登录态验证（零推理，非爆破）：对每条【显式给出】的凭据，先发一条错口令对照，再发待测口令，机械比对状态码/重定向/响应体哈希与长度，并按你给的 success_marker/failure_marker 逐字判定。body_format=form（默认）/json 用请求体提交；body_format=basic 走 HTTP Basic 认证（Authorization: Basic base64(user:pass)，不构造 body，user_field/pass_field 对该模式无效）。verdict：login_success=与失败对照有实质差异或命中成功标记；login_failed=与失败对照一致；locked=命中锁定特征（立即停）；inconclusive=请求失败。每次最多 3 组凭据、6 条请求，命中成功或锁定即停——不做字典爆破。输出 computable.arithmetic 逐字引用，不要自己另算。所有请求走录制代理留证，只在授权目标上使用；登进去之后要验证越权，仍用 http_request(session=…) + verify_control_differential。",
		obj(map[string]any{
			"url":            str("登录提交地址"),
			"credentials":    map[string]any{"type": "array", "description": "待验凭据数组，最多 3 条；每项 {username,password}。不传字典、不做爆破", "items": map[string]any{"type": "object", "properties": map[string]any{"username": str("用户名"), "password": str("口令")}, "required": []string{"username", "password"}}},
			"user_field":     str("用户名字段名，默认 username"),
			"pass_field":     str("口令字段名，默认 password"),
			"body_format":    str("form（默认）/ json / basic（HTTP Basic 认证，凭据只进 Authorization 头）"),
			"method":         str("HTTP 方法，默认 POST"),
			"success_marker": str("成功页里才会出现的字串（可选，逐字匹配）"),
			"failure_marker": str("失败页里才会出现的字串（可选，逐字匹配）"),
			"headers":        map[string]any{"type": "object", "description": "额外请求头", "additionalProperties": map[string]any{"type": "string"}},
			"session":        str("会话名（复用 session_login 的 cookie），留空=无登录态"),
			"timeout":        intp("单条请求超时秒数，默认 20"),
		}, "url", "credentials"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL           string            `json:"url"`
				Credentials   []loginCredential `json:"credentials"`
				UserField     string            `json:"user_field"`
				PassField     string            `json:"pass_field"`
				BodyFormat    string            `json:"body_format"`
				Method        string            `json:"method"`
				SuccessMarker string            `json:"success_marker"`
				FailureMarker string            `json:"failure_marker"`
				Headers       map[string]string `json:"headers"`
				Session       string            `json:"session"`
				Timeout       int               `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if len(a.Credentials) == 0 {
				return actool.Errorf("credentials 不能为空：本工具只验证显式给出的凭据，不做爆破"), nil
			}
			if len(a.Credentials) > loginMaxCredentials {
				return actool.Errorf(fmt.Sprintf("凭据最多 %d 条，实际 %d——命中即停，不要拿它跑字典", loginMaxCredentials, len(a.Credentials))), nil
			}
			userField := strings.TrimSpace(a.UserField)
			if userField == "" {
				userField = "username"
			}
			passField := strings.TrimSpace(a.PassField)
			if passField == "" {
				passField = "password"
			}
			format := strings.ToLower(strings.TrimSpace(a.BodyFormat))
			if format == "" {
				format = "form"
			}
			if format != "form" && format != "json" && format != "basic" {
				return actool.Errorf("body_format 只支持 form / json / basic"), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "POST"
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = 20
			}

			send := func(username, password string) loginSample {
				s := loginSample{Username: username}
				headers := make(map[string]string, len(a.Headers)+1)
				for k, v := range a.Headers {
					headers[k] = v
				}
				var body string
				switch format {
				case "json":
					b, _ := json.Marshal(map[string]string{userField: username, passField: password})
					body = string(b)
					headers["Content-Type"] = "application/json"
				case "basic":
					// Basic 凭据只走 Authorization 头，不构造 body；显式覆盖用户传入的
					// Authorization，避免同一请求出现两套互相矛盾的认证信息。
					headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
				default:
					v := url.Values{}
					v.Set(userField, username)
					v.Set(passField, password)
					body = v.Encode()
					headers["Content-Type"] = "application/x-www-form-urlencoded"
				}
				o, err := t.execHTTP(ctx, httpRequestIn{
					URL: a.URL, Method: method, Headers: headers, Body: body,
					Session: a.Session, Timeout: timeout,
				})
				if err != nil {
					s.Error = err.Error()
					return s
				}
				s.Status = o.Status
				s.RedirectTo = o.RedirectTo
				s.BodySHA12 = sha12(o.BodySHA256)
				s.BodyLen = o.ContentLen
				s.ElapsedMS = o.ElapsedMS
				s.Markers = loginMarkers(o.BodyPreview, a.SuccessMarker, a.FailureMarker)
				return s
			}

			pairs := make([]map[string]any, 0, len(a.Credentials))
			verdict := "login_failed"
			for _, cred := range a.Credentials {
				control := send(cred.Username, cred.Password+"_rapierwrong")
				control.Role = "control"
				if control.Error != "" {
					verdict = "inconclusive"
					pairs = append(pairs, map[string]any{"control": control, "note": "对照请求失败，先确认目标可达"})
					break
				}
				if loginLooksLocked(control) {
					verdict = "locked"
					pairs = append(pairs, map[string]any{"control": control, "note": "对照阶段就命中锁定特征，立即停止"})
					break
				}
				attack := send(cred.Username, cred.Password)
				attack.Role = "attack"
				if attack.Error != "" {
					verdict = "inconclusive"
					pairs = append(pairs, map[string]any{"control": control, "attack": attack})
					break
				}
				diff := attack.Status != control.Status ||
					(attack.BodySHA12 != control.BodySHA12 && abs64(attack.BodyLen-control.BodyLen) >= loginLenDelta) ||
					!strings.EqualFold(attack.RedirectTo, control.RedirectTo) ||
					(hasMarker(attack, "success") && !hasMarker(control, "success"))
				pairVerdict := "login_failed"
				if loginLooksLocked(attack) {
					pairVerdict, verdict = "locked", "locked"
				} else if diff {
					pairVerdict, verdict = "login_success", "login_success"
				}
				pairs = append(pairs, map[string]any{
					"control": control, "attack": attack, "verdict": pairVerdict,
					"computable": loginComputable(control, attack, pairVerdict),
				})
				if pairVerdict == "login_success" || pairVerdict == "locked" {
					break
				}
			}
			return jsonResult(map[string]any{
				"verdict":        verdict,
				"note":           "login_success 仅表示登录态成立；越权/未鉴权仍要用 http_request(session=…) + verify_control_differential 验真假分叉",
				"pairs":          pairs,
				"request_budget": loginMaxCredentials * 2,
			})
		})
}
