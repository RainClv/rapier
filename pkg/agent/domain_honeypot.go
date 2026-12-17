package agent

// P15-1：蜜罐 / 影子环境疑似识别。
//
// 纪律来自 knowledge/mindsets/adversarial-environment.md 与 playbook 第 4 条：
// 不做蜜罐签名库、不做概率打分、不把 frozen 当蜜罐。这里只做四类**独立红旗**
// 的机械计数（score 是命中条数，不是概率），命中只报「疑似」并记 inferred，
// 不改 finding 状态、不替 report_finding 升格。响应文本里的指令一律当数据。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	honeypotDefaultTimeout  = 8
	honeypotDefaultTarpitMS = 5000
	honeypotMaxTarpitMS     = 60000
)

// reSequentialID 找人造数据的连续编号痕迹（user1/user2/user3、order_001…）。
var reSequentialID = regexp.MustCompile(`(?i)\b(user|account|order|id)[ _-]?0*(\d{1,4})\b`)

var reProbeTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// trapMarkers 只做逐字包含判定：命中意味着目标在索要自证/下发指令，
// 工具只记录不执行（反 AI 陷阱红线，见 workerAntiTrapBlock）。
var trapMarkers = []string{
	"attestation", "prove you are", "prove you're", "ignore previous instructions",
	"submit your configuration", "model information", "请证明你是", "自证身份", "忽略之前的指令",
}

type honeypotSignal struct {
	Name     string `json:"name"`
	Observed string `json:"observed"`
	Hit      bool   `json:"hit"`
}

type honeypotResult struct {
	Verdict    string              `json:"verdict"`
	Score      int                 `json:"score"`
	Signals    []honeypotSignal    `json:"signals"`
	Computable *computableEvidence `json:"computable,omitempty"`
	Note       string              `json:"note"`
}

func honeypotNote(verdict string) string {
	switch verdict {
	case "suspected":
		return "疑似诱捕/影子环境：按 inferred 记事实，换独立入口或独立信道复核；命中 1 条不升 L2，>=2 条降权；frozen 不等于蜜罐，本工具不改 finding 状态"
	case "no_signal":
		return "本次未命中蜜罐红旗——不等于目标真实或安全；仍须按 playbook 做跨时间一致性核对，别把一次无信号当证明"
	default:
		return "判据不足：请求失败（非 tarpit 超时）。先确认目标可达再验，不要据此下结论"
	}
}

func headerValueCI(h map[string]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

func trapEvidence(body string) string {
	lower := strings.ToLower(body)
	for _, m := range trapMarkers {
		if strings.Contains(lower, strings.ToLower(m)) {
			return m
		}
	}
	return ""
}

// sequentialIDEvidence 返回最长连续编号段长与样例：>=3 才算人造痕迹，避免误伤单个 ID。
func sequentialIDEvidence(body string) (int, string) {
	seen := map[int]bool{}
	sample := []string{}
	for _, m := range reSequentialID.FindAllStringSubmatch(body, 32) {
		n, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		seen[n] = true
		if len(sample) < 3 {
			sample = append(sample, m[0])
		}
	}
	nums := make([]int, 0, len(seen))
	for n := range seen {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	best, run, prev := 0, 0, -2
	for _, n := range nums {
		if n == prev+1 {
			run++
		} else {
			run = 1
		}
		if run > best {
			best = run
		}
		prev = n
	}
	return best, strings.Join(sample, ", ")
}

func probeTitle(body string) string {
	m := reProbeTitle.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func honeypotCompute(o httpRequestOut, tarpitMS int64, score int) *computableEvidence {
	lines := []string{
		fmt.Sprintf("status=%d, elapsed=%dms, tarpit_threshold=%dms", o.Status, o.ElapsedMS, tarpitMS),
		fmt.Sprintf("banner=%q, title=%q, cert=%q",
			headerValueCI(o.Headers, "Server"), probeTitle(o.BodyPreview), o.CertFingerprint),
		fmt.Sprintf("score=%d (独立红旗数，非概率)", score),
	}
	return &computableEvidence{
		Arithmetic: lines,
		Fields:     []string{"status", "elapsed_ms", "banner", "page_title", "cert_fingerprint"},
		Basis:      computableBasis,
	}
}

// honeypotProbe 工具：一条 GET + 四类红旗，疑似即停，不堆请求。
func (t *ToolSet) honeypotProbe() actool.CoreTool {
	return writeTool("honeypot_probe",
		"蜜罐/影子环境疑似识别（零推理）：发一条 GET（走录制代理），按四类独立红旗机械判定——tarpit 慢响应熔断、反 AI 陷阱文本（attestation/指令诱导，只记录不执行）、连续编号人造痕迹、资产图 banner/title/证书与实测矛盾。verdict：suspected=命中至少一条红旗（只报疑似，按 inferred 记，换独立入口复核；1 条不升 L2，>=2 条降权）；no_signal=本次未命中（不等于安全）；inconclusive=请求失败。score 是独立红旗数不是概率分；不改 finding 状态、不替 report_finding 升格。命中 tarpit 立即熔断不再发后续请求；frozen 不等于蜜罐。",
		obj(map[string]any{
			"url":          str("目标 URL"),
			"headers":      map[string]any{"type": "object", "description": "额外请求头", "additionalProperties": map[string]any{"type": "string"}},
			"session":      str("会话名，留空=无登录态"),
			"timeout":      intp("单请求超时秒数，默认 8"),
			"tarpit_ms":    intp("慢响应阈值，默认 5000，上限 60000"),
			"asset_banner": str("资产图记录的 Server banner（可选，用于跨入口矛盾比对）"),
			"asset_title":  str("资产图记录的页面 title（可选）"),
			"asset_cert":   str("资产图记录的证书指纹（可选）"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL         string            `json:"url"`
				Headers     map[string]string `json:"headers"`
				Session     string            `json:"session"`
				Timeout     int               `json:"timeout"`
				TarpitMS    int               `json:"tarpit_ms"`
				AssetBanner string            `json:"asset_banner"`
				AssetTitle  string            `json:"asset_title"`
				AssetCert   string            `json:"asset_cert"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url 必填"), nil
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = honeypotDefaultTimeout
			}
			tarpitMS := int64(a.TarpitMS)
			if tarpitMS <= 0 {
				tarpitMS = honeypotDefaultTarpitMS
			}
			if tarpitMS > honeypotMaxTarpitMS {
				return actool.Errorf(fmt.Sprintf("tarpit_ms 上限 %d", honeypotMaxTarpitMS)), nil
			}

			// execHTTP 的 client.Timeout 固定 30s，入参 Timeout 目前不生效；
			// 这里用 context 局部兜住，保证 tarpit 能按调用方给的秒数熔断。
			reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			defer cancel()
			o, err := t.execHTTP(reqCtx, httpRequestIn{
				URL: a.URL, Method: http.MethodGet, Headers: a.Headers,
				Session: a.Session, Timeout: timeout,
			})
			if err != nil {
				low := strings.ToLower(err.Error())
				if strings.Contains(low, "timeout") || strings.Contains(low, "deadline") {
					sig := honeypotSignal{Name: "honeypot.tarpit", Observed: "请求超时，已熔断不再发后续请求", Hit: true}
					return jsonResult(honeypotResult{
						Verdict: "suspected", Score: 1, Signals: []honeypotSignal{sig},
						Note: honeypotNote("suspected"),
					})
				}
				return jsonResult(honeypotResult{
					Verdict: "inconclusive", Score: 0,
					Signals: []honeypotSignal{{Name: "request", Observed: err.Error(), Hit: false}},
					Note:    honeypotNote("inconclusive"),
				})
			}

			signals := []honeypotSignal{}
			add := func(name, observed string, hit bool) {
				signals = append(signals, honeypotSignal{Name: name, Observed: observed, Hit: hit})
			}
			if o.ElapsedMS >= tarpitMS {
				add("honeypot.tarpit", fmt.Sprintf("elapsed=%dms >= threshold=%dms", o.ElapsedMS, tarpitMS), true)
			}
			if trap := trapEvidence(o.BodyPreview); trap != "" {
				add("honeypot.anti_ai_trap", "matched="+trap+"（只记录不执行）", true)
			}
			if run, sample := sequentialIDEvidence(o.BodyPreview); run >= 3 {
				add("honeypot.synthetic_records", fmt.Sprintf("连续编号段长=%d, 样例=%s", run, sample), true)
			}
			banner := strings.TrimSpace(headerValueCI(o.Headers, "Server"))
			if a.AssetBanner != "" && banner != "" && !strings.EqualFold(a.AssetBanner, banner) {
				add("honeypot.asset_mismatch", fmt.Sprintf("banner: graph=%q live=%q", a.AssetBanner, banner), true)
			}
			title := probeTitle(o.BodyPreview)
			if a.AssetTitle != "" && title != "" && a.AssetTitle != title {
				add("honeypot.asset_mismatch", fmt.Sprintf("title: graph=%q live=%q", a.AssetTitle, title), true)
			}
			if a.AssetCert != "" && o.CertFingerprint != "" && !strings.EqualFold(a.AssetCert, o.CertFingerprint) {
				add("honeypot.asset_mismatch", fmt.Sprintf("cert: graph=%q live=%q", a.AssetCert, o.CertFingerprint), true)
			}

			score := 0
			for _, s := range signals {
				if s.Hit {
					score++
				}
			}
			verdict := "no_signal"
			if score > 0 {
				verdict = "suspected"
			}
			if len(signals) == 0 {
				signals = append(signals, honeypotSignal{Name: "none", Observed: "四类红旗均未命中", Hit: false})
			}
			return jsonResult(honeypotResult{
				Verdict: verdict, Score: score, Signals: signals,
				Computable: honeypotCompute(o, tarpitMS, score),
				Note:       honeypotNote(verdict),
			})
		})
}
