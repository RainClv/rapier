package agent

// R18（SecSkills 蒸馏）：对照差分辨证——把 playbookCore 第 1/2 条「真假分叉 / 良性对照」
// 从 prompt 纪律升级为零推理机械判定。
//
// 为什么需要它：三家独立收敛到同一做法——
//   - Pentest-AI：named oracle 重放 exploit，并与「不应 Demonstrate 弱点的 control」对比，
//     模型不能自己授予 verified；一律 200 的目标不算证据。
//   - CyberStrike：三闸协议 baseline → attack → response diff。
//   - Pentest-Swarm：differential / timing / OOB 非 LLM oracle 给 VERIFIED 徽章。
// RAPIER 的 replay_finding_evidence 只做「同一请求重放看是否复现」（回归验证），
// 回答不了「这个响应是不是漏洞造成的」——那是对照差分的问题。worker 目前靠自己
// 手搓两次请求、再自述对比，口径会漂，也是「原地堆请求打封目标」的根因之一。
//
// 设计（沿用 replay 的底座，不新增存储、不改 finding 状态机）：
//   - 输入一条 finding id + 一组「良性替换对」。工具从该 finding 绑定的证据里取回
//     attack 请求，对每个替换对生成一条 control 请求（同 host、仅替换 token），
//     双路机械重放，按状态码/响应体哈希/length 差分。
//   - 判定三档：differential（attack 与 control 有实质差异 = 分叉成立）/ flat（无差异
//     = 统一响应，典型 WAF 软 404，不成立）/ inconclusive（有一路 error 或 attack 本身
//     没复现，证据不足）。零 LLM 参与判定。
//   - 安全：control 与 attack 必须同 host（防借对照绕过 scope），沿用 replayOne 里的
//     CheckSelfTarget 静态闸与 recording 代理留痕；替换对数与单工具请求数都封顶，
//     防止一次调用把目标堆爆（对应今天目标被上千请求打封的教训）。
//
// 与 replay_finding_evidence 的分工：那个答「证据还成不成立」，这个答「成立是不是
// 漏洞造成的」。不是重复造轮子，是补 playbook 判据缺的机械抓手。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// 对照差分的硬上限：替换对 ≤ 8、证据请求 ≤ 4，单次最多 4×(1+8)=36 条请求。
// 刻意压低——对照的目的就是「少而准地分叉」，不是 brute force。
const (
	controlMaxTransforms = 8
	controlMaxRequests   = 4
	controlLenDelta      = 8 // 响应体长度差异小于该值视为同响应（过滤时间戳抖动）
)

type controlTransform struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// controlPair 是一条 attack 请求与它派生的 control 请求的差分结果。
type controlPair struct {
	TrafficID     string `json:"traffic_id"`
	Role          string `json:"role,omitempty"`
	AttackURL     string `json:"attack_url"`
	ControlURL    string `json:"control_url"`
	Applied       int    `json:"applied"` // 实际命中的替换对数量（0 = 没替换，判 inconclusive）
	AttackStatus  int    `json:"attack_status"`
	ControlStatus int    `json:"control_status"`
	AttackSHA     string `json:"attack_sha256,omitempty"`
	ControlSHA    string `json:"control_sha256,omitempty"`
	AttackLen     int64  `json:"attack_len"`
	ControlLen    int64  `json:"control_len"`
	StatusDiff    bool   `json:"status_diff"`
	BodyDiff      bool   `json:"body_diff"`
	Verdict       string `json:"verdict"` // differential / flat / inconclusive
	Note          string `json:"note,omitempty"`
	// R22：零推理算式原文，differential/flat 时必带；inconclusive 不带（无可靠观测）。
	Computable *computableEvidence `json:"computable,omitempty"`
}

// deriveControl 从 attack 请求派生 control：对 URL / ReqHead / Body 做逐字替换。
// 返回派生请求 + 实际命中的替换数。host 一致性由调用方校验。
func deriveControl(a ReplayRequest, xs []controlTransform) (ReplayRequest, int) {
	c := a // 值拷贝，Body 切片按需复制
	applied := 0
	for _, x := range xs {
		if x.From == "" || x.From == x.To {
			continue
		}
		if strings.Contains(c.URL, x.From) {
			c.URL = strings.ReplaceAll(c.URL, x.From, x.To)
			applied++
		}
		if strings.Contains(c.ReqHead, x.From) {
			c.ReqHead = strings.ReplaceAll(c.ReqHead, x.From, x.To)
			applied++
		}
		if len(c.Body) > 0 && strings.Contains(string(c.Body), x.From) {
			c.Body = []byte(strings.ReplaceAll(string(c.Body), x.From, x.To))
			applied++
		}
	}
	// control 不再声称「应复现原状态/哈希」——它的意义就是不同。清掉录制期望，
	// 否则 replayOne 会把「状态变了」误报成 differs，而那正是我们要的差分信号。
	c.Status = 0
	c.RespSHA256 = ""
	return c, applied
}

// sameHost 校验 attack 与 control 的 host 一致（含端口），防借对照把请求改打别的资产。
func sameHost(a, b string) bool {
	ua, ea := url.Parse(strings.TrimSpace(a))
	ub, eb := url.Parse(strings.TrimSpace(b))
	if ea != nil || eb != nil {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host)
}

// pairVerdict 对一对原始重放结果做差分判定。
func pairVerdict(attack, control replayItem, applied int) controlPair {
	p := controlPair{
		TrafficID: attack.TrafficID, Role: attack.Role,
		AttackURL: attack.URL, ControlURL: control.URL, Applied: applied,
		AttackStatus: attack.GotStatus, ControlStatus: control.GotStatus,
		AttackSHA: attack.GotSHA, ControlSHA: control.GotSHA,
		AttackLen: attack.GotLen, ControlLen: control.GotLen,
	}
	p.StatusDiff = attack.GotStatus != control.GotStatus
	p.BodyDiff = attack.GotSHA != control.GotSHA &&
		abs64(attack.GotLen-control.GotLen) >= controlLenDelta
	switch {
	case applied == 0:
		p.Verdict = "inconclusive"
		p.Note = "替换对没命中请求里的任何 token——control 与 attack 完全相同，不构成对照"
	case attack.Verdict == replayError || control.Verdict == replayError:
		p.Verdict = "inconclusive"
		p.Note = "有一路请求失败（连接/超时/被拦）。先确认目标可达，别把失败当分叉"
	case attack.Verdict == replayDiffers:
		p.Verdict = "inconclusive"
		p.Note = "attack 本身的状态与录制时不同（可能会话失效/已修复/WAF 介入），先重取证据"
	case p.StatusDiff || p.BodyDiff:
		p.Verdict = "differential"
		p.Note = "良性替换后响应出现实质差异（状态或响应体），真假分叉成立"
	default:
		p.Verdict = "flat"
		p.Note = "替换前后响应一致——典型统一 200 / 软 404 / WAF 兜底，不足以证明漏洞成立"
	}
	p.Computable = pairComputable(attack, control, applied, p.Verdict)
	return p
}

func abs64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// verifyControlDifferential 工具：finding 绑定的证据 + 良性替换对 → 零推理差分判定。
func (t *ToolSet) verifyControlDifferential() actool.CoreTool {
	return writeTool("verify_control_differential",
		"对照差分辨证（零推理）：把漏洞绑定的原始请求原样重发一次作 attack，再按你给的良性替换对生成 control 同 host 重发，机械比对状态码/响应体哈希/长度。differential=替换前后有实质差异（真假分叉成立，支撑漏洞）；flat=替换前后一致（统一 200/软 404/WAF 兜底，不成立）；inconclusive=替换没命中/请求失败/attack 已不复现。每条差分都带 computable.arithmetic——状态/长度/哈希/耗时的可复算算式原文（如 Δlen=+16 (1250−1234)），写 finding 的 evidence / 复现结论时逐字引用这组算式，不要自己另算或改写数值。与 replay_finding_evidence 分工：那个答『证据还成不成立』，这个答『成立是不是漏洞造成的』。判据纪律见 playbook 第 1/2 条。只在目标授权范围内使用：会真实打到目标并走录制代理留痕，替换对与请求数都有硬上限，别用它堆请求。",
		obj(map[string]any{
			"finding_id": idp("要辨证的漏洞节点 id（须已有绑定的流量证据）"),
			"transforms": map[string]any{
				"type":        "array",
				"description": "良性替换对数组 [{\"from\":\"恶意串\",\"to\":\"良性等价串\"}]，最多 8 条；from 必须能在请求里逐字命中，如 sqli 用 from=1=1 to=1=2、认证绕过用 from=X-Original-URL: /admin to=X-Original-URL: /",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"from": str("请求里的恶意 token（URL/头/体里逐字出现）"),
						"to":   str("良性等价串（保持同 host）"),
					},
					"required": []string{"from", "to"},
				},
			},
			"timeout": intp("单条请求超时秒数，默认 20"),
		}, "finding_id", "transforms"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID  json.RawMessage    `json:"finding_id"`
				Transforms []controlTransform `json:"transforms"`
				Timeout    int                `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			fid := pid(a.FindingID)
			if fid <= 0 {
				return actool.Errorf("finding_id 必填（正整数）"), nil
			}
			if len(a.Transforms) == 0 {
				return actool.Errorf("transforms 不能为空：没有良性替换就构不成对照，请改用 replay_finding_evidence"), nil
			}
			if len(a.Transforms) > controlMaxTransforms {
				return actool.Errorf(fmt.Sprintf("替换对最多 %d 条，实际 %d——对照要少而准，不要堆请求", controlMaxTransforms, len(a.Transforms))), nil
			}
			if t.evidenceReplay == nil {
				return actool.Errorf("verify_control_differential 未启用：宿主未接入流量库，无法读取原始请求"), nil
			}
			timeout := timeSeconds(a.Timeout)
			reqs, err := t.evidenceReplay.ReplayRequests(context.Background(), fid)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("读取漏洞 %d 的绑定证据失败：%v", fid, err)), nil
			}
			if len(reqs) == 0 {
				return jsonResult(map[string]any{
					"finding_id": fid, "verdict": "inconclusive", "total": 0,
					"note": "该漏洞没有绑定流量证据——请先按原 PoC 实际重跑一次拿到请求/响应",
				})
			}
			if len(reqs) > controlMaxRequests {
				reqs = reqs[:controlMaxRequests] // 封顶，防一次调用堆爆目标
			}
			pairs := make([]controlPair, 0, len(reqs))
			nDiff, nFlat, nInconclusive := 0, 0, 0
			for _, attack := range reqs {
				control, applied := deriveControl(attack, a.Transforms)
				if applied == 0 || !sameHost(attack.URL, control.URL) {
					pairs = append(pairs, controlPair{
						TrafficID: attack.TrafficID, Role: attack.Role,
						AttackURL: attack.URL, ControlURL: control.URL, Applied: applied,
						Verdict: "inconclusive",
						Note:    "control 派生失败：替换没命中，或替换后 host 变了（禁止借对照改打别的资产）",
					})
					nInconclusive++
					continue
				}
				ai := t.replayOne(context.Background(), attack, timeout)
				ci := t.replayOne(context.Background(), control, timeout)
				p := pairVerdict(ai, ci, applied)
				pairs = append(pairs, p)
				switch p.Verdict {
				case "differential":
					nDiff++
				case "flat":
					nFlat++
				default:
					nInconclusive++
				}
			}
			// 总判定：只要有一对出现真实分叉就算 differential——SQLi 的参数分叉、
			// 认证绕过的头分叉都只需一条证据成立；flat 只在「全部无差异」时成立。
			verdict := "inconclusive"
			switch {
			case nDiff > 0:
				verdict = "differential"
			case nFlat > 0 && nInconclusive == 0:
				verdict = "flat"
			case nFlat > 0:
				verdict = "inconclusive"
			}
			return jsonResult(map[string]any{
				"finding_id": fid,
				"verdict":    verdict,
				"total":      len(pairs),
				"counts": map[string]int{
					"differential": nDiff, "flat": nFlat, "inconclusive": nInconclusive,
				},
				"pairs": pairs,
				"note":  controlNote(verdict),
			})
		})
}

func timeSeconds(n int) time.Duration {
	if n <= 0 {
		return 20 * time.Second
	}
	return time.Duration(n) * time.Second
}

func controlNote(verdict string) string {
	switch verdict {
	case "differential":
		return "至少一条证据在良性替换后出现实质差异——真假分叉成立，可支撑漏洞；把 differential 的那一对请求/响应写进 evidence"
	case "flat":
		return "所有替换前后响应一致——这是统一响应（软 404/WAF 兜底/伪静态），不是漏洞证据。按 playbook 第 5 条止损转向，别原地堆请求"
	default:
		return "判据不足：替换没命中、请求失败或 attack 已不复现。先修证据或替换对，再重跑——不要据此下结论"
	}
}
