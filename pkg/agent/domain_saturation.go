package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// R-CTRL（判据工具化）：把 playbookCore 第 5 条「同质响应止损」从 prose 判断
// 升级为零推理机械判定。
//
// 为什么需要它：playbook 第 5 条目前靠 worker 自己数「连续 15~25 次同质响应」，
// 这是纯 prose 判断——模型会直觉误判（"响应略有差异"就以为还有戏），也会在
// 工具/阶段固化时空转（同一手法换 payload 反复试，却答不出"这轮拿到什么新信息"）。
// verify_control_differential 解决了第 1/2 条（分叉/对照），replay_finding_evidence
// 解决了第 4 条（时间一致性），只有第 5 条还没有工具抓手——本文件补上。
//
// 设计纪律（同 domain_control.go）：
//   - 零 LLM 判定：纯函数按响应指纹算同质度，输出结构化 verdict + 转向建议。
//   - 保守默认：只用 status + body_len 判同质；时序（duration）不纳入判定，
//     因为网络抖动会让明明同质的响应看起来有差异（对应讨论中的"保守口径"）。
//   - 不替 worker 决定放弃方向：只说"这个测点已榨干"，转向维度是建议不是命令——
//     "方向是否放弃由规划者综合全局定"（与 record_fact 的否定结论纪律一致）。
//   - 不访问目标、不写图：纯计算工具，输入由 worker 从自己最近的观测填入。

const (
	// saturationMinSamples 是能判 exhausted 的最少样本数。低于此值只给 inconclusive：
	// 一两次响应相同太常见（404/登录页），不能据此说榨干。
	saturationMinSamples = 5
	// saturationMaxSamples 封顶输入，防止一次调用塞进上千条。
	saturationMaxSamples = 60
	// saturationLenTolerance 是 body_len 的同质容差（字节）。动态页的时间戳/CSRF token
	// 会让长度微小波动，小于该差值视为同质。
	saturationLenTolerance = 16
)

// responseFingerprint 是一次观测的最小指纹。worker 从自己的工具结果里填，
// 不需要精确 body——status + 长度足以判"响应有没有实质变化"。
type responseFingerprint struct {
	Status    int    `json:"status"`
	BodyLen   int    `json:"body_len"`
	SHA256    string `json:"sha256,omitempty"`      // 可选：有哈希时优先用哈希判同质
	Duration  int64  `json:"duration_ms,omitempty"` // 只记录不判定（防抖动误报）
	Tool      string `json:"tool,omitempty"`        // 可选：只用于"工具固化"提示，不参与同质判定
	Dimension string `json:"dimension,omitempty"`   // 可选：本条用的参数/编码维度，判"是否换过维度"
}

type saturationResult struct {
	Verdict        string   `json:"verdict"` // exhausted / fresh / inconclusive
	SampleCount    int      `json:"sample_count"`
	Truncated      bool     `json:"truncated,omitempty"` // 输入超过上限，只看最近 N 条
	UniqueSignals  int      `json:"unique_signals"`      //  distinct (status, len|sha) 组数
	ExhaustedRun   int      `json:"exhausted_run"`       // 末尾连续同质的条数
	DimensionCount int      `json:"dimension_count"`     // distinct dimension 数
	Note           string   `json:"note"`
	NextMoves      []string `json:"next_moves,omitempty"` // 转向建议（verdict=exhausted 时）
	Arithmetic     string   `json:"arithmetic"`           // 可复算算式原文（和 computable 同纪律）
}

// fingerprintKey 把一条指纹归一成可比 key。有 sha256 优先用哈希（最精确），
// 否则用 (status, len/容差)。长度按容差分桶，消除微小抖动。
func fingerprintKey(f responseFingerprint) string {
	if s := strings.TrimSpace(f.SHA256); s != "" {
		return fmt.Sprintf("sha:%s:%d", s, f.Status)
	}
	bucket := f.BodyLen / saturationLenTolerance
	return fmt.Sprintf("len:%d:%d", f.Status, bucket)
}

// detectSaturation 纯函数：按响应指纹判测点是否饱和。
//
// 判定口径：
//   - 样本 < 5 → inconclusive（数据不足，别据此下结论）
//   - unique_signals == 1（所有响应同质）且末尾连续同质 ≥ minSamples → exhausted
//   - 出现过 ≥2 种不同信号 → fresh（还有新信息，没榨干）
//   - dimension 全相同且 exhausted → 追加"工具/维度固化"提示（playbook 第 5 条的隐藏形态）
func detectSaturation(items []responseFingerprint) saturationResult {
	r := saturationResult{SampleCount: len(items)}
	if len(items) == 0 {
		r.Verdict = "inconclusive"
		r.Note = "没有观测样本——先用 http_request / Bash 拿到响应再判饱和"
		r.Arithmetic = "samples=0 < min=5"
		return r
	}
	if len(items) > saturationMaxSamples {
		items = items[len(items)-saturationMaxSamples:] // 只看最近 N 条
		r.SampleCount = len(items)
		r.Truncated = true
	}

	keys := make([]string, 0, len(items))
	dims := map[string]bool{}
	for _, f := range items {
		keys = append(keys, fingerprintKey(f))
		if d := strings.TrimSpace(f.Dimension); d != "" {
			dims[d] = true
		}
	}
	r.DimensionCount = len(dims)

	// 统计 distinct 信号 + 末尾连续同质长度。
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
	}
	r.UniqueSignals = len(seen)
	last := keys[len(keys)-1]
	run := 0
	for i := len(keys) - 1; i >= 0; i-- {
		if keys[i] != last {
			break
		}
		run++
	}
	r.ExhaustedRun = run

	r.Arithmetic = fmt.Sprintf("samples=%d unique=%d tail_run=%d (min=%d, len_tolerance=±%d)",
		r.SampleCount, r.UniqueSignals, run, saturationMinSamples, saturationLenTolerance)

	switch {
	case r.SampleCount < saturationMinSamples:
		r.Verdict = "inconclusive"
		r.Note = fmt.Sprintf("只有 %d 条样本（需 ≥%d）——同质判定需要更多观测，别急着下结论", r.SampleCount, saturationMinSamples)
	case run >= saturationMinSamples && r.UniqueSignals == 1:
		r.Verdict = "exhausted"
		r.Note = fmt.Sprintf("最近 %d 次响应同质（同一信号），此测点已被榨干——按下面的建议换维度，不要在原地堆 payload", run)
		r.NextMoves = saturationMoves(dims)
	case r.UniqueSignals > 1:
		r.Verdict = "fresh"
		r.Note = fmt.Sprintf("出现过 %d 种不同响应信号，还有新信息——这条方向没榨干，继续按差异推进", r.UniqueSignals)
	default:
		r.Verdict = "inconclusive"
		r.Note = "响应信号稳定但末尾同质长度不足，继续观测再判"
	}
	return r
}

// saturationMoves 生成转向建议。若维度单一，追加"工具/维度固化"提示——
// 这是 playbook 第 5 条说的"同一手法换 payload 反复试"的机械识别。
func saturationMoves(dims map[string]bool) []string {
	moves := []string{"换参数：同一接口的其它参数/位置（query→body→header→path）",
		"换洞类：同一入口喂给不同解析器（如 SQLi→SSRF/XXE/CMDi）",
		"换入口：同资产的其它端点/方法",
		"换资产：转移到 scope 内其它目标"}
	if len(dims) <= 1 {
		moves = append([]string{"★ 工具/维度固化：这些观测几乎都用同一维度——先换维度再换 payload，换措辞重试不算新信息"}, moves...)
	}
	return moves
}

// detectSaturationTool 是 detectSaturation 的工具壳：不访问目标、不写图、零 LLM。
func (t *ToolSet) detectSaturationTool() actool.CoreTool {
	return readTool("detect_saturation",
		"测点饱和检测（零推理）：输入你最近对该测点的响应指纹（status + body_len，可选 sha256），机械判定这个点是否已榨干。"+
			"exhausted=最近 ≥5 次响应同质、无新信号，按 next_moves 换维度（换参数/换洞类/换入口/换资产）；fresh=出现过不同响应信号，还有信息可挖；inconclusive=样本不足。"+
			"保守口径：只用状态码+响应长度（或 sha256）判定，不把耗时纳入——网络抖动会造成假差异。"+
			"这是判据工具（playbook 第 5 条），只回答『这个测点还有没有新信息』，方向是否放弃由你综合全局定。"+
			"dimension 字段填本条用的手法/参数维度（如 boolean/error/time），用来识别『同一维度反复试』的工具固化。",
		obj(map[string]any{
			"observations": map[string]any{
				"type":        "array",
				"description": "最近的响应指纹数组（按时间先后），每条 {status, body_len, sha256?, dimension?}",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"status":    intp("HTTP 状态码（必填）"),
						"body_len":  intp("响应体字节数（必填）"),
						"sha256":    str("响应体哈希（可选，有则优先用它判同质）"),
						"dimension": str("本条的手法/参数维度（可选，如 boolean/error/time），用于识别维度固化"),
					},
					"required": []string{"status", "body_len"},
				},
			},
		}, "observations"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Observations []responseFingerprint `json:"observations"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if len(a.Observations) == 0 {
				return actool.Errorf("observations 不能为空——先拿几次响应再判饱和"), nil
			}
			return jsonResult(detectSaturation(a.Observations))
		})
}
