package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// CellReopenSink 由 host 注入：verify_cell 判定 reopened 时执行翻案（cell 回 uncertain）。
// nil = 只做判定、不执行（reach 模式或测试）；coverage 模式由 server 注入。
// best-effort：翻案失败只记日志，不影响判定结果返回。
var CellReopenSink func(ctx context.Context, cellID int64, reason string) error

// 收敛第三条件：verify_cell 抽查翻案（总纲 6.3）。
//
// 背景：FrontierConverged 检查「无 unknown + 无无工件 negated」，但带工件的
// negated 仍可能误判（WAF 临时拦、会话过期、目标改版）。收敛前抽样重放几条
// negated cell，若任一 reopened → 该 cell 回到 uncertain，收敛失败。
//
// 本文件提供零推理判定函数 + 工具壳。真正的重放由调用方用 replay_finding_evidence
// 的同一套机械比对完成；这里只把「原观测 vs 新观测」变成可复算的 verdict。

// cellReplayObservation 是一次对 negated cell 的重放观测。
type cellReplayObservation struct {
	CellID         int64  `json:"cell_id"`
	OriginalStatus int    `json:"original_status"` // 当初判 negated 时的状态码
	ReplayStatus   int    `json:"replay_status"`   // 本次重放的状态码
	OriginalSHA    string `json:"original_sha256,omitempty"`
	ReplaySHA      string `json:"replay_sha256,omitempty"`
	ReplayError    bool   `json:"replay_error,omitempty"` // 请求失败（连接/超时/被拦）
}

type cellVerifyResult struct {
	CellID     int64  `json:"cell_id"`
	Verdict    string `json:"verdict"` // still_negated / reopened / inconclusive
	Note       string `json:"note"`
	Arithmetic string `json:"arithmetic"` // 可复算算式原文
}

// verifyCellVerdict 零推理判定一条 negated cell 是否仍成立。
//
// 口径（保守，防误翻案）：
//   - 重放失败 → inconclusive（连接问题不是"路通了"）
//   - 状态码变化 → reopened（当初的 403/404 现在变成 200，原判定失效）
//   - 状态码相同但响应体哈希变化 → inconclusive（动态内容/时间戳，不能据此翻案；
//     这与 replay 的 changed 档一致——hash 变不等于漏洞回来）
//   - 状态码和哈希都相同 → still_negated（原判定仍成立）
func verifyCellVerdict(o cellReplayObservation) cellVerifyResult {
	r := cellVerifyResult{CellID: o.CellID}
	r.Arithmetic = fmt.Sprintf("status %d→%d", o.OriginalStatus, o.ReplayStatus)
	switch {
	case o.ReplayError:
		r.Verdict = "inconclusive"
		r.Note = "重放请求失败（连接/超时/被拦）——失败不构成翻案，换个时机重试"
	case o.ReplayStatus != o.OriginalStatus:
		r.Verdict = "reopened"
		r.Note = fmt.Sprintf("状态码 %d→%d 变化：当初的 negated 判定已失效，cell 回到 uncertain 待复核", o.OriginalStatus, o.ReplayStatus)
	case o.OriginalSHA != "" && o.ReplaySHA != "" && o.OriginalSHA != o.ReplaySHA:
		r.Verdict = "inconclusive"
		r.Note = "状态码相同但响应体哈希变化（动态内容/时间戳）——不足以翻案，按同口径再取一次"
	default:
		r.Verdict = "still_negated"
		r.Note = "状态码与响应体都与原判定一致，negated 仍成立"
	}
	return r
}

// verifyCellTool 是零推理判定工具壳：接收观测，输出 verdict。
// 不访问目标、不写库、不调 LLM——调用方拿 verdict 决定是否 ReopenCell。
func (t *ToolSet) verifyCellTool() actool.CoreTool {
	// 用 writeTool：reopened 时 host sink 会写 DB（ReopenCell），不能标成只读工具——
	// 否则会绕过执行档位与工具审计。判定本身零推理，但副作用是真实写入。
	return writeTool("verify_cell",
		"收敛抽查的零推理判定（coverage 模式）：输入一条 negated cell 当初的状态码/哈希与本次重放观测，判定它是否仍成立。"+
			"reopened=状态码变化（原 negated 失效，系统自动把 cell 翻回 uncertain，返回 reopened=true）；still_negated=状态码+哈希一致（原判定仍成立）；inconclusive=重放失败或仅哈希变化（不翻案，重试）。"+
			"它不访问目标；翻案由 host 按 verdict 执行（返回里标注是否成功）。算术原文逐字引用，不要自己另算。",
		obj(map[string]any{
			"cell_id":         idp("要抽查的 negated cell id"),
			"original_status": intp("当初判 negated 时的 HTTP 状态码"),
			"replay_status":   intp("本次重放的 HTTP 状态码"),
			"original_sha256": str("当初响应的 sha256（可选）"),
			"replay_sha256":   str("本次重放的 sha256（可选）"),
			"replay_error":    map[string]any{"type": "boolean", "description": "重放请求是否失败（连接/超时/被拦）"},
		}, "cell_id", "original_status", "replay_status"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var o cellReplayObservation
			if err := json.Unmarshal(in, &o); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if o.CellID <= 0 {
				return actool.Errorf("cell_id 必填"), nil
			}
			verdict := verifyCellVerdict(o)
			out := map[string]any{
				"cell_id": verdict.CellID, "verdict": verdict.Verdict,
				"note": verdict.Note, "arithmetic": verdict.Arithmetic,
			}
			// reopened 且 host 注入了 sink → 自动翻案（cell 回 uncertain，收敛失败）。
			if verdict.Verdict == "reopened" && CellReopenSink != nil {
				if err := CellReopenSink(context.Background(), o.CellID, verdict.Note); err != nil {
					log.Printf("[verify_cell] cell %d 翻案失败: %v", o.CellID, err)
					out["reopened"] = false
					out["reopen_error"] = err.Error()
				} else {
					out["reopened"] = true
				}
			}
			return jsonResult(out)
		})
}
