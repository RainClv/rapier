package agent

// race_burst：并发同步请求执行器。把"20-100 个请求尽量同时发出"这件
// 靠模型即兴写 threading 脚本的事，收敛成确定性工具：N 个 goroutine 在
// 同一 barrier 上等待后同时放行，复用 execHTTP（继承代理留痕 / 自保护 /
// 自保护时间×手法守门），返回状态码分布 + 响应哈希分布 + 耗时分布。
//
// 设计哲学与 nuclei_parse / replay_finding_evidence 一致：零 LLM 给出
// 可复现的机械观测，命中判据交给上层判断（同一份输入每次结果可比）。
// 不做"是否竞态"的主观判定——那依赖业务状态（余额/库存），工具只提供证据。

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	burstMinCount = 2
	burstMaxCount = 50
)

type burstIn struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Session string            `json:"session"`
	Count   int               `json:"count"`   // 并发数，2-50
	Timeout int               `json:"timeout"` // 单请求超时秒，0=默认
}

type burstOutcome struct {
	Status    int    `json:"status"`
	BodyHash  string `json:"body_hash"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Err       string `json:"err,omitempty"`
}

type burstOut struct {
	Requested  int            `json:"requested"`
	Completed  int            `json:"completed"`
	StatusDist map[string]int `json:"status_dist"` // 状态码 -> 次数
	HashDist   map[string]int `json:"hash_dist"`   // 响应哈希前缀 -> 次数
	MinMS      int64          `json:"min_ms"`
	MaxMS      int64          `json:"max_ms"`
	Outcomes   []burstOutcome `json:"outcomes"`
	Note       string         `json:"note"`
}

// raceBurst 返回一个并发同步请求工具。
func (t *ToolSet) raceBurst() actool.CoreTool {
	return readTool("race_burst",
		"并发同步请求器：把 N 个请求（2-50）在同一 barrier 上同时放行，专用于竞态条件（TOCTOU / 余额库存重复扣减 / 一次性操作重放）/ 限流绕过 / 幂等性验证。复用原生请求链路（代理留痕 + 自保护 + 时间窗守门），返回状态码分布、响应哈希分布、耗时分布——零推理的可复现证据。命中判据：多次成功但响应哈希不一致、或超出预期的成功次数。是否构成竞态需结合业务状态（余额/库存）判断。授权范围内使用。",
		obj(map[string]any{
			"url":     str("目标 URL（状态变更端点，如 transfer/redeem）"),
			"method":  str("HTTP 方法，默认 POST"),
			"headers": map[string]any{"type": "object", "description": "额外请求头（键值对）", "additionalProperties": map[string]any{"type": "string"}},
			"body":    str("请求体（各并发请求相同）"),
			"session": str("会话名（复用 session_login 的 cookie），留空=无登录态"),
			"count":   intp(fmt.Sprintf("并发请求数，%d-%d，默认 10", burstMinCount, burstMaxCount)),
			"timeout": intp("单请求超时秒数，0=默认 30s"),
		}, "url", "count"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req burstIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if req.URL == "" {
				return actool.Errorf("url 必填"), nil
			}
			if req.Count == 0 {
				req.Count = 10
			}
			if req.Count < burstMinCount || req.Count > burstMaxCount {
				return actool.Errorf(fmt.Sprintf("count 必须在 %d-%d 之间", burstMinCount, burstMaxCount)), nil
			}

			// barrier：所有 goroutine 在 start 上阻塞，close(start) 同时放行。
			start := make(chan struct{})
			outcomes := make([]burstOutcome, req.Count)
			var wg sync.WaitGroup
			for i := 0; i < req.Count; i++ {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					<-start
					o, err := t.execHTTP(ctx, httpRequestIn{
						URL: req.URL, Method: req.Method, Headers: req.Headers,
						Body: req.Body, Session: req.Session, Timeout: req.Timeout,
					})
					res := burstOutcome{ElapsedMS: o.ElapsedMS}
					if err != nil {
						res.Err = err.Error()
					} else {
						res.Status = o.Status
						res.BodyHash = o.BodySHA256
					}
					outcomes[idx] = res
				}(i)
			}
			close(start)
			wg.Wait()

			res := burstOut{Requested: req.Count, Outcomes: outcomes}
			statusDist := map[string]int{}
			hashDist := map[string]int{}
			var minMS, maxMS int64
			first := true
			for _, o := range outcomes {
				if o.Err != "" {
					statusDist["err"]++
					continue
				}
				res.Completed++
				statusDist[fmt.Sprintf("%d", o.Status)]++
				h := o.BodyHash
				if len(h) > 12 {
					h = h[:12]
				}
				if h == "" {
					h = "(empty)"
				}
				hashDist[h]++
				if first || o.ElapsedMS < minMS {
					minMS = o.ElapsedMS
				}
				if o.ElapsedMS > maxMS {
					maxMS = o.ElapsedMS
				}
				first = false
			}
			res.StatusDist = statusDist
			res.HashDist = hashDist
			res.MinMS = minMS
			res.MaxMS = maxMS
			if res.Completed > 1 && len(hashDist) > 1 {
				res.Note = "观测：状态码/响应哈希出现分化，可能存在竞态或状态不一致，需结合业务状态确认"
			} else if res.Completed > 1 && len(hashDist) == 1 {
				res.Note = "观测：响应一致；竞态是否成立需检查后端实际状态（余额/库存/重复行），工具只提供并发证据"
			}
			return jsonResult(res)
		})
}
