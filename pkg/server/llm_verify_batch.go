package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
)

// 批量验证：逐个用「该配置真实会跑的参数」发一次最小 completion，结果逐项返回。
// 并发默认值取 2：一次只压两个端点，既能避开「十几把 key 一起炸额度」，又不会
// 让一批配置的等待时间线性叠加。上限 4，避免前端一次点下去把网关打爆。
const (
	llmVerifyBatchMaxProfiles        = 50
	llmVerifyBatchDefaultConcurrency = 2
	llmVerifyBatchMaxConcurrency     = 4
)

type llmVerifyBatchRequest struct {
	ProfileIDs  []int64 `json:"profile_ids"`
	Concurrency int     `json:"concurrency"`
}

type llmVerifyBatchItem struct {
	profileID int64  // 内部用：成功后清熔断；不回传前端
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	// 失败原因；成功时不出现。
	Error string `json:"error,omitempty"`
	// 成功时的实测往返耗时、实际生效的模型、模型回复（已截断）。
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Model     string `json:"model,omitempty"`
	Reply     string `json:"reply,omitempty"`
}

type llmVerifyBatchResult struct {
	OK        bool                 `json:"ok"`
	Total     int                  `json:"total"`
	Succeeded int                  `json:"succeeded"`
	Failed    int                  `json:"failed"`
	Items     []llmVerifyBatchItem `json:"items"`
}

func clampLLMVerifyConcurrency(n int) int {
	if n <= 0 {
		return llmVerifyBatchDefaultConcurrency
	}
	if n > llmVerifyBatchMaxConcurrency {
		return llmVerifyBatchMaxConcurrency
	}
	return n
}

// dedupeLLMVerifyIDs 保持前端顺序去重：同一配置测两次没有意义，还会白烧一次额度。
func dedupeLLMVerifyIDs(ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// llmVerifyResolve 按 id 取出「生产环境实际会用来发请求」的配置。
// 返回 ok=false 表示该配置不可用（不存在 / 没填 Key）。
type llmVerifyResolve func(id int64) (name string, cfg agent.Config, ok bool)

type llmVerifyTest func(ctx context.Context, cfg agent.Config) (time.Duration, string, error)

// runLLMVerifyBatch 是批量验证的可测核心：resolve/test 由调用方注入，便于在单测里
// 不连数据库、不发真实请求就把并发调度、去重和逐项汇总钉住。
func runLLMVerifyBatch(ctx context.Context, ids []int64, concurrency int, resolve llmVerifyResolve, test llmVerifyTest) llmVerifyBatchResult {
	ids = dedupeLLMVerifyIDs(ids)
	result := llmVerifyBatchResult{OK: true, Total: len(ids), Items: make([]llmVerifyBatchItem, len(ids))}
	if len(ids) == 0 {
		return result
	}
	concurrency = clampLLMVerifyConcurrency(concurrency)
	if concurrency > len(ids) {
		concurrency = len(ids)
	}

	work := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range work {
				id := ids[idx]
				name, cfg, ok := resolve(id)
				item := llmVerifyBatchItem{profileID: id, ProfileID: i64s(id), Name: name}
				if !ok || cfg.APIKey == "" {
					item.Error = "配置不存在或未设置 API Key"
				} else {
					lat, reply, err := test(ctx, cfg)
					if err != nil {
						item.Error = err.Error()
					} else {
						item.OK = true
						item.Model = cfg.Model
						item.LatencyMS = lat.Milliseconds()
						item.Reply = truncateReply(reply)
					}
				}
				result.Items[idx] = item
			}
		}()
	}
	for i := range ids {
		work <- i
	}
	close(work)
	wg.Wait()

	for _, item := range result.Items {
		if item.OK {
			result.Succeeded++
		} else {
			result.Failed++
		}
	}
	return result
}

// testLLMBatch handles POST /api/llm/test/batch. 与单条 testLLM 一样：
// 每条配置的成败走 {ok} 字段而不是 HTTP 状态码，只有请求本身不合法才返回 4xx。
func (s *Server) testLLMBatch(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req llmVerifyBatchRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求体无效: "+err.Error())
		return
	}
	if len(req.ProfileIDs) == 0 {
		writeErr(w, 400, "请选择要验证的配置")
		return
	}
	if len(req.ProfileIDs) > llmVerifyBatchMaxProfiles {
		writeErr(w, 400, fmt.Sprintf("单次最多验证 %d 个配置", llmVerifyBatchMaxProfiles))
		return
	}

	// 名称从列表接口一次取回（不含 Key），避免每个配置再查一遍库。
	// 失败也不影响验证本身：只是把卡片上的名字降级成 id。
	names := make(map[int64]string)
	if s.m != nil && s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil {
			for _, p := range profiles {
				names[p.ID] = p.Name
			}
		}
	}

	result := runLLMVerifyBatch(r.Context(), req.ProfileIDs, req.Concurrency,
		func(id int64) (string, agent.Config, bool) {
			name := names[id]
			if name == "" {
				name = fmt.Sprintf("配置 #%d", id)
			}
			if s.m == nil || s.m.pg == nil {
				return name, agent.Config{}, false
			}
			cfg, ok := s.loadProfileConfig(id)
			// 与单条连接测试一致：重试节奏是跑起来之后的事，别把一个本来能用的
			// 端点测成「超时失败」。测试只看这个端点此刻通不通。
			cfg.Retry = agent.RetryConfig{}
			return name, cfg, ok
		}, agent.TestConnection)
	// 与单条测试一致：验证通过的配置此刻可用，解除其熔断，轮询下轮即可恢复使用。
	for _, item := range result.Items {
		if item.OK && item.profileID > 0 {
			s.llmHealth.Pass(item.profileID)
		}
	}
	writeJSON(w, 200, result)
}
