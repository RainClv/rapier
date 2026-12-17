package agent

// 单次 LLM 调用的两道时间护栏：call-level 墙钟 + stream idle。
//
// 实战会出现 LLM 连接半开挂死：TCP 没断、SSE 不再来帧，SDK 的建连重试与
// per-attempt HTTP 超时都管不到「流已经开始但永远不再来数据」这种状态，于是
// planner/worker/收尾时序被整体冻住。本层在 provider 组装处给每一次 Stream
// 套两个 context 护栏：
//   - 墙钟（RAPIER_LLM_CALL_TIMEOUT）：从发起计时，覆盖整个流式生命周期；
//   - 空闲（RAPIER_LLM_IDLE_TIMEOUT）：每收到一帧就重新计时，流中途静默即掐断。
//
// 到点 cancel 后分别归一化为 LLMCallTimeoutError / LLMIdleTimeoutError。
// 空闲错误刻意不 Unwrap 到 context.DeadlineExceeded：llmpool 对 DeadlineExceeded
// 不做故障转移，而空闲挂死恰恰是需要换配置重试的场景。
//
// 与既有机制的分工：
//   - llmbreaker 处理「连续失败」的熔断计数，不处理单次调用挂死；
//   - norma 的 per-attempt HTTP timeout 处理单次 HTTP 尝试，不覆盖 SDK 内部重试
//     与流式全程；
//   - 任务级 deadline（taskclock）处理整个 run 的预算，粒度太粗——一条挂死调用
//     能把剩余预算全部烧光却始终不返回。
//
// 两个值都在构建 provider 时读一次（非热路径），改环境变量后新建 provider 即生效。

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/internal/norma/llm"
)

const (
	// defaultLLMCallTimeout 是单次调用的默认墙钟上限。600s 参考实战中「几分钟内
	// 该出的结论都出了」，更长的等待基本都是挂死而非慢速有效生成。
	defaultLLMCallTimeout = 600 * time.Second
	// defaultLLMIdleTimeout 是 SSE 两帧之间的默认最大静默。推理模型会先输出
	// thinking 帧，正常网关不会静默 3 分钟；0 = 关闭空闲检测。
	defaultLLMIdleTimeout = 180 * time.Second
)

// durationFromEnv 解析非负整数秒环境变量。未设/非法 → 默认；0 → 0（关闭）。
func durationFromEnv(name string, def time.Duration) time.Duration {
	s := strings.TrimSpace(os.Getenv(name))
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		log.Printf("[llm-call] WARN %s=%q 非法（应为非负整数秒），按默认 %s 处理", name, s, def)
		return def
	}
	return time.Duration(n) * time.Second
}

func llmCallTimeoutFromEnv() time.Duration {
	return durationFromEnv("RAPIER_LLM_CALL_TIMEOUT", defaultLLMCallTimeout)
}

func llmIdleTimeoutFromEnv() time.Duration {
	return durationFromEnv("RAPIER_LLM_IDLE_TIMEOUT", defaultLLMIdleTimeout)
}

// LLMTimeoutSettings returns the configured wall-clock and stream-idle limits.
// 0 means the corresponding guard is disabled. Read from env on demand so the
// settings page can show the effective values without another config source.
func LLMTimeoutSettings() (call, idle time.Duration) {
	return llmCallTimeoutFromEnv(), llmIdleTimeoutFromEnv()
}

var (
	// errCallHardDeadline 作为 cancel cause，避免 WithCancel 丢掉「墙钟到点」语义。
	errCallHardDeadline = context.DeadlineExceeded
	// errStreamIdle 标记本次取消来自空闲计时而非墙钟或调用方。
	errStreamIdle = errors.New("llm stream idle")
)

// callTimeoutProvider 给底层 provider 的每次调用套独立的时间护栏。
// 不改变任何请求/事件语义，只负责「到点把 ctx 取消掉」并归一化错误。
type callTimeoutProvider struct {
	inner   llm.Provider
	timeout time.Duration
	idle    time.Duration
	// name/model 仅用于错误文案，便于日志定位是哪个模型挂死。
	name  string
	model string
}

// NewCallTimeoutProvider 包装 provider；空闲值从环境变量读取。
func NewCallTimeoutProvider(inner llm.Provider, timeout time.Duration, format, model string) llm.Provider {
	return NewCallTimeoutProviderWithIdle(inner, timeout, llmIdleTimeoutFromEnv(), format, model)
}

// NewCallTimeoutProviderWithIdle 显式指定墙钟与空闲上限，便于测试与调用方覆盖。
// 两者都 <=0 时原样返回，不引入额外层。
func NewCallTimeoutProviderWithIdle(inner llm.Provider, timeout, idle time.Duration, format, model string) llm.Provider {
	if inner == nil || (timeout <= 0 && idle <= 0) {
		return inner
	}
	return &callTimeoutProvider{inner: inner, timeout: timeout, idle: idle, name: format, model: model}
}

func (p *callTimeoutProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	callCtx, cancel := context.WithCancelCause(ctx)
	start := time.Now()
	return func(yield func(llm.StreamEvent, error) bool) {
		// 只有整条流结束（正常结束/报错/调用方提前 break）才 cancel，避免泄漏。
		defer cancel(nil)

		if p.timeout > 0 {
			total := time.NewTimer(p.timeout)
			defer total.Stop()
			go func() {
				select {
				case <-total.C:
					cancel(errCallHardDeadline)
				case <-callCtx.Done():
				}
			}()
		}

		if p.idle > 0 {
			// 每收到一帧就发一个信号，让 goroutine 从「继续等」重新开始计时。
			// 用信号通道而不是 time.Timer.Reset：Reset 与读取 Timer.C 的
			// goroutine 存在竞态，可能吞掉刚到点的那一次通知。
			idleSignal := make(chan struct{}, 1)
			go func() {
				for {
					select {
					case <-idleSignal:
					case <-time.After(p.idle):
						cancel(errStreamIdle)
						return
					case <-callCtx.Done():
						return
					}
				}
			}()
			// iter.Pull2 让我们在「拉取下一帧之前」才把事件交给调用方；
			// 空闲计时只衡量 provider 是否还在出帧，不把调用方处理时间算进去。
			next, stop := iter.Pull2(p.inner.Stream(callCtx, req))
			defer stop()
			for {
				ev, err, ok := next()
				if !ok {
					return
				}
				select {
				case idleSignal <- struct{}{}:
				default:
				}
				if !p.emit(ctx, callCtx, start, ev, err, yield) {
					return
				}
			}
		}

		for ev, err := range p.inner.Stream(callCtx, req) {
			if !p.emit(ctx, callCtx, start, ev, err, yield) {
				return
			}
		}
	}
}

// emit 保持原有交付语义：本层归一化过的错误以空事件单独交付一次后终止。
func (p *callTimeoutProvider) emit(ctx, callCtx context.Context, start time.Time, ev llm.StreamEvent, err error, yield func(llm.StreamEvent, error) bool) bool {
	if err != nil {
		if classified := p.classify(ctx, callCtx, err, start); classified != err {
			if !yield(llm.StreamEvent{}, classified) {
				return false
			}
			return false
		}
	}
	return yield(ev, err)
}

func (p *callTimeoutProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.timeout <= 0 {
		return p.inner.Complete(ctx, req)
	}
	callCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	start := time.Now()
	total := time.NewTimer(p.timeout)
	defer total.Stop()
	go func() {
		select {
		case <-total.C:
			cancel(errCallHardDeadline)
		case <-callCtx.Done():
		}
	}()
	msg, raw, usage, err := p.inner.Complete(callCtx, req)
	if err != nil {
		return msg, raw, usage, p.classify(ctx, callCtx, err, start)
	}
	return msg, raw, usage, nil
}

// classify 只在「调用方 ctx 仍存活、而本层时间护栏已触发」时归一化错误。
// 调用方主动取消（用户停止 / 任务级截止）必须原样透传，不能被误判成可转移
// 的瞬时失败。
func (p *callTimeoutProvider) classify(ctx, callCtx context.Context, err error, start time.Time) error {
	if ctx.Err() != nil {
		return err
	}
	cause := context.Cause(callCtx)
	if errors.Is(cause, errStreamIdle) {
		idleErr := &LLMIdleTimeoutError{
			Provider: p.name,
			Model:    p.model,
			Idle:     p.idle,
			Elapsed:  time.Since(start),
		}
		// 结构化记账：配置页的「近 N 次命中」与「最近一次」直接读 run_events，
		// 不依赖翻日志。task_id 由 sink 从 ctx 的 RunInfo 取。
		reportRunEvent(ctx, "", "", db.RunEventLLMIdleTimeout,
			fmt.Sprintf("provider=%s,model=%s,idle=%s,elapsed=%s",
				p.name, p.model, p.idle, idleErr.Elapsed.Round(time.Millisecond)))
		return idleErr
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return &LLMCallTimeoutError{
			Provider: p.name,
			Model:    p.model,
			Timeout:  p.timeout,
			Elapsed:  time.Since(start),
		}
	}
	return err
}

// LLMCallTimeoutError 是墙钟到点后的归一化错误。
//
// 语义：本次调用被判挂死，Unwrap 暴露 context.DeadlineExceeded，下游所有
// errors.Is(err, context.DeadlineExceeded) 的判定继续成立。
type LLMCallTimeoutError struct {
	Provider string
	Model    string
	Timeout  time.Duration
	Elapsed  time.Duration
}

func (e *LLMCallTimeoutError) Error() string {
	return "llm call_timeout: " + e.Provider + "/" + e.Model +
		" 整体墙钟超时（已耗时 " + e.Elapsed.Round(time.Millisecond).String() +
		"，上限 " + e.Timeout.String() + "），判定连接挂死"
}

func (e *LLMCallTimeoutError) Unwrap() error { return context.DeadlineExceeded }

// LLMIdleTimeoutError 是流中途静默超过空闲上限后的归一化错误。
//
// 刻意不 Unwrap 到 context.DeadlineExceeded：llmpool.shouldFailover 对
// DeadlineExceeded 不转移，而空闲挂死应当换配置重试。调用方可用 errors.As
// 精确识别它，并在自己的重试策略里跳过（同 provider 上空等没有意义）。
type LLMIdleTimeoutError struct {
	Provider string
	Model    string
	Idle     time.Duration
	Elapsed  time.Duration
}

func (e *LLMIdleTimeoutError) Error() string {
	return "llm idle_timeout: " + e.Provider + "/" + e.Model +
		" 流式空闲超时（已耗时 " + e.Elapsed.Round(time.Millisecond).String() +
		"，静默上限 " + e.Idle.String() + "），判定 SSE 半开挂死，可切换配置重试"
}

func (e *LLMIdleTimeoutError) Unwrap() error { return errStreamIdle }
