// Package corrctx carries the traffic-correlation id across layers.
//
// 关联号贯通引擎、HTTP 工具与流量消费方：出站请求带上它，MITM 流量库原样留存，
// 出口守卫据此查任务授权的本地靶场，证据绑定据此把真实请求锚到对应意图。
// 放在 internal 而不是 agent 或 traffic：agent 已依赖多个下游包，两边都需要的
// 这个字符串只能放在中立层。
package corrctx

import (
	"context"
	"strconv"
	"strings"
)

// HeaderName 是承载关联号的请求头，大小写不敏感。
const HeaderName = "X-Rapier-Correlation"

type ctxKey struct{}

// WithCorrelation 把一个关联号挂到 ctx。空 id 是 no-op，调用方无需判空即可传派生值。
func WithCorrelation(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, id)
}

// CorrelationFrom 取回关联号；ctx 未携带（后台任务、旧调用点）时返回空串。
func CorrelationFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// TaskIDFromCorrelation 从关联号反解出任务 ID（数字形态）。关联号格式由 ForIntent
// 定义：task:<id> 或 task:<id>/intent:<n>。反解失败返回 0。
//
// 用途：出口守卫（traffic/egress_guard.go）从请求头拿到关联号，据此查该任务授权的
// 本地靶场，让任务级 allow 规则贯通到代理出口层——否则本地放行在前两层生效、
// 却在出口层被全局配置拒成 502。
func TaskIDFromCorrelation(corr string) int64 {
	rest, ok := strings.CutPrefix(corr, "task:")
	if !ok {
		return 0
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i] // 去掉 /intent:<n>
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// ForIntent 派生某个任务意图的稳定关联号。引擎与 HTTP 工具用同一个值，
// 无需第二张查找表即可把流量按任务/意图归属。
func ForIntent(taskID string, intentID int64) string {
	if taskID == "" {
		return ""
	}
	if intentID <= 0 {
		return "task:" + taskID
	}
	return "task:" + taskID + "/intent:" + strconv.FormatInt(intentID, 10)
}

// HeaderValue 从严解读原始请求头块：冒号前行名忽略大小写与首尾空白，
// 冒号后去掉首尾空白。解析失败返回空串（流量记录可能被截断）。
func HeaderValue(head string) string {
	for _, line := range strings.Split(head, "\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:i]), HeaderName) {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}

// HeadHasCorrelation 判断原始请求头块里关联号是否精确等于 want。
func HeadHasCorrelation(head, want string) bool {
	return HeaderValue(head) == want
}
