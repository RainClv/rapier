package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sync"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// repeatCallLimit 是同一 (工具, 参数) 在一次 run 内允许的执行次数。到上限后不再执行，
// 直接返回工具错误。
//
// 拦的是"原地打转"：模型反复跑同一条命令、反复读同一个节点，每次把同样的输出重新灌进
// 上下文。这类调用既烧 token 又不动进度，是兔子洞最典型的形态；靠提示词劝阻不硬。
//
// 阈值取 4 而不是 2：允许"临时失败后重试一两次"的正常场景（网络抖动、后台任务未就绪），
// 只拦第 5 次起明显不带来新信息的重复。
const repeatCallLimit = 4

// repeatGuard 统计一次 run 内的相同调用。lifetime 与 agent 的一次装配一致
// （AugmentTools 在 worker/planner 的每次 run 内调用），所以计数天然按 run 归零，
// 不会跨意图、跨轮次累积。
type repeatGuard struct {
	mu   sync.Mutex
	seen map[string]int
	hint string // 按角色定制的出口建议，见 repeatHint
}

func newRepeatGuard(hint string) *repeatGuard {
	return &repeatGuard{seen: make(map[string]int), hint: hint}
}

// repeatHint 给不同角色一句"那该怎么做"的出口：只拦不指路，模型容易换个参数继续绕。
func repeatHint(agentKey string) string {
	switch agentKey {
	case "worker":
		return "或先把已确认的结论写回（record_fact / report_finding）并收束本意图"
	case "planner":
		return "或基于已有事实直接派新意图 / prove_goal 收束，不要重复拉同一份态势"
	default:
		return "或收束当前任务，把已有结论交给用户"
	}
}

// repeatKey 用「工具名 + 归一化后的参数」做键：JSON 空白差异不算新调用，避免模型
// 只改了缩进就把同一个动作当成新动作。
func repeatKey(name string, in json.RawMessage) string {
	var buf bytes.Buffer
	if len(in) > 0 && json.Compact(&buf, in) == nil {
		return name + "\x00" + buf.String()
	}
	return name + "\x00" + string(in)
}

// allow 记一次调用，返回是否放行以及这是本次 run 的第几次。
func (g *repeatGuard) allow(key string) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen[key]++
	n := g.seen[key]
	return n <= repeatCallLimit, n
}

func (g *repeatGuard) wrap(t actool.CoreTool) actool.CoreTool {
	return &guardedRepeat{CoreTool: t, g: g}
}

type guardedRepeat struct {
	actool.CoreTool
	g *repeatGuard
}

func (r *guardedRepeat) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ok, n := r.g.allow(repeatKey(r.Name(), in))
	if !ok {
		return actool.SystemErrorf(fmt.Sprintf(
			"同一调用已重复 %d 次（工具 %s，参数完全相同），本次不再执行：重复执行不会得到新信息。请立刻换做法——改参数/换工具/换个切入点，%s。", n, r.Name(), r.g.hint)), nil
	}
	return r.CoreTool.Call(ctx, in, tc)
}
