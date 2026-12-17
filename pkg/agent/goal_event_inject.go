package agent

import (
	"fmt"
	"strings"

	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/internal/norma/transcript"
)

// 阶段零地基（设计文档 §10.1 / §12.3）：会话有两套独立存储——
//   - conversation_activities：浏览器轮询展示用，模型从不读取；
//   - transcript/*.jsonl：模型上下文，ChatAgent.Chat 每轮 NewSession + Resume 从这里重建。
//
// 因此"任务事件回灌到会话"必须写进 transcript，写 activities 只会让用户看见、
// agent 永远看不见。本文件提供把外部事件注入 transcript 的地基 API。
//
// 注意：注入不是直接调 ChatAgent.Chat（那会触发一轮模型推理并烧钱），而是把事件
// 作为一条 user 消息落盘。下一次正常的会话轮次 Resume 时会带上它，模型据此决策
// （例如 spawn 依赖的下游子任务）。这与 P3 触发队列的"注入消息 → runConversation"
// 是互补的：本函数负责"让消息进 transcript"，触发队列负责"现在就跑一轮"。

// injectedEventPrefix 是注入事件消息的稳定前缀。格式：
//
//	[system_event]#<eventID>\n<text>
//
// eventID 用于去重与注入游标（what was already injected）；text 是给模型看的事件正文。
// 前端 transcript 渲染可据此前缀识别 system_event 类型并显示专用样式。
const injectedEventPrefix = "[system_event]"

// InjectedEventMarker 供前端/服务端识别一条消息是否为注入事件。
func InjectedEventMarker() string { return injectedEventPrefix }

// AppendInjectedEvent 把一条外部事件写进会话 transcript，使下一次 Resume 能读到。
//
// 用 ResumeWriter 续接 parentUUID 链（不能用 NewWriter——那会丢掉父子关系，
// 让后续 compaction 的边界切片失效）；事件按 user 消息落盘，不会被 cleanResumed
// 当成悬空 assistant tool_use 丢弃；usage 记零——注入不消耗模型 token。
//
// 幂等由调用方负责：eventID 应稳定（如 goal_id + task_id + milestone），重复注入
// 同一个 eventID 会在 transcript 里留下两条相同消息。上层的 goal_events.injected
// 游标保证"同一事件只注入一次"；本函数是纯粹的追加语义。
func AppendInjectedEvent(store *transcript.Store, sessionID, eventID, text string) error {
	if store == nil {
		return fmt.Errorf("goal-inject: nil transcript store")
	}
	if strings.TrimSpace(eventID) == "" {
		return fmt.Errorf("goal-inject: empty event id")
	}
	recs, err := store.Load(store.MainPath(sessionID))
	if err != nil {
		return fmt.Errorf("goal-inject: load transcript: %w", err)
	}
	w := store.ResumeWriter(sessionID, transcript.LastUUID(recs))
	w.RecordMessage(llm.UserText(injectedEventPrefix + "#" + eventID + "\n" + text), llm.Usage{})
	if err := w.Err(); err != nil {
		return fmt.Errorf("goal-inject: append transcript: %w", err)
	}
	return nil
}

// IsInjectedEvent 判断一段消息文本是否为注入事件，并取出其中的 eventID。
// 供调用方在 Resume 后核对此前注入的事件确实进入了上下文（阶段零探针），
// 以及未来做"已注入事件"的上下文自检。
func IsInjectedEvent(text string) (eventID string, ok bool) {
	rest, found := strings.CutPrefix(text, injectedEventPrefix+"#")
	if !found {
		return "", false
	}
	lineEnd := strings.IndexByte(rest, '\n')
	id := rest
	if lineEnd >= 0 {
		id = rest[:lineEnd]
	}
	if id == "" {
		return "", false
	}
	return id, true
}
