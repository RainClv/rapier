package agent

import (
	"context"
	"encoding/json"
)

// SnapshotObs 是 planner 一轮里实际下发给模型的态势载荷指纹。
// token 用量（cache_read/input）已经在 activity 的 result/usage 记录里，这里把
// "这一轮到底发了多大的态势"写进同一条记录的 Metadata，无需新表即可把缓存
// 命中率与载荷体积关联起来。
//
// Fields 是各顶层字段序列化后的字节数，用来定位"哪个块每轮都在重发"（即
// 谁在击穿缓存）。它不直接追踪字段值是否变化，只通过轮间的体积/构成差异
// 间接观察 churn。
type SnapshotObs struct {
	Bytes  int            `json:"snapshot_bytes"`
	Fields map[string]int `json:"field_bytes,omitempty"`
	Wake   string         `json:"wake,omitempty"` // "trigger" | "heartbeat"
}

type snapshotObsKey struct{}

// withSnapshotObs 把本轮态势指纹挂到 ctx，captureRun 发 usage/result 记录时读取。
func withSnapshotObs(ctx context.Context, o SnapshotObs) context.Context {
	return context.WithValue(ctx, snapshotObsKey{}, o)
}

// snapshotObsMetadata 返回写入 usage/result 记录的 JSON 元数据。
// nil 表示这个 run 没有态势载荷（worker/chat/mainagent），记录保持原样。
func snapshotObsMetadata(ctx context.Context) json.RawMessage {
	o, ok := ctx.Value(snapshotObsKey{}).(SnapshotObs)
	if !ok || o.Bytes == 0 {
		return nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil
	}
	return b
}

// snapshotFieldBytes 用与 marshalOverview 相同的有序序列化器测量每个顶层字段，
// 数值贴近模型实际收到的内容。序列化失败就跳过（尽力而为的遥测）。
func snapshotFieldBytes(data map[string]any) map[string]int {
	if len(data) == 0 {
		return nil
	}
	out := make(map[string]int, len(data))
	for k, v := range data {
		b, err := marshalOrdered(v)
		if err == nil {
			out[k] = len(b)
		}
	}
	return out
}
