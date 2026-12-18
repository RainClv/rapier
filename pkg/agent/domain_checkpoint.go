package agent

// 串行利用链的 checkpoint 工具（v4 P1）：worker 查已完成步骤，避免崩溃重入后重跑。
// 与 planner 提示里已有的"分步派/待办"纪律配合：先 checkpoint_status 看哪些步骤已完成，
// 再从第一步未完成处继续。

import (
	"context"
	"encoding/json"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// CheckpointStore 由 host 注入（server 传 *db.DB）。
type CheckpointStore interface {
	ListCheckpoints(intentID int64) ([]db.IntentCheckpoint, error)
	MarkCheckpoint(intentID, taskID int64, stepKey, state, resultRef string) (bool, error)
}

func (t *ToolSet) SetCheckpointStore(s CheckpointStore) { t.checkpointStore = s }
func (w *Worker) SetCheckpointStore(s CheckpointStore)  { w.checkpointStore = s }

// SetIntentID 设置当前 intent（worker 领单后调用）。
func (t *ToolSet) SetIntentID(id int64) { t.currentIntentID = id }

// checkpointStatus 返回当前 intent 已完成/失败的步骤，供 worker 决定从哪继续。
func (t *ToolSet) checkpointStatus() actool.CoreTool {
	return readTool("checkpoint_status",
		"只读查询当前意图的串行链 checkpoint：哪些步骤已完成、哪些失败。崩溃重入或续跑时先调它，跳过已完成步骤，从第一步未完成处继续，避免重复劳动。",
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.checkpointStore == nil || t.currentIntentID <= 0 {
				return jsonResult(map[string]any{"items": []any{}, "note": "无 checkpoint 上下文"})
			}
			rows, err := t.checkpointStore.ListCheckpoints(t.currentIntentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			done := make([]string, 0, len(rows))
			other := make([]map[string]any, 0)
			for _, c := range rows {
				if c.State == "done" {
					done = append(done, c.StepKey)
				} else {
					other = append(other, map[string]any{"step_key": c.StepKey, "state": c.State, "result_ref": c.ResultRef})
				}
			}
			return jsonResult(map[string]any{
				"intent_id": t.currentIntentID, "done": done, "other": other,
				"hint": "done 列表里的步骤已在前序运行完成，不要重做；从第一个不在 done 里的步骤继续。",
			})
		})
}

// checkpointMark 标记一个原子步骤完成（幂等）。worker 完成某步后调用。
func (t *ToolSet) checkpointMark() actool.CoreTool {
	return writeTool("checkpoint_mark",
		"把串行链的一个原子步骤标记为完成/失败（幂等键 intent+step_key）。完成一步立刻登记，崩溃后续跑可跳过。",
		obj(map[string]any{
			"step_key":   str("稳定幂等键（如 'upload-webshell'、'privesc-sudo'）"),
			"state":      str("done / failed / skipped，默认 done"),
			"result_ref": str("结果摘要或工件引用（可选）"),
		}, "step_key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.checkpointStore == nil || t.currentIntentID <= 0 {
				return actool.Errorf("无 checkpoint 上下文"), nil
			}
			var req struct {
				StepKey   string `json:"step_key"`
				State     string `json:"state"`
				ResultRef string `json:"result_ref"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			created, err := t.checkpointStore.MarkCheckpoint(t.currentIntentID, t.taskID, req.StepKey, req.State, req.ResultRef)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"step_key": req.StepKey, "state": req.State, "created": created})
		})
}

func (t *ToolSet) CheckpointTools() []actool.CoreTool {
	return []actool.CoreTool{t.checkpointStatus(), t.checkpointMark()}
}
