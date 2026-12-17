package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// 资产探索树快照 API 与集成（资产树版增量复用）。
// - 终态回写：commitAssetBranchSnapshot 由 terminalAssetBranchCommit 调用。
// - planner 注入：branchDiffForTask 把上轮快照 diff 转成态势块。
// - 前端树视图：GET /api/tasks/{id}/asset-tree 返回扁平 AssetTreeNode[]。

func (s *Server) registerAssetBranchRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tasks/{id}/asset-tree", s.taskAssetTree)
}

// terminalAssetBranchCommit 是终态回写钩子实现：把本任务探测出的资产树拍成分枝
// 快照，供下轮同目标复用。由 Manager 的终态钩子在任务进入终态时异步触发一次。
func (s *Server) terminalAssetBranchCommit(taskID string) {
	t := s.m.ResolveTask(taskID)
	if t == nil {
		return
	}
	s.commitAssetBranchSnapshot(t)
}

// assetTreeNode 是前端资产树视图的一个节点（扁平，parent 是另一节点的 key）。
// 字段与 web/src/lib/types.ts 的 AssetTreeNode 对齐。
type assetTreeNode struct {
	Key           string `json:"key"`
	Parent        string `json:"parent"`
	Kind          string `json:"kind"`
	Label         string `json:"label"`
	AssetID       int64  `json:"asset_id,omitempty"`
	Tested        bool   `json:"tested"`
	InScope       bool   `json:"in_scope"`
	FindingCount  int    `json:"finding_count"`
	SnapshotState string `json:"snapshot_state,omitempty"`
	SnapshotNote  string `json:"snapshot_note,omitempty"`
}

// mergeInheritedBranches 把目标快照里"本轮还没走到、但结论未过期"的枝补进观测
// 列表，并标注它们是继承的。新任务从入口测试时只会先探到浅层枝，若不做这一步，
// 上轮那些深层枝会全部缺席，diff 会把它们当成"消失"而非"继承复用"。
// 返回的 inheritedKeys 供调用方把这些枝标记为 UNCHANGED。
func mergeInheritedBranches(obs []db.BranchObservation, snaps []db.BranchSnapshot, now time.Time) ([]db.BranchObservation, map[string]bool) {
	seen := make(map[string]bool, len(obs))
	for _, o := range obs {
		seen[o.BranchKey] = true
	}
	out := append([]db.BranchObservation(nil), obs...)
	inherited := map[string]bool{}
	for _, s := range snaps {
		if seen[s.BranchKey] {
			continue
		}
		// 过期的枝不继承——留给 STALE 复核，不要伪装成有效结论。
		if s.ValidUntil.Valid && now.After(s.ValidUntil.Time) {
			continue
		}
		// label 取路径最后一段，比整条 branch_key 可读。
		label := s.BranchKey
		if i := strings.LastIndex(label, "/"); i >= 0 {
			label = label[i+1:]
		}
		out = append(out, db.BranchObservation{
			BranchKey: s.BranchKey, AssetID: 0, Kind: s.Kind, ParentKey: s.ParentKey,
			Label: label, Fingerprint: s.Fingerprint, ChildCount: s.ChildCount,
			FindingCount: s.FindingCount, Coverage: s.Coverage,
		})
		inherited[s.BranchKey] = true
	}
	return out, inherited
}

// taskAssetTree 返回本任务资产探索树（扁平节点）。若本任务目标已有上轮分枝
// 快照，则每个节点带上相对快照的 NEW/CHANGED/STALE/UNCHANGED 状态，供树视图
// 直观显示"哪条树杈变了"。无快照时 snapshot_state=NONE。
func (s *Server) taskAssetTree(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store 未启用")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	obs, err := db.BuildTaskBranchObservations(as, taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// 取本任务绑定目标的当前快照，算一次 diff 标到节点上。
	state := map[string]struct{ kind, note string }{}
	targetID, _, _, bound, _ := s.m.pg.GetTaskTarget(postexTaskID(t))
	if bound && targetID > 0 {
		snaps, _ := s.m.pg.ListBranchSnapshots(targetID)
		if len(snaps) > 0 {
			// 上轮有、本轮还没走到的未过期枝补进树，标记为继承，避免整棵深层树缺席。
			obs, _ = mergeInheritedBranches(obs, snaps, time.Now())
			diff := db.DiffAssetBranches(snaps, obs, time.Now())
			for _, e := range diff.New {
				state[e.BranchKey] = struct{ kind, note string }{string(e.Kind), e.Note}
			}
			for _, e := range diff.Changed {
				state[e.BranchKey] = struct{ kind, note string }{string(e.Kind), e.Note}
			}
			for _, e := range diff.Stale {
				state[e.BranchKey] = struct{ kind, note string }{string(e.Kind), e.Note}
			}
			for _, e := range diff.Unchanged {
				state[e.BranchKey] = struct{ kind, note string }{string(e.Kind), e.Note}
			}
		}
	}

	nodes := make([]assetTreeNode, 0, len(obs))
	for _, o := range obs {
		n := assetTreeNode{
			Key: o.BranchKey, Parent: o.ParentKey, Kind: o.Kind, Label: o.Label,
			AssetID: o.AssetID, Tested: o.Coverage == "tested" || o.Coverage == "confirmed",
			InScope: true, FindingCount: o.FindingCount,
		}
		if st, ok := state[o.BranchKey]; ok {
			n.SnapshotState, n.SnapshotNote = st.kind, st.note
		} else {
			n.SnapshotState = "NONE"
		}
		nodes = append(nodes, n)
	}
	writeJSON(w, 200, nodes)
}

// commitAssetBranchSnapshot 在任务终态时把本轮资产树拍成分枝快照，并递增轮次。
// 只在任务绑定了目标时写；失败只记日志，不影响任务终态本身。
func (s *Server) commitAssetBranchSnapshot(t *Task) {
	if s.m.pg == nil || t == nil {
		return
	}
	as := s.m.Assets()
	if as == nil {
		return
	}
	taskID := postexTaskID(t)
	if taskID <= 0 {
		return
	}
	targetID, _, _, bound, err := s.m.pg.GetTaskTarget(taskID)
	if err != nil || !bound || targetID <= 0 {
		return
	}
	obs, err := db.BuildTaskBranchObservations(as, taskID)
	if err != nil {
		log.Printf("[asset-branch] 任务 #%s 构树失败: %v", t.ID, err)
		return
	}
	// 稳定期 7 天：过期即 STALE 复核，与端点基线口径一致。
	freshFor := 7 * 24 * time.Hour
	diff, err := s.m.pg.CommitBranchRound(taskID, targetID, obs, freshFor)
	if err != nil {
		log.Printf("[asset-branch] 任务 #%s 快照回写失败: %v", t.ID, err)
		return
	}
	log.Printf("[asset-branch] 任务 #%s 终态快照：%d 个分枝 (new=%d changed=%d stale=%d unchanged=%d)",
		t.ID, len(obs), len(diff.New), len(diff.Changed), len(diff.Stale), len(diff.Unchanged))
}

// branchDiffForTask 给 planner 态势注入用：把本任务目标的资产树分枝 diff
// 转成 map。未绑定目标 / 无上轮快照返回 nil（态势不出现该块）。
func (s *Server) branchDiffForTask(t *Task) map[string]any {
	if s.m.pg == nil || t == nil {
		return nil
	}
	taskID := postexTaskID(t)
	if taskID <= 0 {
		return nil
	}
	targetID, _, _, bound, err := s.m.pg.GetTaskTarget(taskID)
	if err != nil || !bound || targetID <= 0 {
		return nil
	}
	// 无上轮快照（首轮）时不注入，让 planner 照旧全量探测建树。
	snaps, err := s.m.pg.ListBranchSnapshots(targetID)
	if err != nil || len(snaps) == 0 {
		return nil
	}
	_, round := s.m.pg.GetBranchRound(taskID)
	var raw []byte
	as := s.m.Assets()
	if as == nil {
		return nil
	}
	obs, err := db.BuildTaskBranchObservations(as, taskID)
	if err != nil {
		return nil
	}
	// 补进上轮未过期但未走到的枝，planner 才能在态势里看到完整的 UNCHANGED
	// 继承清单（否则这些枝只在 diff 的 stale/unchanged 里，没有实体）。
	obs, _ = mergeInheritedBranches(obs, snaps, time.Now())
	diff := db.DiffAssetBranches(snaps, obs, time.Now())
	raw, _ = json.Marshal(diff)
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	m["snapshot_round"] = round
	return m
}
