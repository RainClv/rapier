package agent

// P7-3：攻击路径计算——把图里已经存在的五类边读成最短因果链。
//
// 落点纪律：只写进 graph_overview 的 attack_paths 字段当参考提示，
// 不改图、不产意图、不调用 add_intent / prove_goal。规划器可以照它派，
// 也可以按业务语义不理它——但不能用它当证据或自动派单依据。

import (
	"sort"

	"github.com/RainClv/rapier/pkg/db"
)

const (
	attackPathMaxPaths   = 5
	attackPathMaxHops    = 8
	attackPathMaxTargets = 40
	attackPathMaxNodes   = 2000
)

type attackStep struct {
	ID   int64  `json:"id"`
	Kind string `json:"kind"`
	Rel  string `json:"rel,omitempty"` // 从上一步走到本步所用的边关系
}

type attackPath struct {
	Goal       int64        `json:"goal"`
	Target     int64        `json:"target"`
	TargetKind string       `json:"target_kind"`
	Hops       int          `json:"hops"`
	Steps      []attackStep `json:"steps"`
}

// attackGraph 把五类因果边（spawns/derived_from/yields/proves）当无向连通边——
// 方向语义在步骤里原样保留（rel + 边的 from→to），但最短路按连通性算，
// 避免 derived_from 的正反向在不同写入路径下让链断掉。covers 是冷摘要的
// 派生视图，不是因果边，显式排除（与 FindingsForGoal / coldgraph 一致）。
type attackGraph struct {
	adj   map[int64][]db.Edge
	kinds map[int64]string
}

func buildAttackGraph(nodes []*db.Node, edges []db.Edge) *attackGraph {
	g := &attackGraph{
		adj:   make(map[int64][]db.Edge, len(nodes)),
		kinds: make(map[int64]string, len(nodes)),
	}
	for _, n := range nodes {
		g.kinds[n.ID] = n.Kind
	}
	for _, e := range edges {
		if e.Rel == db.RelCovers {
			continue
		}
		if e.Rel != db.RelSpawns && e.Rel != db.RelDerivedFrom &&
			e.Rel != db.RelYields && e.Rel != db.RelProves {
			continue
		}
		g.adj[e.From] = append(g.adj[e.From], e)
		g.adj[e.To] = append(g.adj[e.To], db.Edge{From: e.To, Rel: e.Rel, To: e.From})
	}
	return g
}

func (g *attackGraph) isOrigin(id int64) bool {
	k := g.kinds[id]
	return k == db.KindGoal || k == db.KindBegin
}

// shortestToGoal 从 target 出发 BFS 找最近的 goal/begin，回溯成 goal→…→target 的步序列。
func (g *attackGraph) shortestToGoal(start int64) ([]attackStep, int64, bool) {
	type visit struct {
		prev  int64
		rel   string
		depth int
	}
	seen := map[int64]visit{start: {depth: 0}}
	queue := []int64{start}
	var goal int64
	found := false
	for len(queue) > 0 && !found {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur].depth >= attackPathMaxHops {
			continue
		}
		for _, e := range g.adj[cur] {
			if _, ok := seen[e.To]; ok {
				continue
			}
			seen[e.To] = visit{prev: cur, rel: e.Rel, depth: seen[cur].depth + 1}
			if g.isOrigin(e.To) {
				goal = e.To
				found = true
				break
			}
			queue = append(queue, e.To)
		}
	}
	if !found {
		return nil, 0, false
	}
	// seen[x].prev 指向 BFS 树里更靠近 start 的父节点；从 goal 沿 prev 走回
	// start 即为 goal→…→target 的正序。不能从 start 反向走——start 的 visit
	// 是零值，会把 prev=0 当成父节点导致死循环。
	chain := []attackStep{{ID: goal, Kind: g.kinds[goal]}}
	for cur := goal; cur != start; {
		v := seen[cur]
		chain = append(chain, attackStep{ID: v.prev, Kind: g.kinds[v.prev], Rel: v.rel})
		cur = v.prev
	}
	return chain, goal, true
}

// computeAttackPaths 按 hops 升序、goal/target id 升序取前 N 条，完全确定，便于缓存。
func computeAttackPaths(nodes []*db.Node, edges []db.Edge) []attackPath {
	g := buildAttackGraph(nodes, edges)
	targets := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		if n.Kind == db.KindFinding || n.Kind == db.KindFact {
			targets = append(targets, n.ID)
		}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i] > targets[j] })
	if len(targets) > attackPathMaxTargets {
		targets = targets[:attackPathMaxTargets]
	}

	paths := make([]attackPath, 0, attackPathMaxPaths)
	for _, t := range targets {
		steps, goal, ok := g.shortestToGoal(t)
		if !ok || len(steps) < 2 {
			continue
		}
		paths = append(paths, attackPath{
			Goal: goal, Target: t, TargetKind: g.kinds[t],
			Hops: len(steps) - 1, Steps: steps,
		})
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Hops != paths[j].Hops {
			return paths[i].Hops < paths[j].Hops
		}
		if paths[i].Goal != paths[j].Goal {
			return paths[i].Goal < paths[j].Goal
		}
		return paths[i].Target < paths[j].Target
	})
	if len(paths) > attackPathMaxPaths {
		paths = paths[:attackPathMaxPaths]
	}
	if paths == nil {
		return []attackPath{}
	}
	return paths
}
