package db

import "encoding/json"

// 控制平面：Belief State（信念状态）+ Frontier（探索前沿）。
//
// 背景（RAPIER 演进总纲阶段 2）：渗透测试 = Active SLAM——既要维护「走过的轨迹」
// （探索图，已有），也要维护「对目标当前状态的认知 + 哪些还是盲区」（本文件）。
// 这两类状态必须分开：探索图是 append-only 证据账本，Belief 是可更新的控制状态。
//
// 设计纪律：
//   - Frontier 是派生查询（verdict IN unknown/uncertain），不是独立表——避免两个真相源。
//   - 收敛判据检查 needs_proof：大量 cell 被误标 negated 而无工件时不得收敛，这是
//     「过早收敛」的工程防线（总纲 6.3）。
//   - 写 cell 幂等：uq_belief_cell 唯一约束 + ON CONFLICT DO UPDATE。

// BeliefCell 是一个四维认知单元：资产 × 身份 × 参数维度 × 手法类。
type BeliefCell struct {
	ID             int64             `json:"id"`
	ExplorationID  int64             `json:"exploration_id"`
	TaskID         int64             `json:"task_id"`
	AssetID        int64             `json:"asset_id"`
	IdentityRole   string            `json:"identity_role"`
	ParamDim       string            `json:"param_dim"`
	TechniqueClass string            `json:"technique_class"`
	Verdict        string            `json:"verdict"`
	Confidence     float64           `json:"confidence"`
	Conditions     map[string]string `json:"conditions"`
	EvidenceNodeID int64             `json:"evidence_node_id"`
	NeedsProof     bool              `json:"needs_proof"`
	UpdatedBy      int64             `json:"updated_by"`
}

// UpsertBeliefInput 是一次认知更新的输入。
type UpsertBeliefInput struct {
	ExplorationID  int64
	TaskID         int64
	AssetID        int64
	IdentityRole   string
	ParamDim       string
	TechniqueClass string
	Verdict        string  // unknown/confirmed/negated/uncertain
	Confidence     float64 // 0..1；新证据 confidence 低于旧值时不覆盖（防弱证据冲掉强证据）
	Conditions     map[string]string
	EvidenceNodeID int64
	NeedsProof     bool // verdict=negated 且无工件时必须为 true
	UpdatedBy      int64
}

// dim 归一化：空值归 any，避免同一维度写出多种 key。
func beliefDim(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// UpsertBeliefCell 写入/更新一个信念 cell，返回 cell id。
//
// 冲突处理（Active SLAM 的观测冲突）：
//   - 新 confidence <= 旧 confidence 且旧 verdict 已有工件 → 不改 verdict，只更新 last_updated。
//   - 新 verdict 与旧 verdict 在 confirmed/negated 之间冲突 → 降级 uncertain + needs_proof，
//     留给复核消歧（不静默覆盖，交给 run_events 计数）。
func (d *DB) UpsertBeliefCell(in UpsertBeliefInput) (int64, error) {
	cond, _ := json.Marshal(in.Conditions)
	if len(cond) == 0 {
		cond = []byte("{}")
	}
	verdict := in.Verdict
	switch verdict {
	case "confirmed", "negated", "uncertain", "unknown":
	default:
		verdict = "unknown"
	}
	if verdict == "unknown" {
		in.Confidence = 0
		in.NeedsProof = false
	}
	if verdict == "negated" && in.EvidenceNodeID == 0 {
		in.NeedsProof = true // 过早收敛防线：无工件的否定必须等复核
	}
	_, err := d.Exec(`
INSERT INTO belief_cells
    (exploration_id, task_id, asset_id, identity_role, param_dim, technique_class,
     verdict, confidence, conditions, evidence_node_id, needs_proof, updated_by, last_updated)
VALUES ($1, NULLIF($2,0), NULLIF($3,0), $4, $5, $6, $7, $8, $9::jsonb,
        NULLIF($10,0), $11, NULLIF($12,0), now())
ON CONFLICT (exploration_id, COALESCE(asset_id,0), identity_role, param_dim, technique_class) DO UPDATE SET
    verdict = CASE
        WHEN belief_cells.verdict IN ('confirmed','negated')
             AND EXCLUDED.verdict IN ('confirmed','negated')
             AND belief_cells.verdict <> EXCLUDED.verdict
        THEN 'uncertain'                       -- 观测冲突：降级待复核
        WHEN EXCLUDED.confidence < belief_cells.confidence
             AND belief_cells.evidence_node_id IS NOT NULL
        THEN belief_cells.verdict              -- 弱证据不覆盖强证据
        ELSE EXCLUDED.verdict END,
    confidence = CASE
        WHEN EXCLUDED.confidence > belief_cells.confidence THEN EXCLUDED.confidence
        ELSE belief_cells.confidence END,
    conditions = CASE
        WHEN EXCLUDED.conditions <> '{}'::jsonb
        THEN belief_cells.conditions || EXCLUDED.conditions
        ELSE belief_cells.conditions END,
    evidence_node_id = COALESCE(EXCLUDED.evidence_node_id, belief_cells.evidence_node_id),
    needs_proof = CASE
        WHEN EXCLUDED.verdict = 'negated' AND EXCLUDED.evidence_node_id IS NULL THEN true
        WHEN EXCLUDED.evidence_node_id IS NOT NULL THEN false
        ELSE belief_cells.needs_proof END,
    updated_by = COALESCE(EXCLUDED.updated_by, belief_cells.updated_by),
    last_updated = now()`,
		in.ExplorationID, in.TaskID, in.AssetID,
		beliefDim(in.IdentityRole), beliefDim(in.ParamDim), beliefDim(in.TechniqueClass),
		verdict, in.Confidence, string(cond), in.EvidenceNodeID, in.NeedsProof, in.UpdatedBy)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.QueryRow(`
SELECT id FROM belief_cells
WHERE exploration_id=$1 AND COALESCE(asset_id,0)=COALESCE(NULLIF($2,0),0)
  AND identity_role=$3 AND param_dim=$4 AND technique_class=$5`,
		in.ExplorationID, in.AssetID, beliefDim(in.IdentityRole), beliefDim(in.ParamDim), beliefDim(in.TechniqueClass)).Scan(&id)
	return id, err
}

// FrontierQuery 是 frontier 查询结果：未决 cell + 收敛统计。
type FrontierQuery struct {
	UnknownCells    []BeliefCell `json:"unknown_cells"`
	UnknownCount    int          `json:"unknown_count"`
	NegatedNoProof  int          `json:"negated_no_proof"` // 收敛防线：为 0 才允许收敛
	TotalCells      int          `json:"total_cells"`
	GeneralizedCell int          `json:"generalized_cell,omitempty"` // 被具体化覆盖的泛化占位 cell 数（不计入未决）
}

// QueryFrontier 返回探索前沿（unknown/uncertain cell）与收敛统计。
// limit<=0 表示不截断未决 cell；统计计数始终是全量。
func (d *DB) QueryFrontier(explorationID int64, limit int) (*FrontierQuery, error) {
	out := &FrontierQuery{UnknownCells: []BeliefCell{}}
	// 泛化占位 cell（any/any/any + unknown）是启动时预建的空前沿标记。
	// 一旦 exploration 下有具体 cell 被 confirmed，说明泛化占位已被"具体化覆盖"：
	// 它不再代表未知，不该阻塞收敛（真实任务 1039 中它永不更新，导致 frontier 永不收敛）。
	// hasConcrete := 存在 confirmed/negated 且非全 any 的 cell。
	var hasConcrete bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM belief_cells
		WHERE exploration_id=$1 AND verdict IN ('confirmed','negated')
		  AND NOT (identity_role='any' AND param_dim='any' AND technique_class='any'))`, explorationID).Scan(&hasConcrete); err != nil {
		return nil, err
	}
	const generalizedCase = `CASE WHEN identity_role='any' AND param_dim='any' AND technique_class='any'
		AND verdict='unknown' AND $2 THEN true ELSE false END`
	if err := d.QueryRow(`
SELECT COUNT(*)::int,
       COUNT(*) FILTER (WHERE verdict='negated' AND needs_proof)::int,
       COUNT(*) FILTER (WHERE verdict IN ('unknown','uncertain') AND NOT `+generalizedCase+`)::int,
       COUNT(*) FILTER (WHERE `+generalizedCase+`)::int
FROM belief_cells WHERE exploration_id=$1`, explorationID, hasConcrete).Scan(
		&out.TotalCells, &out.NegatedNoProof, &out.UnknownCount, &out.GeneralizedCell); err != nil {
		return nil, err
	}
	// LIMIT NULL = 不限制；统一用一条 SQL，避免两条分支的 rows 类型抽象。
	if limit <= 0 {
		limit = 0
	}
	rows, err := d.Query(`
SELECT id, exploration_id, COALESCE(task_id,0), COALESCE(asset_id,0),
       identity_role, param_dim, technique_class, verdict, confidence,
       conditions, COALESCE(evidence_node_id,0), needs_proof, COALESCE(updated_by,0)
FROM belief_cells
WHERE exploration_id=$1 AND verdict IN ('unknown','uncertain')
  AND NOT (identity_role='any' AND param_dim='any' AND technique_class='any'
           AND verdict='unknown' AND $3)
ORDER BY confidence DESC, id ASC
LIMIT NULLIF($2,0)`, explorationID, limit, hasConcrete)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c BeliefCell
		var cond []byte
		if err := rows.Scan(&c.ID, &c.ExplorationID, &c.TaskID, &c.AssetID,
			&c.IdentityRole, &c.ParamDim, &c.TechniqueClass, &c.Verdict, &c.Confidence,
			&cond, &c.EvidenceNodeID, &c.NeedsProof, &c.UpdatedBy); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(cond, &c.Conditions)
		out.UnknownCells = append(out.UnknownCells, c)
	}
	return out, rows.Err()
}

// FrontierConverged 判定 coverage 模式是否收敛：无未决 cell 且无「否定但无工件」。
// 第三条「抽查通过」由上层 verify_cell 工具保证，这里只做两个确定性条件。
func (d *DB) FrontierConverged(explorationID int64) (bool, error) {
	f, err := d.QueryFrontier(explorationID, 0)
	if err != nil {
		return false, err
	}
	return f.UnknownCount == 0 && f.NegatedNoProof == 0, nil
}

// EnsureUnknownCell 幂等预建一个 unknown cell（scope 变更时扩展前沿用）。
func (d *DB) EnsureUnknownCell(explorationID, taskID, assetID int64, identity, paramDim, technique string) error {
	_, err := d.Exec(`
INSERT INTO belief_cells
    (exploration_id, task_id, asset_id, identity_role, param_dim, technique_class,
     verdict, confidence, conditions, needs_proof)
VALUES ($1, NULLIF($2,0), NULLIF($3,0), $4, $5, $6, 'unknown', 0, '{}'::jsonb, false)
ON CONFLICT (exploration_id, COALESCE(asset_id,0), identity_role, param_dim, technique_class) DO NOTHING`,
		explorationID, taskID, assetID, beliefDim(identity), beliefDim(paramDim), beliefDim(technique))
	return err
}

// ReopenCell 把 cell 重新打开（verify_cell 抽查翻案时用）。
func (d *DB) ReopenCell(id int64, reason string) error {
	_, err := d.Exec(`
UPDATE belief_cells
SET verdict='uncertain', needs_proof=true, conditions=conditions||jsonb_build_object('reopen_reason',$2::text),
    last_updated=now()
WHERE id=$1`, id, reason)
	return err
}

// SampleNegatedForReview 抽取若干条「带工件的 negated」cell 供收敛抽查（verify_cell）。
// 这是收敛第三条件「抽查通过」的数据源：只抽带工件的（无工件的已被 needs_proof 拦住），
// 随机性用 id 取模近似，保证可复算。limit<=0 默认 3。
func (d *DB) SampleNegatedForReview(explorationID int64, limit int) ([]BeliefCell, error) {
	if limit <= 0 {
		limit = 3
	}
	rows, err := d.Query(`
SELECT id, exploration_id, COALESCE(task_id,0), COALESCE(asset_id,0),
       identity_role, param_dim, technique_class, verdict, confidence,
       conditions, COALESCE(evidence_node_id,0), needs_proof, COALESCE(updated_by,0)
FROM belief_cells
WHERE exploration_id=$1 AND verdict='negated' AND evidence_node_id IS NOT NULL
ORDER BY (id % 97), id
LIMIT $2`, explorationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BeliefCell{}
	for rows.Next() {
		var c BeliefCell
		var cond []byte
		if err := rows.Scan(&c.ID, &c.ExplorationID, &c.TaskID, &c.AssetID,
			&c.IdentityRole, &c.ParamDim, &c.TechniqueClass, &c.Verdict, &c.Confidence,
			&cond, &c.EvidenceNodeID, &c.NeedsProof, &c.UpdatedBy); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(cond, &c.Conditions)
		out = append(out, c)
	}
	return out, rows.Err()
}

// MarkFrontierConverged 在任务首次收敛时盖时间戳（幂等：已收敛则不覆盖）。
// 收敛是重大状态转换，留痕供审计与 UI 展示——与证据门控同一纪律。
func (d *DB) MarkFrontierConverged(taskID int64) error {
	_, err := d.Exec(`
UPDATE tasks SET frontier_converged_at=now()
WHERE id=$1 AND frontier_converged_at IS NULL`, taskID)
	return err
}
