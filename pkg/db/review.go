package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// 本文件是「独立复核」在存储层的三件事：
//   1. MergeNodePayload —— 把复核裁决写回被复核节点（payload.review），不改其它字段；
//   2. FindingVerificationByNodeID —— 让规划者在 prove_goal 前能按节点 id 查到漏洞等级；
//   3. MarkFindingVerifiedByReview —— 复核复现成功后升级漏洞等级（与复测同一口径）。
//
// 刻意不复用 finding_retests：复测是人工从漏洞详情页发起的一次独立会话（有发起人、
// 有处置状态联动），而复核是规划循环里的一条意图，两者生命周期和触发源都不同。混在
// 一张表里会让「谁发起、算不算人工结论」再也说不清。

// 复核裁决取值。reproduced/refuted/inconclusive 对事实都合法；
// 对漏洞只有 reproduced/inconclusive —— 见 VerifyFindingByReview 的注释。
const (
	ReviewReproduced   = "reproduced"
	ReviewRefuted      = "refuted"
	ReviewInconclusive = "inconclusive"
)

// ValidReviewVerdict reports whether v is a known review verdict.
func ValidReviewVerdict(v string) bool {
	return v == ReviewReproduced || v == ReviewRefuted || v == ReviewInconclusive
}

// MergeNodePayload shallow-merges patch into the node's JSONB payload and bumps
// content_version (cold-digest uses it to notice that a folded node changed, so
// a review verdict can never leave a stale digest body behind).
func (s *ExplorationStore) MergeNodePayload(id int64, patch map[string]any) error {
	raw, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE exploration_nodes
SET payload = payload || $1::jsonb, content_version = content_version + 1, updated_at = now()
WHERE id=$2 AND exploration_id=$3`, string(raw), id, s.expID)
	return err
}

// FindingVerificationByNodeID returns the machine verification grade of the
// finding backed by nodeID. ok=false when the node has no findings row (i.e. it
// is not actually a finding) — callers must not treat that as "verified".
func (s *ExplorationStore) FindingVerificationByNodeID(nodeID int64) (grade string, ok bool, err error) {
	// findings 表没有 exploration_id（任务归属在 task_id / node_id 上）；用节点表做范围
	// 校验，才能保证"拿别的任务的 node id 来查"不会误判为已核实。
	err = s.db.QueryRow(`SELECT f.verification FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE f.node_id=$1 AND n.exploration_id=$2`, nodeID, s.expID).Scan(&grade)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return grade, true, nil
}

// VerifyFindingByReview promotes a finding to verified after an independent
// reviewer actually reproduced it. note is stored in verification_note
// ("review:reproduced") so the UI can say where the grade came from.
//
// Only upgrades: a review can never downgrade a grade that already rests on a
// proof-traffic binding, and there is no "refuted" grade at all — see
// db/verification.go for why a failed reproduction is inconclusive, not proof
// that the vulnerability does not exist.
func (s *ExplorationStore) VerifyFindingByReview(nodeID int64, note string) error {
	if note == "" {
		note = "review:" + ReviewReproduced
	}
	_, err := s.db.Exec(`UPDATE findings f
SET verification='verified', verification_note=$2
FROM exploration_nodes n
WHERE n.id = f.node_id AND f.node_id=$1 AND n.exploration_id=$3 AND f.verification <> 'verified'`,
		nodeID, note, s.expID)
	if err != nil {
		return err
	}
	// P19-8：复核是「谁点了复检」的另一个权威入口（planner 派 review 意图）。
	var findingID int64
	if e := s.db.QueryRow(`SELECT f.id FROM findings f
JOIN exploration_nodes n ON n.id=f.node_id
WHERE f.node_id=$1 AND n.exploration_id=$2`, nodeID, s.expID).Scan(&findingID); e != nil {
		return nil // 台账是附加视图，不影响复核主流程
	}
	return recordFindingCheckDirect(s.db, findingID, "review", "reproduced", note)
}

// MarkFindingUntestableByReview records that the reviewer tried and was blocked.
// See MarkFindingUntestableTx for why this is a distinct grade from unverified —
// briefly: unverified asks the planner for another review, untestable does not.
func (s *ExplorationStore) MarkFindingUntestableByReview(nodeID int64, note string) error {
	if note == "" {
		note = "review:" + ReviewInconclusive
	}
	_, err := s.db.Exec(`UPDATE findings f
SET verification='untestable', verification_note=$2
FROM exploration_nodes n
WHERE n.id = f.node_id AND f.node_id=$1 AND n.exploration_id=$3 AND f.verification <> 'verified'`,
		nodeID, note, s.expID)
	if err != nil {
		return err
	}
	var findingID int64
	if e := s.db.QueryRow(`SELECT f.id FROM findings f
JOIN exploration_nodes n ON n.id=f.node_id
WHERE f.node_id=$1 AND n.exploration_id=$2`, nodeID, s.expID).Scan(&findingID); e != nil {
		return nil
	}
	return recordFindingCheckDirect(s.db, findingID, "review", "inconclusive", note)
}
