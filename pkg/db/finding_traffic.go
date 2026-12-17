package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/notify"
)

var (
	ErrEvidenceConflict = errors.New("流量证据已变更，请刷新后重试")
	ErrFindingNotFound  = errors.New("漏洞不存在")
	ErrEvidenceNotFound = errors.New("流量证据不存在")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id 不能为空")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("无效的流量用途 %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=…`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("证据快照元数据哈希不匹配")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

// bumpEvidenceVersionTx 是「证据集合变过了」的唯一记账点：版本号 +1，并同步重算
// 由证据派生的核验等级（verification）。绑定的增/改/删都走这里，等级因此不会
// 和它汇总的那组绑定脱节——单独在某条路径上手写 UPDATE 就会漏掉另一条。
func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	if _, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID); err != nil {
		return err
	}
	return RecomputeFindingVerificationTx(tx, findingID)
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("无效的流量用途")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

// SourceRef 是一条白盒源码工件（P1-M2）。File/Line 必须可核验；Fingerprint
// 来自 codeaudit 包，同一位置重复上报按指纹去重。它只是证据锚点，不参与
// verification 派生——源码里出现危险模式不等于漏洞已成立。
type SourceRef struct {
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	RuleID      string `json:"rule_id,omitempty"`
	CWE         string `json:"cwe,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
}

// NormalizeSourceRefs 去空、去重（按 fingerprint，空指纹用 file:line 兜底）、
// 限制条数，避免一次上报把整棵源码树塞进 finding。
func NormalizeSourceRefs(refs []SourceRef, limit int) []SourceRef {
	if limit <= 0 {
		limit = 50
	}
	seen := map[string]bool{}
	out := make([]SourceRef, 0, minInt(len(refs), limit))
	for _, r := range refs {
		if strings.TrimSpace(r.File) == "" || r.Line <= 0 {
			continue
		}
		key := strings.TrimSpace(r.Fingerprint)
		if key == "" {
			key = r.File + ":" + strconv.Itoa(r.Line)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		r.Snippet = truncateString(r.Snippet, 200)
		out = append(out, r)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// mergeSourceRefs 先保留已有工件，再按指纹补入新工件（去重、限量）。
func mergeSourceRefs(old, add []SourceRef, limit int) []SourceRef {
	all := append(append([]SourceRef(nil), old...), add...)
	return NormalizeSourceRefs(all, limit)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func truncateString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	// P8-3 结构化富化（可选）：manual 上报时可带 CVSS/影响/修复；空串表示未提供。
	CVSSVector, Impact, Remediation string
	// P8-1 复现步骤（可选）：agent 执行利用时逐步结构化落库；会按 request/response/
	// expected/traffic_id 归一化并重新编号。空切片表示不记步骤。
	ReproductionSteps []ReproductionStep
	// P1-M2 白盒源码工件（可选）。不参与 dedupe_key，幂等命中时按指纹补入，
	// 让同一漏洞的黑盒记录也能带上白盒定位，而不新增第二条 finding。
	SourceRefs []SourceRef
}

type RecordedFinding struct {
	FindingID int64           `json:"finding_id,string"`
	NodeID    int64           `json:"finding_node_id,string"`
	Traffic   *FindingTraffic `json:"traffic"`
	// Deduped 表示这次上报命中了幂等键、复用已有记录。调用方据此跳过
	// planner 唤醒与写回计数，避免"数据库没重复、事件却又推了一次"。
	// 零值为 false，兼容非幂等路径。
	Deduped bool `json:"deduped,omitempty"`
}

// findingDedupeKey 用「任务 + 意图 + 漏洞类别/名称 + 资产集合」生成稳定幂等键。
// severity/summary/evidence 故意不参与：重试时它们可能被补充或改写，纳入 key
// 会让同一条漏洞因措辞变化而重复入库。intent<=0 时不启用去重（无锚点的
// 人工/独立上报保持原行为）。
func findingDedupeKey(in RecordFindingInput) string {
	if in.TaskID <= 0 || in.IntentID <= 0 {
		return ""
	}
	ids := append([]int64(nil), DedupAssetIDs(in.AssetIDs)...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%s|%s|%v", in.IntentID,
		strings.ToLower(strings.TrimSpace(in.VulnClass)),
		strings.ToLower(strings.TrimSpace(in.Name)), ids)
	return "finding:" + hex.EncodeToString(h.Sum(nil))
}

// ctx 由调用方传入本次事务所用的上下文（而非在内部取 context.Background）：
// 事务内新加的推送事件写入同样应受调用方的取消与超时约束。
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("漏洞所属任务与探索记录不匹配")
		}
	}
	if in.IntentID > 0 {
		// 只接受活动态意图：已软删除（deleted）或终态（done/blocked/exhausted/stopped）
		// 的意图仍在图上，若允许锚定会把 finding 挂到别人的已完成/已删除意图上，
		// 污染 intent→yields→finding 血缘并误导 planner 的覆盖度判断。
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state IN ('open','running','paused'))`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id 必须是本任务的活动态意图（已删除或已完成的意图不可锚定漏洞）")
		}
	}
	// 幂等：同一任务、同一意图下相同 vulnclass/name/资产集合视为同一条漏洞。
	// 崩溃重跑或同 provider 重试直接复用已有记录，不重复建节点、不重复推送。
	// severity/summary/evidence 不参与 key——它们可能在重试时被补充或改写。
	dedupeKey := findingDedupeKey(in)
	if dedupeKey != "" {
		var existingID, existingNodeID int64
		err := tx.QueryRow(`SELECT id, COALESCE(node_id,0) FROM findings WHERE task_id=$1 AND dedupe_key=$2`,
			in.TaskID, dedupeKey).Scan(&existingID, &existingNodeID)
		if err == nil {
			// 命中幂等不等于丢弃这次的信息：重试时常补出上次没写的 CVSS/影响/
			// 修复建议。只填空白字段，绝不覆盖已有非空内容（人工修改优先）。
			// 白盒 source_refs 是新增证据锚点：按指纹并进去（黑盒先落库、白盒后补
			// 定位时仍是一条 finding），不参与去重键、不驱动 verification 升格。
			// 在 Go 侧合并而非写相关子查询：语义清晰且避开 UPDATE 中引用目标表的坑。
			if len(in.SourceRefs) > 0 {
				var oldJSON string
				if qerr := tx.QueryRow(`SELECT COALESCE(source_refs,'[]'::jsonb)::text FROM findings WHERE id=$1`, existingID).Scan(&oldJSON); qerr == nil {
					var old []SourceRef
					_ = json.Unmarshal([]byte(oldJSON), &old)
					merged := mergeSourceRefs(old, in.SourceRefs, 50)
					if b, merr := json.Marshal(merged); merr == nil {
						_, _ = tx.Exec(`UPDATE findings SET source_refs=$2::jsonb WHERE id=$1`, existingID, string(b))
					}
				}
			}
			if _, uerr := tx.Exec(`UPDATE findings SET
summary = CASE WHEN summary='' THEN $2 ELSE summary END,
evidence = CASE WHEN evidence='' THEN $3 ELSE evidence END,
cvss_vector = CASE WHEN cvss_vector='' THEN $4 ELSE cvss_vector END,
impact = CASE WHEN impact='' THEN $5 ELSE impact END,
remediation = CASE WHEN remediation='' THEN $6 ELSE remediation END
WHERE id=$1`, existingID, in.Summary, in.Evidence, in.CVSSVector, in.Impact, in.Remediation); uerr != nil {
				return nil, uerr
			}
			out := &RecordedFinding{FindingID: existingID, NodeID: existingNodeID, Traffic: &FindingTraffic{}, Deduped: true}
			if traffic, terr := FindingTrafficTx(tx, existingID); terr == nil && traffic != nil {
				out.Traffic = traffic
			}
			return out, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	payload, _ := json.Marshal(map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}})
	out := &RecordedFinding{}
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin,dedupe_key)
VALUES($1,'finding',$2,9,'confirmed',$3,NULLIF($4,'')) RETURNING id`, in.ExplorationID, string(payload), in.Worker, dedupeKey).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := DedupAssetIDs(in.AssetIDs)
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	refsJSON, _ := json.Marshal(NormalizeSourceRefs(in.SourceRefs, 50))
	if err := tx.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,cvss_vector,impact,remediation,dedupe_key,source_refs)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULLIF($13,''),$14::jsonb) RETURNING id`, in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw), in.CVSSVector, in.Impact, in.Remediation, dedupeKey, string(refsJSON)).Scan(&out.FindingID); err != nil {
		return nil, err
	}
	// 在**同一事务**里登记一条推送事件：提交即保证「漏洞落库」与「推送任务存在」
	// 原子一致，不存在提交成功却没入队、消息永久丢失的窗口。
	// 这里的失败被隔离在保存点上、不影响漏洞写入（见函数注释），因此忽略返回值。
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
		Kind:      notify.EventFindingCreated,
		FindingID: out.FindingID,
		TaskID:    in.TaskID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		AssetIDs:  assets,
	})
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	// P8-1：复现步骤与漏洞同事务落库——agent 执行利用时就地结构化记录，
	// 而不是事后在 report 自由文本里重构（AntiFox v2.0 的核心机制）。
	if steps := NormalizeReproductionSteps(in.ReproductionSteps); len(steps) > 0 {
		if err := AddReproductionStepsTx(tx, out.FindingID, steps); err != nil {
			return nil, err
		}
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,
       COALESCE(f.verification,'unverified'), COALESCE(f.verification_note,''),
       (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id)
FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		var verification, note string
		if err := rows.Scan(&findingID, &nodeID, &verification, &note, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
		n.Verification, n.VerificationNote = verification, note
	}
	return rows.Err()
}

// PopulateFindingVerification is the cheap variant of PopulateFindingTrafficIDs:
// one indexed lookup, no per-row binding count. graph_overview uses it because it
// needs the grade on every finding node but nothing else about the evidence.
func (s *ExplorationStore) PopulateFindingVerification(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT node_id, COALESCE(verification,'unverified'), COALESCE(verification_note,'')
FROM findings WHERE node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeID int64
		var verification, note string
		if err := rows.Scan(&nodeID, &verification, &note); err != nil {
			return err
		}
		if n := byID[nodeID]; n != nil {
			n.Verification, n.VerificationNote = verification, note
		}
	}
	return rows.Err()
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_source='agent',
report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}

// SetFindingTemplateReport 写入「结构化字段自动编排」的报告正文，同时把
// report_evidence_version 钉到当前 evidence_version：正文是按此刻的字段与证据
// 拼出来的，不存在引用旧证据的问题；之后若有新流量绑定，版本号自然落后，
// 报告会被标成 stale——这正是我们想要的行为（旧编排该重拼一次）。
//
// overwrite=false 时只填空报告。模板不该悄悄盖掉模型写的正文：模型报告是对证据的
// 解读，模板只是把已落库事实重新编排，后者覆盖前者是净损失。要覆盖必须显式传
// overwrite=true（前端会在有模型报告时把按钮改成「用模板覆盖」并要求二次确认）。
func (d *DB) SetFindingTemplateReport(ctx context.Context, id int64, report string, overwrite bool) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE findings
			SET report=$2, report_source='template',
			    report_evidence_version=COALESCE(evidence_version, 0)
			WHERE id=$1 AND ($3 OR COALESCE(report, '') = '')`, id, report, overwrite)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}
