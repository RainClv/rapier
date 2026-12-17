package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 资产探索树快照（asset_branch_snapshots）与时间线（task_asset_branch_rounds）
// 的数据层。branch_key 是从根到该资产的规范化路径，不含任何任务/数据库 id，
// 因此同一目标在不同任务间可比；fingerprint 是子树结构的稳定摘要，用来判
// 「这条枝要不要重测」。端点基线已移除，四分类语义内联在本文件。

// BranchSnapshot 是一条资产分枝快照（对应 asset_branch_snapshots 一行）。
type BranchSnapshot struct {
	ID           int64
	TargetID     int64
	BranchKey    string
	AssetID      sql.NullInt64
	Kind         string
	ParentKey    string
	Fingerprint  string
	ChildCount   int
	FindingCount int
	Coverage     string
	ValidUntil   sql.NullTime
	LastTaskID   sql.NullInt64
	ObservedAt   time.Time
}

// BranchDiffEntry 是一条分枝 diff（复用四分类语义 NEW/CHANGED/STALE/UNCHANGED）。
// FindingCount 承载上轮结论：UNCHANGED 枝靠它把"继承发现数"喂给 planner 与报告。
type BranchDiffEntry struct {
	BranchKey      string   `json:"branch_key"`
	Kind           DiffKind `json:"kind"`
	Fingerprint    string   `json:"fingerprint"`
	OldFingerprint string   `json:"old_fingerprint,omitempty"`
	Label          string   `json:"label,omitempty"`
	Note           string   `json:"note,omitempty"`
	FindingCount   int      `json:"finding_count,omitempty"`
}

// BranchDiff 是完整 diff（四分组）。
type BranchDiff struct {
	New       []BranchDiffEntry `json:"new"`
	Changed   []BranchDiffEntry `json:"changed"`
	Stale     []BranchDiffEntry `json:"stale"`
	Unchanged []BranchDiffEntry `json:"unchanged"`
}

// BranchObservation 是构树后得到的一条当前观测分枝。
type BranchObservation struct {
	BranchKey    string
	AssetID      int64 // 0 表示合成占位节点
	Kind         string
	ParentKey    string
	Label        string
	Fingerprint  string
	ChildCount   int
	FindingCount int
	Coverage     string
}

// DiffAssetBranches 把当前观测与目标快照做四分类（纯函数，零 IO）：
//   - NEW：快照无此 branch_key → 必测；
//   - CHANGED：branch_key 在、fingerprint 变 → 必测（记 old_fingerprint）；
//   - STALE：指纹未变但 valid_until 过期，或快照有但本次未观测到 → 复核；
//   - UNCHANGED：未变且结论新鲜 → 继承，不重复测。
//
// now 由调用方注入（确定性测试）；每个分组按 branch_key 排序。
func DiffAssetBranches(baseline []BranchSnapshot, observed []BranchObservation, now time.Time) BranchDiff {
	prev := make(map[string]BranchSnapshot, len(baseline))
	for _, b := range baseline {
		prev[b.BranchKey] = b
	}
	seen := make(map[string]bool, len(observed))
	out := BranchDiff{
		New: []BranchDiffEntry{}, Changed: []BranchDiffEntry{},
		Stale: []BranchDiffEntry{}, Unchanged: []BranchDiffEntry{},
	}
	for _, o := range observed {
		seen[o.BranchKey] = true
		e := BranchDiffEntry{
			BranchKey: o.BranchKey, Fingerprint: o.Fingerprint,
			Label: o.Label, FindingCount: o.FindingCount,
		}
		old, ok := prev[o.BranchKey]
		if !ok {
			e.Kind = DiffNew
			e.Note = "全新资产分枝，必测"
			out.New = append(out.New, e)
			continue
		}
		if old.Fingerprint != o.Fingerprint {
			e.Kind = DiffChanged
			e.OldFingerprint = old.Fingerprint
			e.Note = "分枝结构或结论变化，必测"
			out.Changed = append(out.Changed, e)
			continue
		}
		if old.ValidUntil.Valid && now.After(old.ValidUntil.Time) {
			e.Kind = DiffStale
			e.Note = "结论已过期，复核"
			e.FindingCount = old.FindingCount
			out.Stale = append(out.Stale, e)
			continue
		}
		// 未变且新鲜：继承上轮结论，本轮不重测。本轮若还没走到这条枝（finding=0），
		// 发现数沿用上轮快照——"树杈没变直接复用"的落点。
		e.Kind = DiffUnchanged
		e.Note = "未变且结论新鲜，继承不重测"
		if e.FindingCount == 0 {
			e.FindingCount = old.FindingCount
		}
		out.Unchanged = append(out.Unchanged, e)
	}
	// 快照有、本次未观测到的枝：新任务从入口测试时还没走到这么深属正常，只要
	// 结论没过期就是 UNCHANGED（继承跳过）；只有过期才 STALE 复核。这样复用才
	// 真正触发，而不是每轮把上轮所有枝全判成 STALE 重测。
	for key, old := range prev {
		if seen[key] {
			continue
		}
		if old.ValidUntil.Valid && now.After(old.ValidUntil.Time) {
			out.Stale = append(out.Stale, BranchDiffEntry{
				BranchKey: key, Kind: DiffStale, Fingerprint: old.Fingerprint,
				Label: old.BranchKey, FindingCount: old.FindingCount,
				Note: "快照存在、本轮未观测到且结论过期，复核",
			})
			continue
		}
		out.Unchanged = append(out.Unchanged, BranchDiffEntry{
			BranchKey: key, Kind: DiffUnchanged, Fingerprint: old.Fingerprint,
			Label: old.BranchKey, FindingCount: old.FindingCount,
			Note: "快照存在、本轮未走到该枝，继承上轮结论跳过",
		})
	}
	sortEntries := func(es []BranchDiffEntry) {
		sort.Slice(es, func(i, j int) bool { return es[i].BranchKey < es[j].BranchKey })
	}
	sortEntries(out.New)
	sortEntries(out.Changed)
	sortEntries(out.Stale)
	sortEntries(out.Unchanged)
	return out
}

// ---------------------------------------------------------------------------
// 构树观测
// ---------------------------------------------------------------------------

// branchAssetExtra 是构树资产行 + 分枝段标识需要的额外字段。
// findingAssetSelectCols 不带 method，而 endpoint 的稳定标识需要它，所以这里
// 自己 scan 一次十一个字段；前十个字段顺序与 assetRow 保持一致，直接喂给
// assembleFindingAssetNodes 复用完全一致的父子优先级规则。
type branchAssetExtra struct {
	row    *assetRow
	method string
	tested bool
}

// scanBranchAssetRows 扫描 findingAssetSelectCols + method + tested。
func scanBranchAssetRows(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close() error
}) ([]branchAssetExtra, error) {
	defer rows.Close()
	var out []branchAssetExtra
	for rows.Next() {
		a := &assetRow{}
		var method string
		var tested bool
		if err := rows.Scan(&a.id, &a.kind, &a.companyID, &a.domain, &a.rootDomain,
			&a.ip, &a.url, &a.port, &a.serviceType, &a.appName, &method, &tested); err != nil {
			return nil, err
		}
		out = append(out, branchAssetExtra{row: a, method: method, tested: tested})
	}
	return out, rows.Err()
}

// BuildTaskBranchObservations 构建某任务当前资产树的「分枝观测」。
//
// 资产集合与 BuildCoverageGraph 同源（contextCoverageCTE：本任务及直接来源任务
// 的 task_scope + fact 锚点并集），父子关系直接复用 assembleFindingAssetNodes，
// 避免两份优先级规则漂移。branch_key 由父链递归拼出，段之间以 '/' 连接：
//
//	root_domain:example.com/subdomain:api.example.com/service:api.example.com:443:http/endpoint:GET /admin
//
// 段的稳定标识：root_domain/subdomain 用 domain，ip 用 ip，service 用
// hostPortOf + service_type，app 用 app_name，endpoint 用大写 METHOD + URL
// path 经 TemplatePath 归一化后的模板；合成 r: 节点用 root_domain:<domain>。
// 占位节点本身没有资产 id，也不进入 finding 计数。
func BuildTaskBranchObservations(s *AssetStore, taskID int64) ([]BranchObservation, error) {
	out := []BranchObservation{}
	if s == nil || s.db == nil || taskID <= 0 {
		return out, nil
	}

	// 1. 取本任务范围内全部资产 + tested 标记（同 BuildCoverageGraph 的 FROM）。
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT `+findingAssetSelectCols+`, COALESCE(a.method,''),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	extras, err := scanBranchAssetRows(rows)
	if err != nil {
		return nil, err
	}

	byID := make(map[int64]*assetRow, len(extras))
	methodByID := make(map[int64]string, len(extras))
	tested := make(map[int64]bool, len(extras))
	for _, x := range extras {
		byID[x.row.id] = x.row
		methodByID[x.row.id] = x.method
		tested[x.row.id] = x.tested
	}
	nodes, parentOf := s.db.assembleFindingAssetNodes(byID)

	// 2. finding_count：一条发现挂多个资产时按每个资产各自计数（不跨资产去重），
	//    asset_ids @> '[id]' 走 idx_findings_asset_ids(GIN jsonb_path_ops)。
	counts, err := s.branchFindingCounts(byID)
	if err != nil {
		return nil, err
	}

	// 3. 每个节点对应一个段标识；再沿 parent 链递归生成完整 branch_key。
	segOf := make(map[string]string, len(nodes))
	for key, n := range nodes {
		if n.AssetID <= 0 {
			// 合成占位根 "r:<domain>"，键按 domain 生成，与资产行无关。
			segOf[key] = "root_domain:" + n.Label
			continue
		}
		a := byID[n.AssetID]
		if a == nil {
			segOf[key] = n.Kind + ":" + strconv.FormatInt(n.AssetID, 10)
			continue
		}
		segOf[key] = branchSegment(a, methodByID[n.AssetID])
	}
	branchKeyOf := make(map[string]string, len(nodes))
	var keyOf func(string) string
	keyOf = func(key string) string {
		if k, ok := branchKeyOf[key]; ok {
			return k
		}
		seg := segOf[key]
		if seg == "" {
			seg = nodes[key].Kind + ":" + key
		}
		parent := parentOf[key]
		full := seg
		if parent != "" {
			if _, ok := nodes[parent]; ok {
				full = keyOf(parent) + "/" + seg
			}
		}
		branchKeyOf[key] = full
		return full
	}

	// 4. 先建 observations 骨架（child_count / coverage 可直接算），fingerprint
	//    等子树关系齐全后再算。
	children := make(map[string][]string, len(nodes))
	for key, parent := range parentOf {
		children[parent] = append(children[parent], key)
	}
	obsByKey := make(map[string]*BranchObservation, len(nodes))
	for key, n := range nodes {
		fc := 0
		if n.AssetID > 0 {
			fc = counts[n.AssetID]
		}
		coverage := "unknown"
		if fc > 0 {
			coverage = "confirmed"
		} else if n.AssetID > 0 && tested[n.AssetID] {
			coverage = "tested"
		}
		parentKey := ""
		if p := parentOf[key]; p != "" {
			parentKey = keyOf(p)
		}
		o := &BranchObservation{
			BranchKey: keyOf(key), AssetID: n.AssetID, Kind: n.Kind,
			ParentKey: parentKey, Label: n.Label, FindingCount: fc,
			ChildCount: len(children[key]), Coverage: coverage,
		}
		obsByKey[key] = o
		out = append(out, *o)
	}

	// 5. 子树指纹：子树内所有 branch_key 排序后拼接，再附上整棵子树的 finding
	//    聚合数；sha256 前 16 位十六进制。任一子孙改名/增删都会改变父指纹。
	fpOf := make(map[string]string, len(nodes))
	var fingerprintOf func(string) string
	fingerprintOf = func(key string) string {
		if fp, ok := fpOf[key]; ok {
			return fp
		}
		parts := []string{keyOf(key)}
		total := 0
		if obs := obsByKey[key]; obs != nil {
			total += obs.FindingCount
		}
		var walk func(string)
		walk = func(k string) {
			for _, child := range children[k] {
				parts = append(parts, keyOf(child))
				if obs := obsByKey[child]; obs != nil {
					total += obs.FindingCount
				}
				walk(child)
			}
		}
		walk(key)
		sort.Strings(parts)
		parts = append(parts, "findings:"+strconv.Itoa(total))
		fp := branchStableFingerprint(parts...)
		fpOf[key] = fp
		return fp
	}
	// 回填 fingerprint 到 skeleton（out 是值副本，按 branch_key 反查节点 key
	// 后调用递归函数取整棵子树摘要）。
	nodeKeyByBranchKey := make(map[string]string, len(obsByKey))
	for key, o := range obsByKey {
		nodeKeyByBranchKey[o.BranchKey] = key
	}
	for i := range out {
		if key, ok := nodeKeyByBranchKey[out[i].BranchKey]; ok {
			out[i].Fingerprint = fingerprintOf(key)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BranchKey < out[j].BranchKey })
	return out, nil
}

// branchFindingCounts 按 asset_ids @> '[id]' 批量统计每个资产挂的发现数。
// VALUES 里的 containment 走参数化，GIN 索引可用；一条发现挂多个资产时会在
// 每个资产上各计一次（简单口径，摘要稳定性优先）。
func (s *AssetStore) branchFindingCounts(byID map[int64]*assetRow) (map[int64]int, error) {
	out := make(map[int64]int, len(byID))
	if len(byID) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var b strings.Builder
	args := make([]any, 0, len(ids)*2)
	b.WriteString(`WITH ids(id, containment) AS (VALUES `)
	for i, id := range ids {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(fmt.Sprintf("($%d::bigint,$%d::jsonb)", i*2+1, i*2+2))
		args = append(args, id, "["+strconv.FormatInt(id, 10)+"]")
	}
	b.WriteString(`)
SELECT ids.id, count(f.id) FROM ids
LEFT JOIN findings f ON f.asset_ids @> ids.containment
GROUP BY ids.id`)
	rows, err := s.db.Query(b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// branchSegment 生成一条资产的稳定段标识。端点 URL 只取 path（查询串基数太
// 高），method 为空时用 "?" 占位，保证确定性。
func branchSegment(a *assetRow, method string) string {
	switch a.kind {
	case "root_domain":
		return "root_domain:" + a.domain
	case "subdomain":
		return "subdomain:" + a.domain
	case "ip":
		return "ip:" + a.ip
	case "service":
		host, port := a.hostPort()
		return "service:" + host + ":" + strconv.Itoa(port) + ":" + a.serviceType
	case "app":
		return "app:" + a.appName
	case "endpoint":
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = "?"
		}
		path := a.url
		if u, err := url.Parse(a.url); err == nil && u.Scheme != "" {
			path = u.EscapedPath()
		}
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		return "endpoint:" + m + " " + TemplatePath(path)
	default:
		return a.kind + ":" + strconv.FormatInt(a.id, 10)
	}
}

// branchStableFingerprint 对分枝段序列做稳定指纹：分隔符 \x1f 拼装后取 sha256
// 前 16 位十六进制。
func branchStableFingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(sum[:])[:16]
}

// ---------------------------------------------------------------------------
// DB 读写
// ---------------------------------------------------------------------------

func scanBranchSnapshot(rows rowScanner, b *BranchSnapshot) error {
	return rows.Scan(&b.ID, &b.TargetID, &b.BranchKey, &b.AssetID, &b.Kind, &b.ParentKey,
		&b.Fingerprint, &b.ChildCount, &b.FindingCount, &b.Coverage,
		&b.ValidUntil, &b.LastTaskID, &b.ObservedAt)
}

const branchSnapshotCols = `id,target_id,branch_key,asset_id,kind,parent_key,
       fingerprint,child_count,finding_count,coverage,valid_until,last_task_id,observed_at`

// ListBranchSnapshots 取某目标当前所有分枝快照。
func (d *DB) ListBranchSnapshots(targetID int64) ([]BranchSnapshot, error) {
	rows, err := d.Query(`SELECT `+branchSnapshotCols+`
FROM asset_branch_snapshots WHERE target_id=$1 ORDER BY branch_key`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BranchSnapshot
	for rows.Next() {
		var b BranchSnapshot
		if err := scanBranchSnapshot(rows, &b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func listBranchSnapshotsTx(ctx context.Context, tx *sql.Tx, targetID int64) ([]BranchSnapshot, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+branchSnapshotCols+`
FROM asset_branch_snapshots WHERE target_id=$1 ORDER BY branch_key`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BranchSnapshot
	for rows.Next() {
		var b BranchSnapshot
		if err := scanBranchSnapshot(rows, &b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

type branchExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// upsertBranchSnapshotTx 幂等写一条快照（同 target+branch_key 只保留一行）。
func upsertBranchSnapshotTx(ctx context.Context, exec branchExecer, targetID int64,
	o BranchObservation, validFor time.Duration, lastTaskID int64) error {
	var validUntil any
	if validFor > 0 {
		validUntil = time.Now().Add(validFor)
	}
	var assetID, taskID any
	if o.AssetID > 0 {
		assetID = o.AssetID
	}
	if lastTaskID > 0 {
		taskID = lastTaskID
	}
	coverage := o.Coverage
	if coverage == "" {
		coverage = "unknown"
	}
	_, err := exec.ExecContext(ctx, `
INSERT INTO asset_branch_snapshots
 (target_id,branch_key,asset_id,kind,parent_key,fingerprint,child_count,finding_count,coverage,valid_until,last_task_id,observed_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now())
ON CONFLICT (target_id,branch_key) DO UPDATE SET
  asset_id=EXCLUDED.asset_id, kind=EXCLUDED.kind, parent_key=EXCLUDED.parent_key,
  fingerprint=EXCLUDED.fingerprint, child_count=EXCLUDED.child_count,
  finding_count=EXCLUDED.finding_count, coverage=EXCLUDED.coverage,
  valid_until=EXCLUDED.valid_until, last_task_id=EXCLUDED.last_task_id,
  observed_at=EXCLUDED.observed_at`,
		targetID, o.BranchKey, assetID, o.Kind, o.ParentKey, o.Fingerprint,
		o.ChildCount, o.FindingCount, coverage, validUntil, taskID)
	return err
}

// UpsertBranchSnapshot 写入/更新一条分枝快照；validFor<=0 表示结论无有效期。
func (d *DB) UpsertBranchSnapshot(targetID int64, o BranchObservation, validFor time.Duration, lastTaskID int64) error {
	return upsertBranchSnapshotTx(context.Background(), d.DB, targetID, o, validFor, lastTaskID)
}

// CommitBranchRound 是任务终态回写闭环：同一事务内先取目标快照算 diff，再写入
// 本轮全部观测分枝、递增 snapshot_round 并保存 diff 摘要。targetID<=0（未绑定
// 目标）时静默跳过，返回空 diff。
func (d *DB) CommitBranchRound(taskID, targetID int64, observed []BranchObservation, validFor time.Duration) (BranchDiff, error) {
	empty := BranchDiff{
		New: []BranchDiffEntry{}, Changed: []BranchDiffEntry{},
		Stale: []BranchDiffEntry{}, Unchanged: []BranchDiffEntry{},
	}
	if targetID <= 0 {
		return empty, nil
	}
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer func() { _ = tx.Rollback() }()

	baseline, err := listBranchSnapshotsTx(ctx, tx, targetID)
	if err != nil {
		return empty, err
	}
	diff := DiffAssetBranches(baseline, observed, time.Now())
	for _, o := range observed {
		if o.BranchKey == "" {
			continue
		}
		if err := upsertBranchSnapshotTx(ctx, tx, targetID, o, validFor, taskID); err != nil {
			return empty, err
		}
	}

	var nextRound int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(snapshot_round),0)+1 FROM task_asset_branch_rounds WHERE task_id=$1`, taskID,
	).Scan(&nextRound); err != nil {
		return empty, err
	}
	summary, _ := json.Marshal(diff)
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_asset_branch_rounds(task_id,target_id,snapshot_round,diff_summary)
VALUES ($1,$2,$3,$4)
ON CONFLICT (task_id) DO UPDATE SET
  target_id=EXCLUDED.target_id, snapshot_round=EXCLUDED.snapshot_round,
  diff_summary=EXCLUDED.diff_summary`, taskID, targetID, nextRound, summary); err != nil {
		return empty, err
	}
	return diff, tx.Commit()
}

// GetBranchRound 读取任务最近一次分枝快照轮次与目标绑定；无记录或出错都返回
// (0,0)——它是给 planner 的非致命提示，不该让读失败打断任务流程。
func (d *DB) GetBranchRound(taskID int64) (targetID int64, round int) {
	if d == nil || taskID <= 0 {
		return 0, 0
	}
	var tid, rnd sql.NullInt64
	err := d.QueryRow(`SELECT target_id, snapshot_round FROM task_asset_branch_rounds WHERE task_id=$1`, taskID).
		Scan(&tid, &rnd)
	if err != nil || !rnd.Valid {
		return 0, 0
	}
	if tid.Valid {
		targetID = tid.Int64
	}
	return targetID, int(rnd.Int64)
}

// GetBranchDiff 读取任务终态回写时保存的资产树 diff 摘要（本轮相对上轮快照的四分类）。
// 必须在 CommitBranchRound 之后读——快照本身已被更新到本轮，现算拿不到上轮 diff。
// 无记录或出错返回 (空 diff, false)。
func (d *DB) GetBranchDiff(taskID int64) (BranchDiff, bool) {
	if d == nil || taskID <= 0 {
		return BranchDiff{}, false
	}
	var raw []byte
	if err := d.QueryRow(`SELECT diff_summary FROM task_asset_branch_rounds WHERE task_id=$1`, taskID).Scan(&raw); err != nil {
		return BranchDiff{}, false
	}
	var diff BranchDiff
	if json.Unmarshal(raw, &diff) != nil {
		return BranchDiff{}, false
	}
	return diff, true
}
