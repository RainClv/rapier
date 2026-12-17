package report

// 后渗透攻击链（方案 §10）：从前端实测入口起的 6 步链
// entry → foothold → privesc → credential → lateral → exfil。
// 原第 2 步 reliability（输入可靠性）无任何写入/派生路径，永远是空格，已删除。
//
// 纪律：
//   - 链首 entry 来自实测端点（exploration_anchors → endpoint 资产），不是模型猜的；
//   - 其余节点从后渗透四表按 source_intent_id 排序，每节点带工件哈希与验证等级；
//   - 只有 platform-derived 工件才标 verified；unverified 凭据显式标注「未证实」，
//     不得靠链式叙事累积成 verified（红线）；
//   - fact 派生节点必须 confidence=observed + outcome=success，只标 unverified；
//     blocked（实测死路）不算进度（红线：观察到失败 ≠ 做成）；
//   - 这是只读取证视图，不改 verification、不证明目标达成。

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// PostExStep 是链的固定六步。
type PostExStep string

const (
	PostExEntry      PostExStep = "entry"
	PostExFoothold   PostExStep = "foothold"
	PostExPrivesc    PostExStep = "privesc"
	PostExCredential PostExStep = "credential"
	PostExLateral    PostExStep = "lateral"
	PostExExfil      PostExStep = "exfil"
)

// postExSteps 是链的唯一顺序真值：构造、stepIndex 都读它，加删步骤只改这一处。
var postExSteps = []PostExStep{
	PostExEntry, PostExFoothold, PostExPrivesc,
	PostExCredential, PostExLateral, PostExExfil,
}

// PostExChainNode 对应前端 PostexChainNode DTO。
type PostExChainNode struct {
	Step         PostExStep `json:"step"`
	Label        string     `json:"label"`
	ArtifactID   int64      `json:"artifact_id"`
	SHA256       string     `json:"sha256"`
	Verification string     `json:"verification"` // verified/unverified/untestable
	IntentID     int64      `json:"intent_id"`
	Note         string     `json:"note,omitempty"`
	// FactID/Source 是探索图派生节点的溯源锚点：很多 agent 全程用 record_fact
	// 记后渗透成果、从不调 postex_* 工具，postex 四表全空。此时链改从 fact 派生，
	// 这里记下 fact id 与来源，前端展开节点能点回去看实测正文。
	FactID  int64  `json:"fact_id,omitempty"`
	Source  string `json:"source,omitempty"`  // "artifact" | "fact" | "ledger" | "asset"
	Outcome string `json:"outcome,omitempty"` // fact 派生节点的结论极性：success（点亮）| blocked（死路线索）
}

var postExStepLabels = map[PostExStep]string{
	PostExEntry: "前端实测入口", PostExFoothold: "立足点",
	PostExPrivesc: "提权", PostExCredential: "凭据", PostExLateral: "横向", PostExExfil: "外带",
}

// BuildPostExChain 生成任务的后渗透攻击链。
// 链首：从 exploration_anchors 反查 endpoint 资产（实测锚点），回退到任务下 type=endpoint 的资产。
// 其余：从 postex_footholds/credentials/sessions/loot 按 source_intent_id 排序，
// 每步取一条代表性工件（有 proof 绑定优先）。无数据的步保留占位节点（artifact_id=0, unverified）。
func BuildPostExChain(d *db.DB, taskID int64) ([]PostExChainNode, error) {
	nodes := make([]PostExChainNode, 0, len(postExSteps))
	for _, s := range postExSteps {
		nodes = append(nodes, PostExChainNode{Step: s, Label: postExStepLabels[s], Verification: "unverified"})
	}
	if d == nil || taskID <= 0 {
		return nodes, nil
	}

	// 用 stepIndex 定位，不写死下标——步骤增删时不会错位。
	fi := stepIndex

	// 链首 entry：实测锚点（exploration_anchors 指向的 endpoint 资产）。
	if entry, ok := queryPostExEntry(d, taskID); ok {
		entry.Source = "asset"
		nodes[fi(PostExEntry)] = entry
	}

	// foothold：最早登记的立足点（按 source_intent_id, id）。
	i := fi(PostExFoothold)
	if a, intent, err := queryFirstArtifactByKind(d, taskID, "foothold", "command_output"); err == nil && a != nil {
		setNode(&nodes[i], a.ID, a.OutputSHA256, intent, verifiedOfArtifact(d, a.ID))
		nodes[i].Source = "artifact"
	} else if f, err := firstFoothold(d, taskID); err == nil && f != nil {
		nodes[i].IntentID = f.SourceIntentID.Int64
		nodes[i].Note = fmt.Sprintf("立足点 %s（无绑定工件，未证实）", f.Mechanism)
		nodes[i].Source = "ledger"
	}

	// privesc：会话权限为 root/system 且带命令回显工件。
	i = fi(PostExPrivesc)
	if a, intent, err := queryFirstArtifactByKind(d, taskID, "privesc", "command_output"); err == nil && a != nil {
		setNode(&nodes[i], a.ID, a.OutputSHA256, intent, verifiedOfArtifact(d, a.ID))
		nodes[i].Source = "artifact"
	} else if s := privilegedSession(d, taskID); s != nil {
		nodes[i].IntentID = s.SourceIntentID.Int64
		nodes[i].Note = "会话声称高权限，但无平台工件证明，未证实"
		nodes[i].Source = "ledger"
	}

	// credential：只展示指纹，原文不可见；unverified 凭据显式标注。
	if a, intent, err := queryFirstArtifactByKind(d, taskID, "credential", "credential_derivation"); err == nil && a != nil {
		setNode(&nodes[fi(PostExCredential)], a.ID, a.OutputSHA256, intent, verifiedOfArtifact(d, a.ID))
		nodes[fi(PostExCredential)].Source = "artifact"
	} else if c := firstCredential(d, taskID); c != nil {
		i = fi(PostExCredential)
		nodes[i].IntentID = c.SourceIntentID.Int64
		nodes[i].Note = "凭据 " + truncFP(c.Fingerprint) + "（未证实，原文不可见）"
		nodes[i].Source = "ledger"
	}

	// lateral：子会话（parent_session_id 非空）代表一次横向落地。
	if a, intent, err := queryFirstArtifactByKind(d, taskID, "lateral", "command_output"); err == nil && a != nil {
		setNode(&nodes[fi(PostExLateral)], a.ID, a.OutputSHA256, intent, verifiedOfArtifact(d, a.ID))
		nodes[fi(PostExLateral)].Source = "artifact"
	} else if s := firstLateralSession(d, taskID); s != nil {
		i = fi(PostExLateral)
		nodes[i].IntentID = s.SourceIntentID.Int64
		nodes[i].Note = "子会话 " + s.Host + "（未证实）"
		nodes[i].Source = "ledger"
	}

	// exfil：外带回执工件。
	if l := firstLoot(d, taskID); l != nil {
		i = fi(PostExExfil)
		nodes[i].IntentID = l.SourceIntentID.Int64
		v := "unverified"
		if l.SHA256Before == l.SHA256After && l.ReceiptHash != "" {
			v = "verified"
		}
		nodes[i].Verification = v
		nodes[i].Note = "外带 " + l.Label + "：" + v
		nodes[i].Source = "ledger"
	}

	// 很多 agent 全程用 record_fact 记后渗透成果、从不调 postex_* 工具，四表全空时
	// 链会停在入口附近。从实测 fact 派生占位节点的进度，让链反映真实探测深度。
	// 只认 confidence=observed + outcome=success 的 fact（死路不算进度）；
	// fact 不是平台工件，只标 unverified；note 注明来源，前端可点开看原文。
	enrichFromFacts(d, taskID, nodes)

	return nodes, nil
}

// factPhaseToStep 把探索图 fact 的 phase 映射到攻击链步骤。一个 phase 可能对应多步
// （如 credential-access 既是凭据也支撑横向），按顺序取第一个未填充的即可。
//
// key 必须是 methodology_phases 表里的真实 phase id（见 db/schema.sql），不是自造名。
// 旧表里的 "upload"/"privilege-escalation" catalog 里根本不存在，等于死映射，已修正为
// "file-upload"/"host-privesc"。侦察/认证/Web 注入类不映射后渗透步骤——它们本身不是
// foothold 证据，硬映射会给"探测过"的 fact 冒充立足点（留空表示不该配，不是漏配）。
var factPhaseToStep = map[string][]PostExStep{
	// 拿主机立足点：命令执行类注入 + 文件上传（catalog id 是 file-upload）。
	"cmdi":        {PostExFoothold},
	"sqli":        {PostExFoothold}, // SQLi 拿到文件读写/命令执行时才算 foothold；success 已由 worker 判定
	"file-upload": {PostExFoothold},
	"postex":      {PostExFoothold},
	"persistence": {PostExFoothold},
	// 提权。
	"host-privesc":   {PostExPrivesc},
	"binary-exploit": {PostExPrivesc, PostExFoothold},
	// 凭据 → 支撑横向。
	"weak-cred":         {PostExCredential},
	"credential-access": {PostExCredential, PostExLateral},
	// 横向 → 也代表在目标机落脚。
	"lateral-movement": {PostExLateral, PostExFoothold},
	"ad-attack":        {PostExLateral, PostExCredential},
	// 外带。
	"exfil": {PostExExfil},
	// 侦察/Web 注入/认证绕过类：明确留空，健康检查能区分"不该配"与"漏配"。
	"fingerprint": {}, "subdomain": {}, "subdomain-takeover": {}, "port-scan": {},
	"path-brute": {}, "param-discovery": {}, "source-leak": {}, "auth-bypass": {},
	"session-abuse": {}, "idor": {}, "authz-misconfig": {}, "api-abuse": {}, "cors": {},
	"xss": {}, "hpp": {}, "nosql": {}, "ssti": {}, "graphql": {}, "xxe": {},
	"deserialization": {}, "crlf": {}, "path-traversal": {}, "open-redirect": {},
	"ssrf": {}, "websocket": {}, "logic-flaw": {}, "request-smuggling": {},
	"cache-deception": {}, "prototype-pollution": {}, "cloud-container": {},
	"mobile-app": {}, "llm-app": {}, "reverse-analysis": {}, "crypto-attack": {},
	"forensics-stego": {},
}

// enrichFromFacts 用实测 fact 填补仍是占位的链节点（artifact_id=0 且 fact_id=0）。
// 两道闸门：confidence=observed（直接看到，非推断）+ outcome=success（确实做成，非死路）。
// 否定结论用 observed+blocked 标注——观察到"失败"是事实，但不算阶段进度。
// 排序 success 优先 + id 升序，避免更新的失败结论挤掉更早的成功结论。
func enrichFromFacts(d *db.DB, taskID int64, nodes []PostExChainNode) {
	if d == nil || taskID <= 0 {
		return
	}
	// 必须用任务真实的 exploration_id，不能拿 taskID 当探索图 id——
	// 两者是不同序列（老图 id 1/2/3/4 与任务 id 并非一一对应）。重跑同站点时
	// 新任务有自己的探索图，用 taskID 查会把别的任务的 fact 当成进度派生出来。
	var explorationID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil || explorationID <= 0 {
		return
	}
	// outcome=success 排在最前、同级按 id 升序：成功结论不会被更新的失败结论挤掉。
	// 老 fact 没有 outcome 字段 → COALESCE 成 unverified → 不点亮（安全侧：宁可空格不要假进度）。
	rows, err := d.Query(`SELECT id, payload::json->>'phase', payload::json->>'confidence',
  COALESCE(payload::json->>'outcome','unverified'), payload::json->>'summary'
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='confirmed'
ORDER BY CASE payload::json->>'outcome' WHEN 'success' THEN 0 ELSE 1 END, id ASC`, explorationID)
	if err != nil {
		return
	}
	defer rows.Close()
	used := map[PostExStep]bool{}
	for rows.Next() {
		var id int64
		var phase, confidence, outcome, summary sql.NullString
		if err := rows.Scan(&id, &phase, &confidence, &outcome, &summary); err != nil {
			continue
		}
		if !confidence.Valid || confidence.String != "observed" {
			continue // inferred 线索不算进度
		}
		if outcome.String != "success" {
			continue // blocked/unverified：观察到的是死路或未定，不点亮阶段
		}
		steps := factPhaseToStep[phase.String]
		for _, st := range steps {
			idx := stepIndex(st)
			if idx < 0 || used[st] || nodes[idx].ArtifactID != 0 || nodes[idx].FactID != 0 || nodes[idx].Source == "asset" {
				continue
			}
			nodes[idx].FactID = id
			nodes[idx].Source = "fact"
			nodes[idx].Verification = "unverified" // fact 不是平台工件，不冒充 verified
			nodes[idx].Outcome = "success"         // 实测做成：点亮阶段（但仍非工件背书）
			s := summary.String
			if len(s) > 120 {
				s = s[:120] + "…"
			}
			nodes[idx].Note = "实测 fact #" + fmt.Sprint(id) + "（" + phase.String + "）：" + s
			used[st] = true
			break
		}
	}
}

func stepIndex(s PostExStep) int {
	for i, x := range postExSteps {
		if x == s {
			return i
		}
	}
	return -1
}

func setNode(n *PostExChainNode, artifactID int64, sha string, intentID int64, v string) {
	n.ArtifactID = artifactID
	n.SHA256 = sha
	n.IntentID = intentID
	n.Verification = v
}

// verifiedOfArtifact：只有 finding_postex_bindings 里 role=proof/verification 且会话有效才 verified。
func verifiedOfArtifact(d *db.DB, artifactID int64) string {
	var valid int
	err := d.QueryRow(`
SELECT CASE WHEN EXISTS (
  SELECT 1 FROM finding_postex_bindings b
  JOIN postex_artifacts a ON a.id=b.artifact_id
  LEFT JOIN postex_sessions s ON s.id=a.session_id
  WHERE b.artifact_id=$1 AND b.role IN ('proof','verification')
    AND (s.id IS NULL OR (s.state NOT IN ('revoked','expired') AND (s.expires_at IS NULL OR s.expires_at >= now())))
) THEN 1 ELSE 0 END`, artifactID).Scan(&valid)
	if err != nil || valid == 0 {
		return "unverified"
	}
	return "verified"
}

// queryFirstArtifactByKind 找一条代表工件，按两层口径匹配：
//  1. provenance->>'phase' == phase（postex_cmd_record 的 phase 参数写入，攻击链的权威判据）；
//  2. kind == kind（旧工具没写 phase 时的兜底，例如 credential_derivation）。
//
// 旧实现只按 kind 匹配，但调用方传的是 foothold/privesc/lateral 这些**阶段名**，
// 而 artifact 的 kind 实际是 command_output / credential_derivation —— 永远匹配不到，
// 于是即使 agent 已经登记了立足点/提权/横向的回显工件，攻击链这几步也一直停在占位节点。
// 现在 phase 由工具落进 provenance，链上进度能跟着真实证据走。
func queryFirstArtifactByKind(d *db.DB, taskID int64, phase, kind string) (*db.PostexArtifact, int64, error) {
	var a db.PostexArtifact
	var intent sql.NullInt64
	err := d.QueryRow(`
SELECT a.id, a.task_id, a.session_id, a.kind, a.command_sha256, a.output_sha256, a.body_file, a.provenance, a.created_at,
       COALESCE((a.provenance->>'intent')::bigint, 0)
FROM postex_artifacts a
WHERE a.task_id=$1 AND (a.provenance->>'phase' = $2 OR a.kind = $3)
ORDER BY (a.provenance->>'phase' = $2) DESC, a.id LIMIT 1`, taskID, phase, kind).Scan(
		&a.ID, &a.TaskID, &a.SessionID, &a.Kind, &a.CommandSHA256, &a.OutputSHA256, &a.BodyFile, &a.Provenance, &a.CreatedAt, &intent)
	if err != nil {
		return nil, 0, err
	}
	return &a, intent.Int64, nil
}

// queryPostExEntry 找链首实测入口：任务关联的 endpoint 资产（assets.task_ids 数组）。
// 资产是跨任务真值库，method/url 来自记录代理实测（不是模型猜的）。
func queryPostExEntry(d *db.DB, taskID int64) (PostExChainNode, bool) {
	var method, url sql.NullString
	err := d.QueryRow(`
SELECT a.method, a.url FROM assets a
WHERE a.type='endpoint' AND $1 = ANY(a.task_ids)
ORDER BY a.id LIMIT 1`, taskID).Scan(&method, &url)
	if err != nil {
		return PostExChainNode{}, false
	}
	n := PostExChainNode{Step: PostExEntry, Label: postExStepLabels[PostExEntry], Verification: "verified"}
	parts := make([]string, 0, 2)
	if method.Valid && method.String != "" {
		parts = append(parts, strings.ToUpper(method.String))
	}
	if url.Valid && url.String != "" {
		parts = append(parts, url.String)
	}
	n.Note = strings.Join(parts, " ")
	return n, true
}

func firstFoothold(d *db.DB, taskID int64) (*db.PostexFoothold, error) {
	var f db.PostexFoothold
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, session_id, mechanism, target_host, location, expires_at, cleanup_state, cleanup_ref, revoked_at, created_at
FROM postex_footholds WHERE task_id=$1 ORDER BY source_intent_id NULLS LAST, id LIMIT 1`, taskID,
	).Scan(&f.ID, &f.TaskID, &f.SourceIntentID, &f.SessionID, &f.Mechanism, &f.TargetHost, &f.Location,
		&f.ExpiresAt, &f.CleanupState, &f.CleanupRef, &f.RevokedAt, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func privilegedSession(d *db.DB, taskID int64) *db.PostexSession {
	var s db.PostexSession
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state, last_checkin, expires_at, revoked_at, created_at, updated_at
FROM postex_sessions WHERE task_id=$1 AND privilege IN ('root','system') ORDER BY id LIMIT 1`, taskID,
	).Scan(&s.ID, &s.TaskID, &s.SourceIntentID, &s.Host, &s.AssetID, &s.ParentSessionID, &s.UserName,
		&s.Privilege, &s.C2Ref, &s.State, &s.LastCheckin, &s.ExpiresAt, &s.RevokedAt, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil
	}
	return &s
}

func firstCredential(d *db.DB, taskID int64) *db.PostexCredential {
	var c db.PostexCredential
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, session_id, kind, scope, ref, fingerprint, used_for_lateral, revoked_at, created_at
FROM postex_credentials WHERE task_id=$1 ORDER BY id LIMIT 1`, taskID,
	).Scan(&c.ID, &c.TaskID, &c.SourceIntentID, &c.SessionID, &c.Kind, &c.Scope, &c.Ref,
		&c.Fingerprint, &c.UsedForLateral, &c.RevokedAt, &c.CreatedAt)
	if err != nil {
		return nil
	}
	return &c
}

func firstLateralSession(d *db.DB, taskID int64) *db.PostexSession {
	var s db.PostexSession
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, host, asset_id, parent_session_id, user_name, privilege, c2_ref, state, last_checkin, expires_at, revoked_at, created_at, updated_at
FROM postex_sessions WHERE task_id=$1 AND parent_session_id IS NOT NULL ORDER BY id LIMIT 1`, taskID,
	).Scan(&s.ID, &s.TaskID, &s.SourceIntentID, &s.Host, &s.AssetID, &s.ParentSessionID, &s.UserName,
		&s.Privilege, &s.C2Ref, &s.State, &s.LastCheckin, &s.ExpiresAt, &s.RevokedAt, &s.CreatedAt, &s.UpdatedAt)
	if err != nil {
		return nil
	}
	return &s
}

func firstLoot(d *db.DB, taskID int64) *db.PostexLoot {
	var l db.PostexLoot
	err := d.QueryRow(`
SELECT id, task_id, source_intent_id, session_id, kind, label, size_bytes, sha256_before, sha256_after, channel, receipt_hash, redacted_preview, created_at
FROM postex_loot WHERE task_id=$1 ORDER BY id LIMIT 1`, taskID,
	).Scan(&l.ID, &l.TaskID, &l.SourceIntentID, &l.SessionID, &l.Kind, &l.Label, &l.SizeBytes,
		&l.SHA256Before, &l.SHA256After, &l.Channel, &l.ReceiptHash, &l.RedactedPreview, &l.CreatedAt)
	if err != nil {
		return nil
	}
	return &l
}

func truncFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
