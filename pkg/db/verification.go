package db

import (
	"database/sql"
	"strings"
)

// 漏洞的机器可核验等级（findings.verification）。与人工处置态 findings.status
// 是两个正交维度：status 回答「修了没/是不是误报」，verification 回答「这件事本身
// 有没有可复现的工件撑着」。
//
// 只有三档，且【只能由工件派生】：
//   - 上报时一律 unverified，模型的自述（哪怕写「已确认」）都只是文字；
//   - 只有绑定 role=proof/verification 的真实流量快照（平台采集的请求/响应），
//     或独立复测 agent 给出 reproduced/fixed 结论，才升到 verified；
//   - untestable 由独立复核的 inconclusive 裁决派生：复核**真的试过了**，但被
//     环境/凭据/网络位置/时序挡住，无法判定。它不是第四种「自述」，而是把
//     「测不了」这个客观阻塞从「还没人试过」里拆出来。
//
// 为什么区分 untestable 与 unverified：两者对规划者的含义完全相反。unverified
// 表示「还缺一次独立复核」，planner 应当派复核意图；untestable 表示「已经复核过
// 且被阻塞」，再派一次复核只会得到同一个结论——不区分就会形成
// 「派复核 → inconclusive → 仍是 unverified → 再派复核」的 token 空转。
// 阻塞条件（拿到凭据、换到内网位置、目标恢复可达）解除后，重新派复核即可。
//
// 为什么不设 refuted（已证伪）档：手头的机制里没有任何东西能可靠地证伪一个漏洞。
// 复测没能复现的结论是 inconclusive——「这次没打出来」既可能是环境/凭据/时序问题，
// 也可能是漏洞真不存在，把它写成已证伪等于用噪声抹掉真漏洞。人工判误报走
// status=false_positive，那是人的裁决，不该混进机器等级里。untestable 不违反这条：
// 它明确记录「未能判定」，既不背书也不否定这个漏洞。
const (
	FindingVerifyUnverified = "unverified" // 仅文字自述
	FindingVerifyVerified   = "verified"   // 有可复现工件
	FindingVerifyUntestable = "untestable" // 独立复核试过但被阻塞，无法判定
)

// proofRoles 是能支撑「已复现」的绑定角色。baseline/supporting 只是旁证
// （前者是对照组，后者是辅助材料），不能单独把结论升级。
var proofRoles = []string{"proof", "verification"}

// ValidFindingVerification reports whether s is a known verification grade.
func ValidFindingVerification(s string) bool {
	return s == FindingVerifyUnverified || s == FindingVerifyVerified || s == FindingVerifyUntestable
}

// RecomputeFindingVerificationTx re-derives a finding's grade from the artifacts
// that currently exist, then stamps when it was last checked.
//
// It is called from bumpEvidenceVersionTx, i.e. on every traffic-binding
// mutation (attach, role edit, detach) — that's the only thing that can change
// the answer, and routing it through the one bump point means the grade can
// never drift from the bindings it summarizes.
//
// Downgrade matters as much as upgrade: unbinding the only proof traffic must
// drop the finding back to unverified, otherwise a deleted/edited binding keeps
// vouching for a claim it no longer supports.
func RecomputeFindingVerificationTx(tx *sql.Tx, findingID int64) error {
	// 后渗透工件是第二条独立升格路径（P3）：role=proof/verification 的绑定，
	// 且工件所属会话仍有效（未 revoked/expired、未过期）才算数。会话过期/撤销的
	// 工件不得为历史动作背书——窗口关闭后工件仍在库里，但不再支撑 verified。
	// 无 session 的工件（channel/evasion 这类旁证）不参与升格：无法判定时效。
	//
	// 两条路径互不依赖：traffic 解绑但 postex 绑定仍有效 → 保持 verified 并切 note，
	// 反之亦然；两条都解绑 → 按 verification_note 的来源降回 unverified。
	_, err := tx.Exec(`
UPDATE findings SET verification = CASE
    WHEN EXISTS (SELECT 1 FROM finding_traffic_bindings b
                  WHERE b.finding_id = findings.id
                    AND b.role = ANY($2::text[]))
         THEN 'verified'
    WHEN EXISTS (SELECT 1 FROM finding_postex_bindings b
                  JOIN postex_artifacts a ON a.id = b.artifact_id
                  JOIN postex_sessions s ON s.id = a.session_id
                  WHERE b.finding_id = findings.id
                    AND b.role = ANY($2::text[])
                    AND s.state NOT IN ('revoked','expired')
                    AND (s.expires_at IS NULL OR s.expires_at >= now()))
         THEN 'verified'
    WHEN verification = 'verified' AND verification_note LIKE 'proof_traffic%'
         THEN 'unverified'   -- 唯一的证明工件被解绑/改角色：等级随之撤销
    WHEN verification = 'verified' AND verification_note LIKE 'postex%'
         THEN 'unverified'   -- 后渗透工件解绑或会话失效：同样降级
    ELSE verification END,
  verification_note = CASE
    WHEN EXISTS (SELECT 1 FROM finding_traffic_bindings b
                  WHERE b.finding_id = findings.id
                    AND b.role = ANY($2::text[]))
         THEN 'proof_traffic'
    WHEN EXISTS (SELECT 1 FROM finding_postex_bindings b
                  JOIN postex_artifacts a ON a.id = b.artifact_id
                  JOIN postex_sessions s ON s.id = a.session_id
                  WHERE b.finding_id = findings.id
                    AND b.role = ANY($2::text[])
                    AND s.state NOT IN ('revoked','expired')
                    AND (s.expires_at IS NULL OR s.expires_at >= now()))
         THEN 'postex_artifact'
    WHEN verification = 'verified' AND verification_note LIKE 'proof_traffic%'
         THEN ''
    WHEN verification = 'verified' AND verification_note LIKE 'postex%'
         THEN ''
    ELSE verification_note END
WHERE id = $1`, findingID, pqTextArray(proofRoles))
	return err
}

// MarkFindingVerifiedByRetestTx promotes a finding once an independent retest has
// sealed a positive verdict. reproduced = 现在还能打出来；fixed = 修之前是能打出来
// 的. Both prove the vulnerability was real; inconclusive proves nothing and is
// ignored on purpose.
func MarkFindingVerifiedByRetestTx(tx *sql.Tx, findingID int64, verdict string) error {
	if verdict != "reproduced" && verdict != "fixed" {
		return nil
	}
	_, err := tx.Exec(`UPDATE findings
SET verification='verified', verification_note=$2
WHERE id=$1 AND verification <> 'verified'`, findingID, "retest:"+verdict)
	return err
}

// MarkFindingUntestableTx records that a verification attempt actually happened
// and was blocked (unreachable target / missing credential / wrong network
// position / WAF). It is the artifact-derived counterpart of unverified: both
// mean "no reproducible proof", but only untestable means "someone tried".
//
// Never downgrades a verified finding: having reproduced it once outweighs a
// later attempt that could not run. The reverse direction is allowed — a
// successful review or retest overwrites untestable with verified, because the
// blocking condition is exactly what a new artifact disproves.
func MarkFindingUntestableTx(tx *sql.Tx, findingID int64, note string) error {
	if note == "" {
		note = "review:" + ReviewInconclusive
	}
	_, err := tx.Exec(`UPDATE findings
SET verification='untestable', verification_note=$2
WHERE id=$1 AND verification <> 'verified'`, findingID, note)
	return err
}

// pqTextArray renders a small string slice as a PostgreSQL array literal. The
// project already talks to pgx through database/sql, and roles are internal
// constants (no user input), so no escaping concerns apply here.
func pqTextArray(vals []string) string {
	return "{" + strings.Join(vals, ",") + "}"
}
