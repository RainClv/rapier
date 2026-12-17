package report

// V2.3.0：报告确定性快照管线。
//
// 破阵子的做法值得借鉴的一点不是模板长什么样，而是「先校验证据齐备 → 冻结
// 快照 → 确定性渲染 → 自检」这条链。RAPIER 已有 BuildMatrixReport 的确定性
// 渲染和 LintFindingReport 的自检，缺的是把二者串起来的那一层：以前每次预览
// 都重新读库、重新拼输入，模型报告与模板报告之间没有可核验的绑定关系。
//
// 本文件只做纯函数：读什么由调用方决定（server 的 GetFinding/GetFindingTraffic），
// 这里不查库、不调 LLM、不写文件。哈希绑定的是 finding 关键字段 + 全部已绑定
// 流量的快照 ID，快照一旦变化哈希即变，报告正文首行会带出这个指纹。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// ReportSnapshot 是一次报告产出的冻结输入。把它整体缓存/传参，可保证
// check → prepare → render 三步看到的是同一份证据。
type ReportSnapshot struct {
	FindingID         int64
	Template          TemplateID
	EvidenceVersion   int64
	EvidenceHash      string
	Narrative         string // 当前版本已落库的报告正文；非空且可复用时直接沿用
	NarrativeReusable bool
	Input             TemplateInput
	Issues            []string // 证据齐备性检查的非阻断提示
}

type snapshotEvidence struct {
	FindingID       int64             `json:"finding_id"`
	Name            string            `json:"name"`
	VulnClass       string            `json:"vuln_class"`
	Severity        string            `json:"severity"`
	Verification    string            `json:"verification"`
	EvidenceVersion int64             `json:"evidence_version"`
	Bindings        []snapshotBinding `json:"bindings"`
}

type snapshotBinding struct {
	SnapshotID string `json:"snapshot_id"`
	Role       string `json:"role"`
	Note       string `json:"note"`
}

// EvidenceHash 返回 finding + 证据绑定集合的稳定指纹。绑定按 snapshot_id
// 排序，避免数据库返回顺序变化导致同一份证据算出不同哈希。
func EvidenceHash(f *db.DBFinding, traffic *db.FindingTraffic) string {
	if f == nil {
		return ""
	}
	e := snapshotEvidence{
		FindingID:       f.ID,
		Name:            f.Name,
		VulnClass:       f.VulnClass,
		Severity:        f.Severity,
		Verification:    f.Verification,
		EvidenceVersion: f.EvidenceVersion,
	}
	if traffic != nil {
		for _, b := range traffic.Bindings {
			e.Bindings = append(e.Bindings, snapshotBinding{
				SnapshotID: b.SnapshotID, Role: b.Role, Note: b.Note,
			})
		}
	}
	sort.Slice(e.Bindings, func(i, j int) bool {
		return e.Bindings[i].SnapshotID < e.Bindings[j].SnapshotID
	})
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CheckReportEvidence 返回证据齐备性提示。它不阻断预览（用户要看「为什么
// 还没准备好」），但会原样回给模型并进入报告首行之外的响应字段。
func CheckReportEvidence(f *db.DBFinding, traffic *db.FindingTraffic) []string {
	if f == nil {
		return []string{"漏洞不存在"}
	}
	var issues []string
	if n := len([]rune(strings.TrimSpace(f.Evidence))); n < 16 {
		issues = append(issues, "证据描述不足（少于 16 字），结论尚未达到报告门槛")
	}
	if traffic == nil || len(traffic.Bindings) == 0 {
		issues = append(issues, "尚无绑定流量，报告只能呈现文字自述")
	}
	if f.ReportSource != "" && f.Report != "" && f.ReportEvidenceVersion != f.EvidenceVersion {
		issues = append(issues, fmt.Sprintf("已落库报告基于证据版本 %d，当前为 %d，需要重新渲染",
			f.ReportEvidenceVersion, f.EvidenceVersion))
	}
	if db.ValidFindingVerification(f.Verification) && f.Verification == db.FindingVerifyUnverified {
		issues = append(issues, "漏洞仍为 unverified，交付时应保持 warning 口径")
	}
	return issues
}

// TemplateInputFromFinding 把冻结的两个来源压成 TemplateInput。与 server 侧
// 旧版 matrixInputFromFinding 行为一致（资产只用 id 标注，不额外查 assets），
// 但放在 report 包里，让 HTTP 预览和 agent 工具共用同一份取数口径。
func TemplateInputFromFinding(f *db.DBFinding, traffic *db.FindingTraffic, steps []TemplateStep, now time.Time) TemplateInput {
	if f == nil {
		return TemplateInput{GeneratedAt: now}
	}
	in := TemplateInput{
		Name:             f.Name,
		VulnClass:        f.VulnClass,
		Severity:         f.Severity,
		Summary:          f.Summary,
		Evidence:         f.Evidence,
		Impact:           f.Impact,
		Remediation:      f.Remediation,
		CVSSVector:       f.CVSSVector,
		Verification:     f.Verification,
		VerificationNote: f.VerificationNote,
		SourceRefs:       f.SourceRefs,
		EvidenceVersion:  f.EvidenceVersion,
		GeneratedAt:      now,
	}
	for _, id := range f.AssetIDs {
		in.Assets = append(in.Assets, fmt.Sprintf("资产 #%d", id))
	}
	in.Steps = steps
	if traffic != nil {
		for _, b := range traffic.Bindings {
			in.Traffic = append(in.Traffic, TemplateTraffic{
				Method:          b.Snapshot.Method,
				URL:             b.Snapshot.URL,
				Status:          b.Snapshot.Status,
				Role:            b.Role,
				Note:            b.Note,
				SourceTrafficID: b.Snapshot.SourceTrafficID,
			})
		}
	}
	return in
}

// PrepareReportSnapshot 冻结一次报告产出所需的全部输入。narrative 只有在
// 「已落库正文 + 证据版本一致」时才复用，版本变了就走确定性模板重渲染。
func PrepareReportSnapshot(f *db.DBFinding, traffic *db.FindingTraffic, steps []TemplateStep, tmpl string, now time.Time) (*ReportSnapshot, error) {
	spec, ok := ResolveTemplate(tmpl)
	if !ok {
		return nil, fmt.Errorf("未知报告模板 %q（可选：delivery / ticket / brief）", tmpl)
	}
	s := &ReportSnapshot{
		FindingID:       findingIDOrZero(f),
		Template:        spec.ID,
		EvidenceVersion: f.EvidenceVersion,
		EvidenceHash:    EvidenceHash(f, traffic),
		Input:           TemplateInputFromFinding(f, traffic, steps, now),
		Issues:          CheckReportEvidence(f, traffic),
	}
	if f.Report != "" && f.ReportEvidenceVersion == f.EvidenceVersion {
		s.Narrative = f.Report
		s.NarrativeReusable = true
	}
	return s, nil
}

// RenderReport 按快照出正文。可复用 narrative 时原样沿用（只加指纹声明），
// 否则走确定性模板。两种方式都会带出证据指纹，读者可据此核对报告与证据。
func RenderReport(s *ReportSnapshot) (string, []ATTACKTechnique, error) {
	if s == nil {
		return "", nil, fmt.Errorf("报告快照为空")
	}
	var md string
	var techs []ATTACKTechnique
	if s.NarrativeReusable && strings.TrimSpace(s.Narrative) != "" {
		md = s.Narrative
	} else {
		var err error
		md, techs, err = BuildMatrixReport(s.Input, s.Template)
		if err != nil {
			return "", nil, err
		}
	}
	head := fmt.Sprintf("> 证据快照指纹 `%s`，证据版本 %d；本报告正文与该指纹绑定。",
		s.EvidenceHash, s.EvidenceVersion)
	return head + "\n\n" + md, techs, nil
}

func findingIDOrZero(f *db.DBFinding) int64 {
	if f == nil {
		return 0
	}
	return f.ID
}
