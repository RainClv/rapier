// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node

	// BranchInherit 是资产树跨任务增量继承摘要。nil 表示本任务未绑定目标/无快照，不渲染该段。
	BranchInherit *BranchInheritView
}

// BranchInheritView 是报告用的资产树继承摘要。
type BranchInheritView struct {
	SnapshotRound     int
	TargetName        string
	NewCount          int
	ChangedCount      int
	StaleCount        int
	UnchangedCount    int
	InheritedFindings int                   // UNCHANGED 枝上轮继承来的发现总数
	UnchangedBranches []BranchInheritBranch // 最多列 10 条
}

// BranchInheritBranch 是一条被继承（UNCHANGED）枝的报告视图。
type BranchInheritBranch struct {
	Label        string
	FindingCount int
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// asset-branch inheritance
	if bi := in.BranchInherit; bi != nil {
		fmt.Fprintf(&b, "## 资产树增量与继承\n\n")
		fmt.Fprintf(&b, "- **快照轮次**：v%d（目标 %s）\n", bi.SnapshotRound, nz(bi.TargetName, "—"))
		fmt.Fprintf(&b, "- **新增枝 %d · 变更枝 %d · 过期枝 %d · 继承枝 %d**\n",
			bi.NewCount, bi.ChangedCount, bi.StaleCount, bi.UnchangedCount)
		fmt.Fprintf(&b, "- **继承发现**：%d 条来自上轮结论，本轮未重复测试\n", bi.InheritedFindings)
		if len(bi.UnchangedBranches) > 0 {
			fmt.Fprintf(&b, "- 继承的树杈：\n")
			for _, br := range bi.UnchangedBranches {
				fmt.Fprintf(&b, "  - `%s`（上轮发现 %d）\n", nz(br.Label, "—"), br.FindingCount)
			}
		}
		b.WriteString("\n")
	}

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
