package report

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// SARIF 2.1.0 导出。SARIF 在本平台只是「出口」——finding 的真值源仍是
// findings 表 + 证据工件，绝不做反向导入（见 优化路线图「明确不做」）。

// SARIFOptions 是渲染所需的外部上下文：资产表（解析 URL/接口位置）与导出时间。
type SARIFOptions struct {
	Assets      map[int64]*db.Asset
	GeneratedAt time.Time
}

type sarifDocument struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID         string         `json:"id"`
	Name       string         `json:"name,omitempty"`
	ShortDesc  *sarifText     `json:"shortDescription,omitempty"`
	HelpURI    string         `json:"helpUri,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

// FindingsSARIF renders findings as a SARIF 2.1.0 document.
//
// 口径纪律：
//   - ruleId = 漏洞类（VulnClass），同一类在 driver.rules 里只登记一次；
//   - message = 标题 + 影响（Impact 可选），不含证据原文；
//   - locations = 绑定资产的 URL（或 domain/ip 兜底）；
//   - properties 带 RAPIER 扩展：verification 三态、绑定流量 ID、复测结论、
//     task id、severity、status；verification != verified 的结果 level 降级为
//     warning，且 properties.verification 明写 unverified，避免被当成已确认漏洞。
func FindingsSARIF(fs []*db.DBFinding, opts SARIFOptions) ([]byte, error) {
	ordered := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(ordered)

	rules := make([]sarifRule, 0, len(ordered))
	ruleSeen := map[string]bool{}
	results := make([]sarifResult, 0, len(ordered))
	assets := opts.Assets
	if assets == nil {
		assets = map[int64]*db.Asset{}
	}

	for _, f := range ordered {
		if f == nil {
			continue
		}
		ruleID := sarifRuleID(f)
		if !ruleSeen[ruleID] {
			ruleSeen[ruleID] = true
			rule := sarifRule{
				ID:        ruleID,
				Name:      ruleID,
				ShortDesc: &sarifText{Text: ruleID},
			}
			if f.VulnClass != "" {
				rule.Properties = map[string]any{"rapier/vulnClass": f.VulnClass}
			}
			rules = append(rules, rule)
		}

		verification := nz(f.Verification, "unverified")
		level := "warning" // 未确认一律降级，绝不把自述渲染成已确认
		if verification == "verified" {
			level = "error"
		}
		message := findingTitle(f)
		if strings.TrimSpace(f.Impact) != "" {
			message += " — " + strings.TrimSpace(f.Impact)
		}

		props := map[string]any{
			"rapier/finding_id":   strconv.FormatInt(f.ID, 10),
			"rapier/verification": verification,
			"rapier/severity":     nz(f.Severity, "info"),
			"rapier/status":       nz(f.Status, "pending"),
		}
		if f.VerificationNote != "" {
			props["rapier/verification_note"] = f.VerificationNote // retest:reproduced / proof_traffic
		}
		if f.TaskID != nil {
			props["rapier/task_id"] = strconv.FormatInt(*f.TaskID, 10)
		}
		if f.CVSSVector != "" {
			props["rapier/cvss_vector"] = f.CVSSVector
		}
		// 绑定流量 ID：evidence 可核验的锚点，给下游平台回溯。
		trafficIDs := make([]string, 0, len(f.TrafficBindings))
		for _, b := range f.TrafficBindings {
			if id := strings.TrimSpace(b.Snapshot.SourceTrafficID); id != "" {
				trafficIDs = append(trafficIDs, id)
			} else if id := strings.TrimSpace(b.Snapshot.ID); id != "" {
				trafficIDs = append(trafficIDs, id)
			}
		}
		if len(trafficIDs) > 0 {
			props["rapier/traffic_ids"] = trafficIDs
		}
		// 白盒源码工件：只作定位锚点输出，不参与 level/verification 派生。
		if len(f.SourceRefs) > 0 {
			refs := make([]map[string]any, 0, len(f.SourceRefs))
			for _, r := range f.SourceRefs {
				refs = append(refs, map[string]any{
					"file": r.File, "line": r.Line, "fingerprint": r.Fingerprint,
					"rule_id": r.RuleID, "cwe": r.CWE,
				})
			}
			props["rapier/source_refs"] = refs
		}

		result := sarifResult{
			RuleID:     ruleID,
			Level:      level,
			Message:    sarifText{Text: message},
			Properties: props,
		}
		for _, aid := range f.AssetIDs {
			if a := assets[aid]; a != nil {
				if uri := sarifAssetURI(a); uri != "" {
					result.Locations = append(result.Locations, sarifLocation{
						PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: uri}},
					})
				}
			}
		}
		results = append(results, result)
	}

	generated := opts.GeneratedAt
	if generated.IsZero() {
		generated = time.Now()
	}
	doc := sarifDocument{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "RAPIER",
				Version:        "SARIF-2.1.0",
				InformationURI: "https://github.com/RainClv/rapier",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func sarifRuleID(f *db.DBFinding) string {
	if v := strings.TrimSpace(f.VulnClass); v != "" {
		return strings.ToUpper(strings.NewReplacer(" ", "-", "/", "-").Replace(v))
	}
	return "RAPIER-UNCATEGORIZED"
}

func sarifAssetURI(a *db.Asset) string {
	for _, v := range []string{a.URL, a.Domain, a.IP, a.RootDomain} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}
