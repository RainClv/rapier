package agent

// P16-2：外部扫描器报告的确定性解析层。
//
// 缺口：nuclei_parse 只吃自家 scan_with_nuclei 产出的 jsonl；客户交付的 Nessus /
// Burp 报告只能靠模型读 XML 原文再转述，同一份报告换个模型就是另一份清单。
// 本文件沿用 P7-1 的判据——扫描器输出必须先经确定性解析变成结构化清单，
// 但坚持只读：不写图、不落 finding，外扫断言与实测证据的界限不能由模型抹掉。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// importedHit 是一条归一化后的外部扫描命中。
type importedHit struct {
	Scanner     string `json:"scanner"`
	PluginID    string `json:"plugin_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Severity    string `json:"severity"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	Evidence    string `json:"evidence"`
	Fingerprint string `json:"fingerprint"`
}

// parsedScannerImport 是一次外部报告解析的汇总。
type parsedScannerImport struct {
	Hits       []importedHit  `json:"hits"`
	Total      int            `json:"total"`
	Skipped    int            `json:"skipped"`
	Unique     int            `json:"unique"`
	Truncated  bool           `json:"truncated"`
	BySeverity map[string]int `json:"by_severity"`
}

const (
	defaultImportHitLimit = 100
	maxImportHitLimit     = 500
	maxImportXMLBytes     = 16 << 20
	maxImportEvidence     = 1200
)

// scannerFingerprint 把扫描器名纳入指纹：Nessus 与 Burp 报同一 URL 不能误合并。
func scannerFingerprint(scanner, id, host, path string) string {
	sum := sha256.Sum256([]byte(scanner + "\x00" + id + "\x00" + host + "\x00" + path))
	return hex.EncodeToString(sum[:8])
}

// normalizeImportSeverity 把各家等级压到 RAPIER 的 severity 枚举。
// Nessus 0~4 = info/low/medium/high/critical；Burp 用文字。未知一律 unknown，
// 不猜——扫描器的"High"不等于实测 impact L2。
func normalizeImportSeverity(scanner, s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	if scanner == "nessus" {
		switch v {
		case "0":
			return "info"
		case "1":
			return "low"
		case "2":
			return "medium"
		case "3":
			return "high"
		case "4":
			return "critical"
		}
	}
	switch v {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational":
		return "info"
	}
	return "unknown"
}

// readImportXML 先拒 DOCTYPE，再限长读取。encoding/xml 不展开外部实体，但允许
// 内部实体声明；攻击者可控的报告不该有机会把解析器拖进实体膨胀。
func readImportXML(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxImportXMLBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImportXMLBytes {
		return nil, fmt.Errorf("报告过大（上限 %s）", humanBytes(maxImportXMLBytes))
	}
	if bytes.Contains(bytes.ToUpper(data), []byte("<!DOCTYPE")) {
		return nil, fmt.Errorf("拒绝解析含 DOCTYPE 的报告（防实体膨胀）")
	}
	return data, nil
}

type nessusReportDoc struct {
	Reports []struct {
		Hosts []struct {
			Name       string `xml:"name,attr"`
			Properties []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:",chardata"`
			} `xml:"HostProperties>tag"`
			Items []struct {
				PluginID   string `xml:"pluginID,attr"`
				PluginName string `xml:"pluginName,attr"`
				Severity   string `xml:"severity,attr"`
				Port       string `xml:"port,attr"`
				Output     string `xml:"plugin_output"`
			} `xml:"ReportItem"`
		} `xml:"ReportHost"`
	} `xml:"Report"`
}

type burpReportDoc struct {
	Issues []struct {
		Type     string `xml:"type"`
		Severity string `xml:"severity"`
		Host     struct {
			Text string `xml:",chardata"`
			IP   string `xml:"ip,attr"`
		} `xml:"host"`
		Path   string `xml:"path"`
		Detail string `xml:"issueDetail"`
	} `xml:"issue"`
}

// parseNessusXML 解析 Nessus .nessus：ReportHost/ReportItem + HostProperties(host-ip)。
func parseNessusXML(r io.Reader, limit int) (parsedScannerImport, error) {
	res := parsedScannerImport{BySeverity: map[string]int{}}
	data, err := readImportXML(r)
	if err != nil {
		return res, err
	}
	var doc nessusReportDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return res, fmt.Errorf("Nessus XML 解析失败：%v", err)
	}
	var hits []importedHit
	for _, report := range doc.Reports {
		for _, host := range report.Hosts {
			hostName := host.Name
			for _, tag := range host.Properties {
				if tag.Name == "host-ip" || tag.Name == "hostName" {
					if v := strings.TrimSpace(tag.Value); v != "" {
						hostName = v
					}
				}
			}
			for _, item := range host.Items {
				id := strings.TrimSpace(item.PluginID)
				evidence := truncateOneLine(item.Output, maxImportEvidence)
				if id == "" && evidence == "" {
					res.Skipped++
					continue
				}
				res.Total++
				hits = append(hits, importedHit{
					Scanner:     "nessus",
					PluginID:    id,
					Name:        truncateOneLine(item.PluginName, 200),
					Severity:    normalizeImportSeverity("nessus", item.Severity),
					Host:        hostName,
					Path:        item.Port,
					Evidence:    evidence,
					Fingerprint: scannerFingerprint("nessus", id, hostName, item.Port),
				})
			}
		}
	}
	return finalizeScannerImport(res, hits, limit), nil
}

// parseBurpXML 解析 Burp Suite issue XML：type/severity/host/path/issueDetail。
func parseBurpXML(r io.Reader, limit int) (parsedScannerImport, error) {
	res := parsedScannerImport{BySeverity: map[string]int{}}
	data, err := readImportXML(r)
	if err != nil {
		return res, err
	}
	var doc burpReportDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return res, fmt.Errorf("Burp XML 解析失败：%v", err)
	}
	var hits []importedHit
	for _, issue := range doc.Issues {
		id := strings.TrimSpace(issue.Type)
		host := strings.TrimSpace(issue.Host.Text)
		if host == "" {
			host = strings.TrimSpace(issue.Host.IP)
		}
		path := strings.TrimSpace(issue.Path)
		evidence := truncateOneLine(issue.Detail, maxImportEvidence)
		if id == "" && evidence == "" {
			res.Skipped++
			continue
		}
		res.Total++
		hits = append(hits, importedHit{
			Scanner:     "burp",
			PluginID:    id,
			Name:        id,
			Severity:    normalizeImportSeverity("burp", issue.Severity),
			Host:        host,
			Path:        path,
			Evidence:    evidence,
			Fingerprint: scannerFingerprint("burp", id, host, path),
		})
	}
	return finalizeScannerImport(res, hits, limit), nil
}

// finalizeScannerImport 统一去重、计数、排序与截断（排序复用 nuclei 的 severityRank）。
func finalizeScannerImport(res parsedScannerImport, hits []importedHit, limit int) parsedScannerImport {
	if limit <= 0 {
		limit = defaultImportHitLimit
	}
	if limit > maxImportHitLimit {
		limit = maxImportHitLimit
	}
	seen := make(map[string]bool, len(hits))
	uniq := make([]importedHit, 0, len(hits))
	for _, h := range hits {
		if seen[h.Fingerprint] {
			continue
		}
		seen[h.Fingerprint] = true
		uniq = append(uniq, h)
	}
	res.Unique = len(uniq)
	for _, h := range uniq {
		res.BySeverity[h.Severity]++
	}
	sort.SliceStable(uniq, func(i, j int) bool {
		ri, rj := severityRank(uniq[i].Severity), severityRank(uniq[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if uniq[i].Host != uniq[j].Host {
			return uniq[i].Host < uniq[j].Host
		}
		return uniq[i].Path < uniq[j].Path
	})
	if len(uniq) > limit {
		uniq = uniq[:limit]
		res.Truncated = true
	}
	res.Hits = uniq
	return res
}

// importScan 工具：只读解析外部扫描报告，输出结构化清单。
// 不写图、不落 finding——外扫是扫描器断言，必须由人/模型复现后才能升格。
func (t *ToolSet) importScan() actool.CoreTool {
	return readTool("import_scan",
		"解析外部扫描器报告（Nessus / Burp XML）成结构化命中清单（severity/plugin/host/path/证据），按严重度排序并跨格式去重。只读解析：不写图、不落 finding。外扫是扫描器断言不是实测——先用 http_request/verify_control_differential 复现，或 record_fact(confidence=inferred)，确认后再 report_finding；目标入图必须走 insert_assets 闸门。",
		obj(map[string]any{
			"path":   str("报告文件路径，相对任务目录，支持通配符（如 scans/*.nessus）"),
			"format": str("报告格式：nessus | burp"),
			"limit":  intp("最多返回条数，默认 100，上限 500（超出只给计数）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Path   string `json:"path"`
				Format string `json:"format"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			format := strings.ToLower(strings.TrimSpace(req.Format))
			if format != "nessus" && format != "burp" {
				return actool.Errorf(fmt.Sprintf("format 只支持 nessus 或 burp，当前为 %q", req.Format)), nil
			}
			files, err := t.resolveScanFiles(req.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := req.Limit
			if limit <= 0 {
				limit = defaultImportHitLimit
			}
			if limit > maxImportHitLimit {
				limit = maxImportHitLimit
			}

			acc := parsedScannerImport{BySeverity: map[string]int{}}
			var hits []importedHit
			var readErrs []string
			for _, fp := range files {
				f, oerr := os.Open(fp)
				if oerr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+oerr.Error())
					continue
				}
				parse := parseNessusXML
				if format == "burp" {
					parse = parseBurpXML
				}
				one, perr := parse(f, maxImportHitLimit*4)
				f.Close()
				if perr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+perr.Error())
					continue
				}
				acc.Total += one.Total
				acc.Skipped += one.Skipped
				hits = append(hits, one.Hits...)
			}
			acc = finalizeScannerImport(acc, hits, limit)

			names := make([]string, 0, len(files))
			for _, fp := range files {
				if rel, rerr := filepath.Rel(t.taskRoot(), fp); rerr == nil {
					names = append(names, rel)
				} else {
					names = append(names, filepath.Base(fp))
				}
			}
			out := map[string]any{
				"format":      format,
				"source":      names,
				"total":       acc.Total,
				"unique":      acc.Unique,
				"skipped":     acc.Skipped,
				"truncated":   acc.Truncated,
				"by_severity": acc.BySeverity,
				"hits":        acc.Hits,
				"note":        "外扫命中只是扫描器断言，不是实测证据：先复现或记 inferred 事实，确认后再 report_finding；目标入图走 insert_assets",
			}
			if len(readErrs) > 0 {
				out["read_errors"] = readErrs
			}
			return jsonResult(out)
		})
}
