package agent

// P5-3：机械验证信号 + 证据充分度评估。
//
// 背景（蒸馏档案 P5-3）：P1-3 做了 evidence 必填 + 工件派生 verified，但没做「机械
// 验证信号」检测，也没做「证据是否真来自本次工具输出」的溯源——模型仍可在 evidence
// 里编造一段看似真实的文字而不绑定任何流量。Pojun 0.4.29/0.4.52 的解法是：evidence
// 含「机械验证信号」+ 证据与本次 run 工具输出台账比对出 0/部分/充分。
//
// 本文件的增量是**确定性、轻量、不越界**的：不改 evidence 自由文本设计，不加第二套
// 正交字段，只在 report_finding 返回里附加一个「机械验证信号」评分，给模型即时反馈
// 「你的文字证据里有没有可机械核验的信号」。强信号（状态码+响应特征、sha256、引用
// 了 http_request 返回的 body_sha256、流量绑定）→ 充分；只有文字描述 → 无信号，提示
// 去补可验证的东西。这是对现有 traffic_refs 显式绑定的**补充**（自动嗅探），不是替代。

import (
	"regexp"
	"strings"
)

// evidenceSignal 是机械验证信号的评估结果。
type evidenceSignal struct {
	Grade string   `json:"grade"` // full / partial / none
	Hits  []string `json:"hits"`  // 命中的信号类型
	Note  string   `json:"note"`
}

// 机械验证信号正则：这些特征无法被模型凭空编造后还能自洽（或至少可被独立核验）。
var evidenceSignalPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"http_status", regexp.MustCompile(`(?i)HTTP/1\.[01]\s+\d{3}|HTTP/2\s+\d{3}|\bstatus[ =:]*\d{3}\b|\b(2\d\d|3\d\d|4\d\d|5\d\d)\b`)},
	{"body_sha256", regexp.MustCompile(`(?i)body_sha256|sha256[:= ]+[0-9a-f]{64}`)},
	{"traffic_id", regexp.MustCompile(`(?i)traffic[_-]?id\s*[:=]\s*\d+|@blob sha256`)},
	{"curl_cmd", regexp.MustCompile(`(?i)curl\s+-`)},
	{"request_cmd", regexp.MustCompile(`(?i)http_request|nuclei|nmap|dirsearch|sqlmap|ffuf|gobuster|hydra`)},
	{"response_marker", regexp.MustCompile(`(?i)response|响应|回显|返回|len\s*=|content-length|body[:=]`)},
	{"error_fingerprint", regexp.MustCompile(`(?i)sql syntax|mysql|ORA-|SQLSTATE|stack trace|traceback|unclosed quotation|fatal error|exception`)},
	{"verification_result", regexp.MustCompile(`(?i)PWNED|HIT|MISS|verdict|proof|复现|证实|独立.*(重放|触发|验证)`)},
}

// assessEvidenceSignal 评估一段 evidence 的机械验证信号充分度。
// grade=full（≥3 类信号且含强信号）| partial（1-2 类）| none（纯文字，无任何机械信号）。
func assessEvidenceSignal(evidence string) evidenceSignal {
	var sig evidenceSignal
	ev := strings.TrimSpace(evidence)
	if ev == "" {
		sig.Grade = "none"
		sig.Note = "evidence 为空"
		return sig
	}
	strong := 0
	for _, p := range evidenceSignalPatterns {
		if p.re.MatchString(ev) {
			sig.Hits = append(sig.Hits, p.name)
			// http_status / body_sha256 / traffic_id 是「可独立核验」的强信号。
			if p.name == "http_status" || p.name == "body_sha256" || p.name == "traffic_id" {
				strong++
			}
		}
	}
	switch {
	case len(sig.Hits) == 0:
		sig.Grade = "none"
		sig.Note = "evidence 无可机械核验的信号（只有文字描述）。建议补充状态码+响应特征、命令原文，或绑定 traffic_refs"
	case strong >= 1 && len(sig.Hits) >= 3:
		sig.Grade = "full"
		sig.Note = "证据含可独立核验的强信号（状态码/哈希/流量），充分"
	default:
		sig.Grade = "partial"
		sig.Note = "证据含部分机械信号，建议补强：加状态码、响应正文关键行或绑定 traffic_refs"
	}
	return sig
}
