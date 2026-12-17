package report

import "strings"

// DocxLang is the report locale. Supports Simplified Chinese, Traditional
// Chinese and English; unknown values fall back to zh-CN.
type DocxLang string

const (
	DocxLangZHCN DocxLang = "zh-CN"
	DocxLangZHTW DocxLang = "zh-TW"
	DocxLangENUS DocxLang = "en-US"
)

// NormalizeDocxLang maps a raw ?lang= value onto a supported locale.
func NormalizeDocxLang(raw string) DocxLang {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "zh-tw", "zh-hk", "zh_hk", "zh-hant", "hant":
		return DocxLangZHTW
	case "en", "en-us", "en-usa", "english":
		return DocxLangENUS
	default:
		return DocxLangZHCN
	}
}

// DocxStrings is the localized label set used by the docx renderer. The layout
// follows the Butian-style single-vulnerability report: title, basic-info table,
// proof-of-concept steps (each raw request plus its screenshot), then remediation.
type DocxStrings struct {
	ReportTitle      string // docx 元数据标题（core props）
	Figure           string // fmt with the running figure number
	FigureNote       string // caption prefix
	FigureNoteManual string // caption prefix for operator-supplied step screenshots
	SectionBasic     string // 一、基础信息
	SectionProof     string // 二、漏洞证明
	SectionFix       string // 三、修复方案
	FoundAt          string // 发现时间：
	VulnName         string // 漏洞名称
	VulnType         string // 漏洞类型
	VulnLevel        string // 漏洞级别
	VulnURL          string // 漏洞地址
	HarmBrief        string // 漏洞危害简述
	Remediation      string // 修复方案
	RequestPacket    string // 请求包：
	NoPacket         string // 本步无请求包。
	NoFindings       string
	SeverityLabels   map[string]string
}

var docxStrings = map[DocxLang]DocxStrings{
	DocxLangZHCN: {
		ReportTitle: "漏洞报告", Figure: "图 %d", FigureNote: "报文截图", FigureNoteManual: "步骤截图（人工补充）",
		SectionBasic: "一、基础信息", SectionProof: "二、漏洞证明", SectionFix: "三、修复方案",
		FoundAt: "发现时间：", VulnName: "漏洞名称", VulnType: "漏洞类型", VulnLevel: "漏洞级别",
		VulnURL: "漏洞地址", HarmBrief: "漏洞危害简述", Remediation: "修复方案",
		RequestPacket: "请求包：", NoPacket: "本步无请求包。", NoFindings: "本次未确认漏洞。",
		SeverityLabels: map[string]string{
			"critical": "严重", "high": "高危", "medium": "中危",
			"low": "低危", "info": "信息", "": "未知",
		},
	},
	DocxLangZHTW: {
		ReportTitle: "漏洞報告", Figure: "圖 %d", FigureNote: "封包截圖", FigureNoteManual: "步驟截圖（人工補充）",
		SectionBasic: "一、基礎資訊", SectionProof: "二、漏洞證明", SectionFix: "三、修復方案",
		FoundAt: "發現時間：", VulnName: "漏洞名稱", VulnType: "漏洞類型", VulnLevel: "漏洞級別",
		VulnURL: "漏洞地址", HarmBrief: "漏洞危害簡述", Remediation: "修復方案",
		RequestPacket: "請求包：", NoPacket: "本步無請求包。", NoFindings: "本次未確認漏洞。",
		SeverityLabels: map[string]string{
			"critical": "嚴重", "high": "高危", "medium": "中危",
			"low": "低危", "info": "資訊", "": "未知",
		},
	},
	DocxLangENUS: {
		ReportTitle: "Vulnerability Report", Figure: "Figure %d", FigureNote: "Packet screenshot", FigureNoteManual: "Step screenshot (operator-supplied)",
		SectionBasic: "1. Basic Information", SectionProof: "2. Proof of Concept", SectionFix: "3. Remediation",
		FoundAt: "Found: ", VulnName: "Vulnerability", VulnType: "Vulnerability Type", VulnLevel: "Severity",
		VulnURL: "Affected URL", HarmBrief: "Vulnerability Summary", Remediation: "Remediation",
		RequestPacket: "Request packet:", NoPacket: "No request packet for this step.", NoFindings: "No vulnerabilities were confirmed.",
		SeverityLabels: map[string]string{
			"critical": "Critical", "high": "High", "medium": "Medium",
			"low": "Low", "info": "Informational", "": "Unknown",
		},
	},
}

// StringsFor returns the label set for a locale (never nil).
func StringsFor(lang DocxLang) DocxStrings {
	if s, ok := docxStrings[lang]; ok {
		return s
	}
	return docxStrings[DocxLangZHCN]
}

// SeverityLabel renders a raw severity token in the report locale.
func (s DocxStrings) SeverityLabel(raw string) string {
	if v, ok := s.SeverityLabels[strings.ToLower(strings.TrimSpace(raw))]; ok {
		return v
	}
	return s.SeverityLabels[""]
}
