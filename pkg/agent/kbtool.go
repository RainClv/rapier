package agent

// 内置离线武器库的工具层（来源：ARTEX 二开分支 L10，经蒸馏）。
//
// 原项目把库拆成 kb_weapon / kb_nuclei / kb_msf / kb_payload / kb_osv 五个工具，
// 每个都进 tools 列表。RAPIER 的工具面已经收紧过一轮（worker 30 → 16，见
// toolcatalog.go defaultDeferred 的判据），再摊五个 schema 是反向操作。故蒸馏成
// **一个 kb_search**：kind 选库，其余参数按库不同而不同，模型只需记一个工具名。
// 原 kb_osv 依赖 1.06GB 外部 SQLite，数据不在包内，一并舍弃（见 kb 包注释）。
//
// 提示词侧不抄数据、只抄「什么时候查、怎么查、查空怎么办」，见 kbCapabilityNote()。

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/kb"
)

// kbToolName 是工具名。装配层靠它判断该不该挂能力说明块（见 assembly.go）。
const kbToolName = "kb_search"

// kbDefaultLimit / kbMaxLimit 是返回条数口径：默认 10 条、硬上限 50，
// payload 小一号（正文长，默认 8 / 上限 20）。
const (
	kbDefaultLimit = 10
	kbMaxLimit     = 50
	kbPayDefault   = 8
	kbPayMax       = 20
)

// kbCapabilityNote 是注入 system 尾部的库使用纪律（代码固定，不入证 agent_prompts）。
//
// 三条设计原则照搬原项目并保留：
//   - 只说「什么时候查、怎么查、查完干什么」，不抄数据（数据在工具里）
//   - 空结果的 hint 由工具返回值给（模型「查一次空就放弃」是最常见失败模式，
//     把重试写进返回值比写进提示词更有效）
//   - path/pre 是线索不是结论，必须实测
func kbCapabilityNote() string {
	// 短版：system 常驻只声明"有这个工具 + 一条纪律"。详细查询策略（各 kind 的参数、
	// 查空换词、中文别名）已写在 kb_search 自己的 InputSchema 描述里，模型需要时
	// 从工具定义读，不必常驻 system——这是"少于无"：工程能力在，但不占模型注意力。
	return "\n\n**内置离线武器库**（" + kb.Summary() + "）：查现成路径/payload/模板用 `kb_search`（参数见工具定义）。" +
		"识别到具体产品后可查 cve_product/cve_detail/osv 拿已知 CVE 与影响面（依赖外部大库，未加载会明确提示）。" +
		"纪律：库里的条目只是候选线索，不是漏洞结论——拿到 path/pre 必须实测，404/403 就换条目；查空换同义词再试一次，仍空就如实说库中无条目，**不要编造**。"
}

// kbSearch 注册 kb_search：一个工具收口四张库。
func (t *ToolSet) kbSearch() actool.CoreTool {
	desc := "查询内置离线知识库（无需联网、不消耗外部配额）。kind 必填：\n" +
		"- weapon：武器库 " + strconv.Itoa(kb.CountWeapons) + " 条。三种查法择一：query（产品名/漏洞关键词，支持中文名与英文别名）| cve（精确编号）| type（漏洞类型，可用 kind=types 先看全部取值）。返回 code/name/type/product/path/pre/tags/cve\n" +
		"- nuclei：nuclei 模板索引 " + strconv.Itoa(kb.CountNuclei) + " 条，按 tag（小写单词，如 log4j/spring/redis）或 query（模板名/描述关键词）查。返回 path 可直接 `nuclei -t <path>`，sev 是官方严重度\n" +
		"- msf：Metasploit 模块 " + strconv.Itoa(kb.CountMSF) + " 条，按 kind（exploit/auxiliary/payload/post/encoder/nop）或 query 查。返回 path 可直接 `use`，rank 越高越稳\n" +
		"- payload：payload 弹药 " + strconv.Itoa(kb.CountPayloads) + " 条，按 path/章节/分类关键词查。**默认只返回元信息**（正文可能有几千字符），要原文传 with_body=true\n" +
		"- vuln：漏洞索引 " + strconv.Itoa(kb.CountVulns) + " 条（从本仓 skills/*/SKILL.md 机械提取的半结构化索引）。按 query（漏洞名/类型/CVE/中文别名）| category（web/system/pwn/cloud…）| cve 查。返回 skill/category/tags/section_tags/payload_blocks/checklist_items/source_path；cve 来自正文正则（cve_source=body），非权威关联\n" +
		"- cve_product：**外部大库**（310 万条 CVE×CPE）。按产品名前缀查受影响 CVE——指纹识别出产品后用它问\"这产品有哪些已知 CVE\"。传 query=产品名（英文 CPE product，如 weblogic/jenkins/spring），返回 cve/vendor/product/cpe\n" +
		"- cve_detail：**外部大库**。按 CVE 查影响面与参考链接，传 cve=编号。默认返回聚合摘要（impact=厂商/产品影响面 + refs 按来源聚类，省 token）；要逐条原始 CPE/refs 传 verbose=true\n" +
		"- osv：**外部大库**（172 万条 OSV）。按包名或 CVE 查开源生态漏洞，传 query=包名 或 cve=编号。带 has_fix（官方是否已修）与 severity。大库未加载时明确返回不可用，不编造\n" +
		"- types：列出武器库全部类型及条数（不知道 type 该填什么时先调它）\n" +
		"返回 {kind,total,entries,hint}。空结果时 hint 会指出该换什么词重查——**不要因为一次查空就编造条目**，也不要把库里的 path/pre 当结论，必须实测。\n" +
		"分工：本工具查**数据条目**（有什么武器/模板/弹串/CVE）；查打法流程、判据与收口标准用 skill_search。vuln 只是技能的结构化目录卡，**要点原文必须用 Skill(skill) 加载**。大库条目是线索不是结论：CVE 影响面要实测，has_fix 只说明官方有无补丁。"

	schema := obj(map[string]any{
		"kind": map[string]any{
			"type":        "string",
			"enum":        []any{"weapon", "nuclei", "msf", "payload", "vuln", "cve_product", "cve_detail", "osv", "types"},
			"description": "查哪个库：weapon / nuclei / msf / payload / vuln / cve_product / cve_detail / osv / types",
		},
		"query":     str("关键词：产品名、漏洞名、模板名、payload 章节，或外部大库的产品名/包名"),
		"cve":       str("CVE 编号（kind=weapon/cve_detail/osv），如 CVE-2021-44228，也接受小写"),
		"type":      str("武器类型（仅 kind=weapon），如 rce/sqli/upload/lfi/ssrf/privesc/info_leak"),
		"tag":       str("nuclei 模板标签（仅 kind=nuclei），小写单词"),
		"with_body": map[string]any{"type": "boolean", "description": "仅 kind=payload：是否返回正文（默认 false）"},
		"verbose":   map[string]any{"type": "boolean", "description": "仅 cve_detail：true=返回全量逐条 CPE/refs（默认聚合精简，省 token）"},
		"limit":     intp("返回条数上限，默认 10（payload 默认 8），武器/模板/模块最大 50，payload 最大 20"),
	}, "kind")

	return readTool(kbToolName, desc, schema, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Kind     string `json:"kind"`
			Query    string `json:"query"`
			CVE      string `json:"cve"`
			Type     string `json:"type"`
			Tag      string `json:"tag"`
			WithBody bool   `json:"with_body"`
			Limit    int    `json:"limit"`
			Verbose  bool   `json:"verbose"` // 大库查询：true=返回全量 CPE/refs（默认聚合精简）
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("参数解析失败: " + err.Error()), nil
		}
		kind := strings.ToLower(strings.TrimSpace(a.Kind))
		switch kind {
		case "weapon", "weapons", "nuclei", "msf", "payload", "payloads", "vuln", "vulns",
			"cve_product", "cveproduct", "cve_detail", "cvedetail", "osv",
			"types", "type-list", "typelist":
		case "":
			return actool.Errorf("kind 必填：weapon / nuclei / msf / payload / vuln / cve_product / cve_detail / osv / types"), nil
		default:
			return actool.Errorf("未知 kind=" + a.Kind + "，可选 weapon / nuclei / msf / payload / vuln / cve_product / cve_detail / osv / types"), nil
		}

		if kind == "types" || kind == "type-list" || kind == "typelist" {
			types := kb.Types()
			entries := make([]map[string]any, 0, len(types))
			for _, tc := range types {
				entries = append(entries, map[string]any{"type": tc.Type, "count": tc.Count})
			}
			return jsonResult(map[string]any{"kind": "types", "total": len(entries), "entries": entries})
		}

		switch kind {
		case "weapon", "weapons":
			return kbWeaponResult(a.Query, a.CVE, a.Type, a.Limit)
		case "nuclei":
			return kbNucleiResult(a.Tag, a.Query, a.Limit)
		case "msf":
			// msf 的模块类型沿用一个自然的参数名：type（kind 已被「查哪个库」占用）。
			return kbMSFResult(a.Type, a.Query, a.Limit)
		case "vuln", "vulns":
			return kbVulnResult(a.Query, a.Type, a.CVE, a.Limit)
		case "cve_product", "cveproduct":
			return kbCVEProductResult(a.Query, a.Limit)
		case "cve_detail", "cvedetail":
			return kbCVEDetailResult(a.CVE, a.Verbose)
		case "osv":
			return kbOSVResult(a.Query, a.CVE, a.Limit)
		default: // payload
			limit := clampLimit(a.Limit, kbPayDefault, kbPayMax)
			return kbPayloadResult(a.Query, limit, a.WithBody)
		}
	})
}

// kbWeaponResult 实现 kind=weapon：三种模式互斥，按 cve > type > query 优先。
func kbWeaponResult(query, cve, typ string, limit int) (actool.Result, error) {
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	var (
		out  []kb.Weapon
		mode string
	)
	switch {
	case strings.TrimSpace(cve) != "":
		mode, out = "cve", kb.FindCVE(cve)
		if len(out) > limit {
			out = out[:limit]
		}
	case strings.TrimSpace(typ) != "":
		mode, out = "type", kb.ByType(typ, limit)
	default:
		if strings.TrimSpace(query) == "" {
			return actool.Errorf("kind=weapon 需要 query / cve / type 之一。例：{kind:\"weapon\",type:\"rce\",limit:5}"), nil
		}
		mode, out = "query", kb.SearchWeapons(query, limit)
	}
	res := map[string]any{"kind": "weapon", "mode": mode, "total": len(out), "entries": out}
	if mode == "query" {
		// 回显中文别名扩张后的 token：命中原因可诊断，也顺带告诉模型库里用的什么词。
		res["query_tokens"] = kb.QueryExpansion(query)
	}
	if len(out) == 0 {
		res["hint"] = map[string]string{
			"cve":   "库内无该 CVE 条目。换 kind=nuclei 用该编号查模板；仍空说明未收录，改用通用侦察。",
			"type":  "该类型无条目。先 kind=types 看可用取值（rce/sqli/xss/upload/lfi/ssrf/privesc/info_leak/authbypass/deserialization/overflow/weak_cred…）。",
			"query": "未命中。换同义词或英文别名重查（泛微→weaver/ecology；用友→yonyou/nc；通达→tongda；致远→seeyon），或只留一个核心词。",
		}[mode]
	}
	return jsonResult(res)
}

// kbNucleiResult 实现 kind=nuclei：tag 优先，未命中退化到关键词，避免空手而归。
func kbNucleiResult(tag, query string, limit int) (actool.Result, error) {
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	q := strings.TrimSpace(query)
	var out []kb.Nuclei
	if strings.TrimSpace(tag) != "" {
		out = kb.NucleiByTag(tag, limit)
		if len(out) == 0 {
			out = kb.SearchNuclei(tag, limit)
		}
	} else if q != "" {
		out = kb.SearchNuclei(q, limit)
	} else {
		return actool.Errorf("kind=nuclei 需要 tag 或 query。例：{kind:\"nuclei\",tag:\"log4j\"}"), nil
	}
	res := map[string]any{"kind": "nuclei", "total": len(out), "entries": out}
	if len(out) == 0 {
		res["hint"] = "未命中。tag 用小写单词（log4j/spring/redis/jenkins/confluence/nginx），或改用模板名关键词（weblogic/deserialization）。"
	}
	return jsonResult(res)
}

// kbMSFResult 实现 kind=msf：模块类型（单复数都收）优先，否则走关键词。
func kbMSFResult(kind, query string, limit int) (actool.Result, error) {
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	q := strings.TrimSpace(query)
	var out []kb.MSF
	if strings.TrimSpace(kind) != "" {
		out = kb.MSFByKind(kind, limit)
	} else if q != "" {
		out = kb.SearchMSF(q, limit)
	} else {
		return actool.Errorf("kind=msf 需要 type（模块类型）或 query。例：{kind:\"msf\",type:\"exploit\",query:\"tomcat\"}"), nil
	}
	res := map[string]any{"kind": "msf", "total": len(out), "entries": out}
	if len(out) == 0 {
		res["hint"] = "未命中。type 用 exploit/auxiliary/payload/post/encoder/nop，或改用模块名关键词（smb/http/ssh/webdav/tomcat）。"
	}
	return jsonResult(res)
}

// kbPayloadResult 实现 kind=payload：默认只给元信息，正文要显式索要。
func kbPayloadResult(query string, limit int, withBody bool) (actool.Result, error) {
	if strings.TrimSpace(query) == "" {
		return actool.Errorf("kind=payload 需要 query。例：{kind:\"payload\",query:\"command injection\"}"), nil
	}
	raw := kb.SearchPayload(query, limit)
	out := make([]map[string]any, 0, len(raw))
	for _, p := range raw {
		m := map[string]any{"id": p.ID, "path": p.Path, "section": p.Section, "cat": p.Cat, "src": p.Src}
		if withBody {
			m["body"] = p.Body
		} else if p.Body != "" {
			m["body_len"] = len(p.Body)
		}
		out = append(out, m)
	}
	res := map[string]any{"kind": "payload", "total": len(out), "entries": out}
	if len(out) == 0 {
		res["hint"] = "未命中。换更短的关键词（先试分类名：SQL Injection / XSS / SSTI / Deserialization），正文覆盖率有限是源数据本身如此。"
	}
	return jsonResult(res)
}

// kbVulnResult 实现 kind=vuln：三种模式互斥，按 cve > type(category) > query 优先。
// 返回的是技能的结构化目录卡，要点原文须用 Skill(skill) 加载——描述里已写明。
func kbVulnResult(query, category, cve string, limit int) (actool.Result, error) {
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	var (
		out  []kb.Vuln
		mode string
	)
	switch {
	case strings.TrimSpace(cve) != "":
		mode, out = "cve", kb.VulnByCVE(cve, limit)
	case strings.TrimSpace(category) != "":
		mode, out = "category", kb.VulnsByCategory(category, limit)
	default:
		if strings.TrimSpace(query) == "" {
			return actool.Errorf("kind=vuln 需要 query / category / cve 之一。例：{kind:\"vuln\",query:\"越权\"}"), nil
		}
		mode, out = "query", kb.SearchVulns(query, limit)
	}
	if mode == "category" && len(out) == 0 {
		// 分类名写错时给出可用取值，不让模型空手而归。
		cats := kb.VulnCategories()
		names := make([]string, 0, len(cats))
		for _, c := range cats {
			names = append(names, c.Type)
		}
		return jsonResult(map[string]any{
			"kind":                 "vuln",
			"total":                0,
			"entries":              out,
			"hint":                 "该 category 无条目。可选值：" + strings.Join(names, "/") + "。",
			"available_categories": cats,
		})
	}
	res := map[string]any{"kind": "vuln", "mode": mode, "total": len(out), "entries": out}
	if len(out) == 0 {
		res["hint"] = map[string]string{
			"cve":      "正文正则未提到该 CVE（覆盖率约 20%，且 cve_source=body 非权威）。去 kind=weapon 或 kind=nuclei 用该编号查现成利用/模板。",
			"category": "该 category 无条目。",
			"query":    "未命中。换同义词或英文别名（越权→idor、注入→sqli、上传→upload、提权→privesc），或只留一个核心词；命中的是目录卡，用 Skill(skill) 加载要点原文。",
		}[mode]
	}
	return jsonResult(res)
}

// clampLimit 归一化条数：<=0 用默认值，超过上限按上限。
func clampLimit(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

// bigUnavailable 返回统一的大库不可用提示（不编造数据）。
func bigUnavailable(kind string) (actool.Result, error) {
	return jsonResult(map[string]any{
		"kind":  kind,
		"total": 0,
		"state": kb.BigState(),
		"hint":  "外部大库未加载（" + kb.BigStatusText() + "）。可用 RAPIER_KB_BIG_DIR 指向 rapier-big.db 所在目录后重启，或改用 A 轨 kind=weapon/nuclei/vuln。不要编造 CVE 或影响面。",
	})
}

// kbCVEProductResult 实现 kind=cve_product：按产品名前缀在 310 万条 CVE×CPE 里反查。
func kbCVEProductResult(query string, limit int) (actool.Result, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return actool.Errorf("kind=cve_product 需要 query=产品名（英文 CPE product，如 weblogic/jenkins/spring）"), nil
	}
	if !kb.BigLoaded() {
		return bigUnavailable("cve_product")
	}
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	out, err := kb.BigByProduct(q, limit)
	if err != nil {
		return actool.Errorf("大库查询失败：" + err.Error()), nil
	}
	// 叠加增量情报层的命中（用户拉取的最新 CVE），底座 + 增量按 cve|product 去重。
	if kb.IntelEnabled() {
		if extra, e := kb.IntelByProduct(q, limit); e == nil && len(extra) > 0 {
			seen := map[string]bool{}
			for _, c := range out {
				seen[c.CVE+"|"+c.Product] = true
			}
			for _, c := range extra {
				k := c.CVE + "|" + c.Product
				if !seen[k] {
					seen[k] = true
					out = append(out, c)
				}
			}
		}
	}
	res := map[string]any{"kind": "cve_product", "query": q, "total": len(out), "entries": out}
	if len(out) == 0 {
		res["hint"] = "该产品无 CVE×CPE 条目（含增量层）。CPE product 用英文小写（泛微→ecology/weaver，用友→yonyou/nc）；确认产品名后再查，或改用 kind=weapon。"
	}
	return jsonResult(res)
}

// kbCVEDetailResult 实现 kind=cve_detail：按 CVE 查 CPE 影响面 + 参考链接。
// 默认聚合精简（省 token）：CPE 长表压成影响面摘要 + 按厂商的产品清单，
// refs 按来源聚类；verbose=true 才返回全量原始 cpe/refs。
func kbCVEDetailResult(cve string, verbose bool) (actool.Result, error) {
	c := strings.TrimSpace(cve)
	if c == "" {
		return actool.Errorf("kind=cve_detail 需要 cve=编号（如 CVE-2021-44228）"), nil
	}
	// 底座未加载但增量层有该 CVE 时仍可返回详情，不直接判不可用。
	if !kb.BigLoaded() {
		if kb.IntelEnabled() {
			if it, e := kb.IntelGet(c); e == nil && it != nil {
				detail, _ := kb.MergeCVEDetail(c, nil, nil)
				return jsonResult(map[string]any{
					"kind": "cve_detail", "cve": strings.ToUpper(c), "detail": detail,
					"note": "只读大库未加载，此条来自增量情报层。",
				})
			}
		}
		return bigUnavailable("cve_detail")
	}
	cpe, err := kb.BigByCVE(c)
	if err != nil {
		return actool.Errorf("大库查询失败：" + err.Error()), nil
	}
	refs, err := kb.BigRefs(c)
	if err != nil {
		refs = nil // 参考链接查失败不影响影响面结果
	}
	base, _ := kb.BigCorpusByID(c)
	// 详情 = 底座 corpus ⊕ 增量情报层（用户拉取的最新数据），增量字段优先。
	detail, _ := kb.MergeCVEDetail(c, base, refs)
	res := map[string]any{
		"kind": "cve_detail", "cve": strings.ToUpper(c), "detail": detail,
	}
	if verbose {
		res["cpe_count"] = len(cpe)
		res["cpe"] = cpe
		res["ref_count"] = len(refs)
		res["refs"] = refs
	} else {
		res["impact"] = kb.AggregateImpact(cpe, 0, false)
		res["refs"] = kb.CompactRefs(refs, false)
		res["ref_total"] = len(refs)
		res["hint_verbose"] = "影响面为聚合摘要；需要逐条原始 CPE/refs 时传 verbose=true。"
	}
	if len(cpe) == 0 && len(refs) == 0 && detail["source_intel"] != true {
		res["hint"] = "大库与增量层中都无该 CVE（可能是较新的 CVE 或非 CPE 体系产品）。改用 kind=nuclei/weapon 按编号查现成利用。"
	}
	return jsonResult(res)
}

// kbOSVResult 实现 kind=osv：按包名或 CVE 查 OSV，带 has_fix（官方是否已修）。
func kbOSVResult(query, cve string, limit int) (actool.Result, error) {
	q, c := strings.TrimSpace(query), strings.TrimSpace(cve)
	if q == "" && c == "" {
		return actool.Errorf("kind=osv 需要 query=包名 或 cve=编号"), nil
	}
	if !kb.BigLoaded() {
		return bigUnavailable("osv")
	}
	limit = clampLimit(limit, kbDefaultLimit, kbMaxLimit)
	var (
		out  []kb.OsvVuln
		mode string
	)
	if c != "" {
		mode = "cve"
		out, _ = kb.BigOsvByCVE(c)
	} else {
		mode = "package"
		out, _ = kb.BigOsvByPackage(q, limit)
	}
	// 精简：summary==details（实测 95%）时省掉重复的 details。
	entries := make([]map[string]any, 0, len(out))
	for _, v := range out {
		entries = append(entries, kb.CompactOsv(v))
	}
	res := map[string]any{"kind": "osv", "mode": mode, "total": len(out), "entries": entries}
	if len(out) == 0 {
		res["hint"] = "OSV 无命中。包名用实际 import/module 名（gogs.io/gogs、django、openfga）；CVE 用 GO-/GHSA-/CVE- 编号。has_fix=true 仅表示官方有修复版本，不代表目标已打补丁。"
	}
	return jsonResult(res)
}
