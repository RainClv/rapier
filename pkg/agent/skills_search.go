package agent

// 技能两级化：常驻清单（listing）+ 按需检索（skill_search）。
//
// 起因是质量问题，不是省 token：106 个技能全部内联时，worker 的 Skill 工具有
// 93 条候选、约 14K 字节；候选越多，单条描述在注意力里越不突出，模型越容易
// "挑个名字像的浅技能"然后围绕它打十几轮。把高频手法内联、长尾放进检索，
// 等于把"选择"从一次模糊的注意力比赛改成一次显式动作（搜一次 → 拿名字 → 加载）。
//
// 三条设计约束：
//  1. 被降级为检索的技能**仍然可以 Skill(name) 调用**（Registry 里都在），
//     只是不出现在清单里——不存在"看不见就用不了"的死角。
//  2. 内联集合是**白名单**而不是"前 N 个"：按"每次任务都要过一遍"的高频决定，
//     不按字母序、不按大小，避免顺序偏置。
//  3. 可见技能本来就少的 agent（planner/mainagent/goals）不分层——清单只有几条时
//     再拆一层只会多一次调用。阈值见 skillInlineFallbackAll。

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/internal/norma/skill"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// skillSearchToolName 是检索工具名。装配层用它判断要不要注入能力说明块。
const skillSearchToolName = "skill_search"

// skillInlineFallbackAll：可见技能数 ≤ 这个值时全部内联（不值得为几条清单加一次调用）。
const skillInlineFallbackAll = 12

// skillInlineNames 是常驻清单的白名单（用技能目录名，与 db.builtinSkillVisibility 同键）。
//
// 入选标准只有一条：**几乎每次 Web 任务开局到收口都会用到**。领域型、平台型、
// 只在与特定产品/固件/硬件相遇时才用的，一律走检索——它们不是高频，而是低频但必需，
// 这正是检索层该承接的部分。
var skillInlineNames = map[string]bool{
	// 铺面与画像：开局必过
	"recon-and-methodology":   true,
	"api-recon":               true,
	"business-risk-profiling": true,
	// Web 高频利用面
	"authbypass-authentication-flaws":     true,
	"401-403-bypass-techniques":           true,
	"idor-broken-object-authorization":    true,
	"sqli-sql-injection":                  true,
	"xss-cross-site-scripting":            true,
	"upload-insecure-files":               true,
	"path-traversal-lfi":                  true,
	"cmdi-command-injection":              true,
	"ssrf-server-side-request-forgery":    true,
	"ssti-server-side-template-injection": true,
	"jwt-oauth-token-attacks":             true,
	"deserialization-insecure":            true,
	"jndi-injection":                      true,
	"unauthorized-access-common-services": true,
	// 越过拦截与后渗透起点
	"waf-bypass-techniques":    true,
	"reverse-shell-techniques": true,
	"tunneling-and-pivoting":   true,
	// 收口：决定该不该报
	"src-acceptance-gate": true,
}

// ApplySkillTiering 按白名单把长尾技能标成 index-only，返回被降级的数量。
// 可见技能很少时不分层（见 skillInlineFallbackAll）。
func ApplySkillTiering(reg *skill.Registry) int {
	if reg == nil {
		return 0
	}
	list := reg.List()
	if len(list) <= skillInlineFallbackAll {
		return 0
	}
	hidden := make([]string, 0, len(list))
	for _, s := range list {
		key := s.Name
		if s.Dir != "" {
			key = filepath.Base(s.Dir)
		}
		if skillInlineNames[key] || skillInlineNames[s.Name] {
			continue
		}
		hidden = append(hidden, s.Name)
	}
	reg.SetIndexOnly(hidden...)
	return len(hidden)
}

// SkillSearchTool 构造 skill_search：在**本 agent 可见的全部技能**（含未列出的）里检索。
//
// 它是分层的唯一出口，所以描述里必须写清两件事：可以搜什么（技术/产品/域）、
// 命中之后怎么用（Skill(name) 加载正文）。少写一句，模型就会退化成凭记忆硬编流程。
func SkillSearchTool(reg *skill.Registry) actool.CoreTool {
	desc := "按关键词检索本 agent 可见的全部技能，**包括没有列在 Skill 工具清单里的长尾技能**。\n" +
		"query 写技术名/产品名/漏洞名/域均可，例如：kerberos、exchange、cloud metadata、modbus、heap、firmware、免杀、供应链、无线。\n" +
		"返回命中的 name + description；确认相关后再用 Skill(name) 加载正文按步骤执行。\n" +
		"用法纪律：拿到具体目标（产品/协议/固件/技术栈）后**先搜一次**再动手，不要凭记忆编流程；搜不到就换同义词（kerberos→ad/域、免杀→evasion/amsi），仍空说明本仓没有该域技能，按通用方法论做。\n" +
		"分工：本工具检索**流程技能**（该怎么打）；查现成武器路径、CVE 模板、payload 弹串用 kb_search，别混。"
	schema := obj(map[string]any{
		"query": str("检索关键词：技术名、产品名、漏洞名或域（支持中文）"),
		"limit": intp("返回条数上限，默认 8，最大 20"),
	}, "query")

	return readTool(skillSearchToolName, desc, schema, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			Query string `json:"query"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("参数解析失败: " + err.Error()), nil
		}
		q := strings.TrimSpace(a.Query)
		if q == "" {
			return actool.Errorf("query 必填：写技术名/产品名/域，如 kerberos / exchange / modbus"), nil
		}
		limit := a.Limit
		if limit <= 0 {
			limit = 8
		}
		if limit > 20 {
			limit = 20
		}
		hits := reg.SearchScored(q, limit)
		entries := make([]map[string]any, 0, len(hits))
		for _, h := range hits {
			e := map[string]any{"name": h.Skill.Name, "description": h.Skill.Description, "score": h.Score}
			if h.Skill.Category != "" {
				e["category"] = h.Skill.Category
			}
			if len(h.Skill.Tags) > 0 {
				e["tags"] = h.Skill.Tags
			}
			entries = append(entries, e)
		}
		res := map[string]any{
			"query":      q,
			"total":      len(entries),
			"entries":    entries,
			"listed":     reg.ListedCount(),
			"index_only": reg.IndexOnlyCount(),
		}
		if len(entries) == 0 {
			res["hint"] = "未命中。换同义词再试一次（kerberos→ad/域，免杀→evasion/amsi，云→metadata/iam）；仍为空说明本仓无该域技能，回到通用方法论。"
		}
		return jsonResult(res)
	})
}

// SkillTierNote 是 skillSearchCapabilityNote 的导出入口（装配层在 server 包）。
func SkillTierNote(hidden int) string { return skillSearchCapabilityNote(hidden) }

// skillSearchCapabilityNote 是注入 system 尾部的分层说明（代码固定，不入 agent_prompts）。
//
// 只讲"还有一半去哪找"，不复述清单内容——清单已经在 Skill 工具里了，复述等于
// 把刚省下的 token 又贴回去。
func skillSearchCapabilityNote(hidden int) string {
	if hidden <= 0 {
		return ""
	}
	return "\n\n**技能分两层**：Skill 清单里的是高频手法；另有 " +
		strconv.Itoa(hidden) + " 个长尾技能未列出（AD/云/工控与固件/pwn/逆向/免杀/供应链/无线/数据库等域）。" +
		"拿到具体产品、协议或固件后先用 skill_search 搜一次（如 `skill_search{query:\"exchange\"}`），命中再用 Skill(name) 加载。"
}
