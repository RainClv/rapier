package agent

// 资产指纹 → 已知漏洞情报的"启动简报"增强（引擎侧确定性，不占派单、不写 finding）。
//
// 设计纪律（对应用户关切"会不会误判而漏掉真实漏洞"）：
//   - 只做加法：情报是"优先考虑方向之一"，明确写"库里没有≠没漏洞，不排除其它手法"；
//   - 不占派单：不生成 intent、不写 hint（hint 每轮随 planner 态势重发，占 14% 预算），
//     只在 worker 启动简报里一次性注入，随本意图锚定资产走；
//   - 可忽略：包在 derived 边界里，是数据不是指令，worker 随时能按实测推翻。
//
// token 账：仅当大库已加载 + 资产带 Technologies + 命中已知 CVE 时才产出，
// 每个资产限 top N 条，精简摘要（复用 kb 聚合），一次性、不重发。
import (
	"fmt"
	"sort"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/kb"
)

const (
	intelMaxCVEsPerTech = 3  // 每个技术名最多列几条 CVE
	intelMaxTechs       = 6  // 每个资产最多处理几个技术名
	intelMaxAssetsBrief = 3  // 简报最多覆盖几个资产（避免多资产刷屏）
	intelTitleCap       = 90 // CVE 摘要截断
)

// knownTechAliases 把常见技术名映射到 CPE product 查询词。
// CPE product 用英文小写，这里收一批中文产品名/常见简写，避免查空。
var knownTechAliases = map[string]string{
	"泛微": "ecology", "泛微oa": "ecology", "weaver": "ecology",
	"用友": "yonyou", "致远": "seeyon", "通达": "tongda",
	"禅道": "zentao", "宝塔": "bt", "若依": "ruoyi",
	"springboot": "spring_boot", "spring boot": "spring_boot",
	"tomcat": "tomcat", "weblogic": "weblogic", "jenkins": "jenkins",
	"wordpress": "wordpress", "joomla": "joomla", "drupal": "drupal",
}

// cveProductQuery 从技术名生成大库查询词。
func cveProductQuery(tech string) string {
	t := strings.ToLower(strings.TrimSpace(tech))
	// 先试完整名匹配别名（"spring boot" → spring_boot）。
	if q, ok := knownTechAliases[t]; ok {
		return q
	}
	// 剥掉尾部版本号单词（"Spring Boot 3" → "spring boot"，"nginx 1.18" → "nginx"），
	// 再试一次完整别名——版本号通常在最后一个空格分隔的 token。
	fields := strings.Fields(t)
	if len(fields) > 1 && looksLikeVersion(fields[len(fields)-1]) {
		trimmed := strings.Join(fields[:len(fields)-1], " ")
		if q, ok := knownTechAliases[trimmed]; ok {
			return q
		}
	}
	// 按分隔符取主名（"nginx/1.18" → "nginx"，"spring boot 3" → "spring"）。
	base := t
	if i := strings.IndexAny(base, "/@:= "); i > 0 {
		base = base[:i]
	}
	if q, ok := knownTechAliases[base]; ok {
		return q
	}
	return strings.ReplaceAll(base, " ", "_")
}

// looksLikeVersion 判断一个 token 是否是版本号（纯数字、v开头、含点分数字）。
func looksLikeVersion(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == 'v' && len(s) > 1 && s[1] >= '0' && s[1] <= '9' {
		return true
	}
	dots := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			continue
		}
		if c == '.' {
			dots++
			continue
		}
		return false
	}
	return true
}

// techIntel 是一个技术名的查库结果。
type techIntel struct {
	Tech string
	Hits []kb.CveCpe
}

// lookupTechIntel 对一组技术查大库（引擎侧，同步但很快——走索引，实测 <1ms/查询）。
// 大库未加载返回 nil；查空的技术跳过，不产生噪声。
func lookupTechIntel(technologies []string) []techIntel {
	if !kb.BigLoaded() || len(technologies) == 0 {
		return nil
	}
	var out []techIntel
	seenProduct := map[string]bool{}
	n := 0
	for _, tech := range technologies {
		if n >= intelMaxTechs {
			break
		}
		q := cveProductQuery(tech)
		if q == "" || seenProduct[q] {
			continue
		}
		seenProduct[q] = true
		hits, err := kb.BigByProduct(q, intelMaxCVEsPerTech)
		if err != nil || len(hits) == 0 {
			continue
		}
		out = append(out, techIntel{Tech: tech, Hits: hits})
		n++
	}
	return out
}

// renderIntelBrief 把已知漏洞情报渲染成一段可注入 derived 边界的文本。
// 无命中（大库没开 / 无指纹 / 查空）返回空串——零噪声、零 token。
func renderIntelBrief(assets []*db.Asset) string {
	if len(assets) == 0 {
		return ""
	}
	var blocks []string
	shown := 0
	for _, a := range assets {
		if shown >= intelMaxAssetsBrief {
			break
		}
		intel := lookupTechIntel(a.Technologies)
		if len(intel) == 0 {
			continue
		}
		var lines []string
		for _, ti := range intel {
			// 一个 CVE 可能有多条 CPE 版本行 → 按 CVE 编号去重再展示，避免重复编号。
			uniq := map[string]struct{}{}
			for _, h := range ti.Hits {
				uniq[h.CVE] = struct{}{}
			}
			cvList := make([]string, 0, len(uniq))
			for cve := range uniq {
				cvList = append(cvList, cve)
			}
			sort.Strings(cvList)
			lines = append(lines, fmt.Sprintf("  - %s：命中已知 CVE %d 个（如 %s）",
				ti.Tech, len(cvList), strings.Join(cvList, ", ")))
		}
		name := a.URL
		if name == "" {
			name = a.Domain
		}
		if name == "" {
			name = a.AppName
		}
		if name == "" {
			name = a.ServiceName
		}
		if name == "" {
			name = a.IP
		}
		if name == "" {
			name = fmt.Sprintf("资产#%d", a.ID)
		}
		blocks = append(blocks, fmt.Sprintf("资产「%s」指纹情报：\n%s", truncateRunes(name, intelTitleCap), strings.Join(lines, "\n")))
		shown++
	}
	if len(blocks) == 0 {
		return ""
	}
	return "已知漏洞情报（离线大库，供你优先验证）：\n" +
		strings.Join(blocks, "\n") + "\n" + intelGuardrailText()
}

// intelGuardrailText 是情报末尾的护栏文案（三道护栏：非结论/须实测/别收窄）。
// 抽成函数供 renderIntelBrief 与测试共用，避免文案漂移。
func intelGuardrailText() string {
	return "**这些不是漏洞结论**，只是'该产品历史上有过这些 CVE'；目标是否真的存在、版本是否受影响，必须你实际触达验证。" +
		"库里没有 ≠ 目标没有漏洞——逻辑漏洞/越权/配置错误/新洞未必收录，**不要因此收窄测试面或跳过其它手法**。"
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
