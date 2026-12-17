package agent

import (
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// primitives 把「已确认的高价值漏洞」从扁平清单提升为**可组合原语**。
//
// 背景：报告与态势里 finding 一直是一维列表，planner 能看到的只有
// {id, summary}，于是它每轮判断的是「有几个洞」，而不是「手上有什么能喂给
// 下一跳」。组合拳（SSRF→云元数据→凭据接管、任意文件读→配置密钥→伪造会话）
// 因此永远停在铁律里的一句话，没法变成规划动作。
//
// 本文件的职责：给定 finding 的 vulnclass 与 impact 文本，回答两个问题
//  1. 这条原语站在影响的第几级（L1 存在 / L2 可读 / L3 可控 / L4 可接管）；
//  2. 它能喂给哪些下游方向（feeds）——planner 据此把「单点」改写成「链」。
//
// 只收 verified 的：未复现的结论不能当链条起点，否则整条链子的下游都建在
// 自述证据上。critical/high 是直接打穿点；medium 只有带明确下游时才进，
// 标记为串链跳板（chainable_only），让组合拳不会因为高危洞稀缺而断料。

const (
	// primitivesCap 每轮最多列这么多条原语。原语是稀缺品（已验证 + 高危），
	// 实测一个任务通常 0~3 条，8 条足够覆盖且不会撑爆上下文。
	primitivesCap = 8
	// primitiveSummaryMax 单条摘要字符上限：只要够认出「这是哪个点上的什么洞」。
	primitiveSummaryMax = 90
)

// feedRule 是一条「漏洞类 → 可喂方向」的映射。
// classes 用小写子串匹配 vulnclass + impact 的合并文本；hit 命中即采用其 feeds。
// toPhases 把同一条下游方向翻成 methodology phase id（R23：对应 Intentest 的
// front edge fact→intent —— 已证事实约束下一步方向）。它是**静态规则**，不是打分：
// 只回答「这条原语的下游方向对应哪些手法」，不回答概率，也不排除未列出的方向。
type feedRule struct {
	classes  []string
	feeds    []string
	toPhases []string
}

// feedRules 顺序即优先级：越具体的原语越靠前（例如「文件上传」要先于「文件读」，
// 因为「上传点可写任意文件」同时含「文件」字样，但它的下游是落 webshell，不是读配置）。
//
// 同理 NoSQL 必须排在 SQL 之前：`nosql` 这个字符串本身就含 `sql` 子串，反过来的话
// NoSQLi 会被套上 SQLi 的 feeds（「into outfile → RCE」对 $where 谓词求值毫无意义）。
// 这是实测里抓到的真误判，不是假想：靶场 /nosql 的 finding 就命中了 SQLi 规则。
var feedRules = []feedRule{
	{
		// 上传/RCE 是后渗透的入口原语：落 webshell 之后不只是「命令执行（终点）」，
		// 而是「站稳 → 提权 → 凭据 → 横向 → 外带」的起点（方案 §4.2）。
		// 放在文件读之前，避免「上传点」被通用文件规则截走。
		classes:  []string{"上传", "upload", "webshell", "传马"},
		feeds:    []string{"落 webshell → 命令执行", "持久化 → 提权 → 凭据 → 横向 → 外带", "喂解析类（XXE / phar / 模板）"},
		toPhases: []string{"postex", "persistence", "credential-access", "cmdi", "xxe", "deserialization", "ssti"},
	},
	{
		classes:  []string{"nosql", "$where", "操作符注入", "operator injection"},
		feeds:    []string{"绕过认证 → 越权登录", "读库 → 账号/凭据接管"},
		toPhases: []string{"auth-bypass", "authz-misconfig", "sqli"},
	},
	{
		classes:  []string{"ssrf", "服务端请求伪造", "元数据"},
		feeds:    []string{"云元数据 → 临时凭据 → 云资源接管", "内网探活 → 未授权服务 → 横向"},
		toPhases: []string{"cloud-container", "lateral-movement", "credential-access", "port-scan"},
	},
	{
		classes:  []string{"命令注入", "命令执行", "代码执行", "rce", "cmdi"},
		feeds:    []string{"主机接管 → 持久化/凭据 → 内网横向", "内网跳板"},
		toPhases: []string{"postex", "persistence", "credential-access", "host-privesc", "lateral-movement"},
	},
	{
		// 新增主机面规则：拿到 shell / webshell / 立足点本身就是后渗透原语。
		// 放在上传/RCE 之后、文件读之前。
		classes:  []string{"主机权限", "立足点", "shell", "主机接管", "内存马"},
		feeds:    []string{"提权 → 凭据 → 横向 → 域管 → 外带", "持久化保立足点"},
		toPhases: []string{"persistence", "credential-access", "postex", "host-privesc", "lateral-movement"},
	},
	{
		classes:  []string{"反序列化", "deserial", "fastjson", "shiro", "gadget"},
		feeds:    []string{"直接 RCE → 主机接管", "内存马 → 持久化"},
		toPhases: []string{"cmdi", "host-privesc"},
	},
	{
		classes:  []string{"sql", "注入点", "sqli"},
		feeds:    []string{"读库 → 账号/凭据接管", "文件读写（FILE/into outfile）→ RCE"},
		toPhases: []string{"weak-cred", "cmdi"},
	},
	{
		classes:  []string{"任意文件读", "文件读取", "路径穿越", "目录遍历", "lfi", "文件包含", "path traversal"},
		feeds:    []string{"读配置/密钥 → 伪造会话或解密凭证", "读源码 → 二次挖掘（硬编码/接口）"},
		toPhases: []string{"session-abuse", "source-leak"},
	},
	{
		classes:  []string{"弱口令", "默认口令", "凭据泄露", "credential", "口令爆破", "密码喷洒"},
		feeds:    []string{"登录后台 → 垂直越权", "同口令横向到其他资产"},
		toPhases: []string{"auth-bypass", "idor", "lateral-movement"},
	},
	{
		classes:  []string{"会话", "session", "jwt", "token 伪造", "token伪造", "cookie"},
		feeds:    []string{"接管身份 → 以他人权限操作", "会话固定 → 钓鱼放大"},
		toPhases: []string{"idor", "session-abuse"},
	},
	{
		classes:  []string{"越权", "idor", "未授权", "mass assignment", "权限缺失"},
		feeds:    []string{"批量拉取数据 → 扩大泄露面", "写操作 → 篡改/植入"},
		toPhases: []string{"api-abuse", "idor"},
	},
	{
		classes:  []string{"xss", "跨站脚本", "存储型"},
		feeds:    []string{"打管理端 → 会话劫持", "配合 CSRF → 后台写操作"},
		toPhases: []string{"session-abuse", "authz-misconfig"},
	},
	{
		classes:  []string{"xxe", "外部实体"},
		feeds:    []string{"读本地文件 → 配置密钥", "内网探活 / SSRF 等价"},
		toPhases: []string{"path-traversal", "ssrf"},
	},
	{
		classes:  []string{"逻辑", "竞态", "并发", "条件竞争", "支付", "金额"},
		feeds:    []string{"资产/权益非预期增长", "绕过风控 → 批量套利"},
		toPhases: []string{"logic-flaw"},
	},
	{
		classes:  []string{"源码泄露", "源码泄漏", "sourcemap", ".git", "备份文件"},
		feeds:    []string{"硬编码密钥/接口 → 直接认证", "未公开端点 → 扩大攻击面"},
		toPhases: []string{"weak-cred", "path-brute"},
	},
	{
		classes:  []string{"ssti", "模板注入"},
		feeds:    []string{"表达式执行 → RCE", "读环境变量 → 云凭据"},
		toPhases: []string{"cmdi", "cloud-container"},
	},
}

// feedsFor 依据漏洞类与影响描述给出该原语可喂的下游方向；无已知下游返回 nil
// （终点型原语，例如已拿到主机控制权，不需要再往上串）。
func feedsFor(vulnClass, impact string) []string {
	hay := strings.ToLower(vulnClass + " " + impact)
	if strings.TrimSpace(hay) == "" {
		return nil
	}
	for _, r := range feedRules {
		for _, c := range r.classes {
			if strings.Contains(hay, c) {
				return r.feeds
			}
		}
	}
	return nil
}

// impactLevel 从 impact 文本里抽出作者标注的影响级别（L1~L4）。
// 只认显式标注：severity 不能替代——同一个 high 可能停在 L1（只证明可触发）
// 也可能到 L2（真读到数据），级别决定了这条原语能不能当链条起点。
//
// 不能简单从 L4 往 L1 扫子串：真实 impact 常写「证明到 L1（安全控制被真实触发，
// 未到 L4）」这种带否定对比的句子，倒序扫描会把否定的 L4 当成已达到的级别，
// 让一条 L1 洞被误当 L4 串链起点，整条链建在虚高结论上。
// 修法：优先取正向结论锚点（证明到/已到/达到/可到/已证明）后面紧跟的级别；
// 没有锚点时才退回取第一个未被否定的 Lx。
func impactLevel(impact string) string {
	runes := []rune(strings.ToUpper(impact))
	anchors := []string{"证明到", "已证明", "证明为", "达到", "已到", "可到", "LEVEL"}
	for _, anchor := range anchors {
		a := []rune(anchor)
		for i := 0; i+len(a) <= len(runes); i++ {
			match := true
			for k := range a {
				if runes[i+k] != a[k] {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			j := i + len(a)
			// 跳过锚点与级别之间的分隔符：空格、冒号、方括号、"第几级"等。
			for j < len(runes) {
				switch runes[j] {
				case ' ', ':', '：', '[', ']', '【', '】', '-', '第', '几', '级':
					j++
					continue
				}
				break
			}
			if j+1 < len(runes) && runes[j] == 'L' && runes[j+1] >= '1' && runes[j+1] <= '4' {
				return string(runes[j : j+2])
			}
		}
	}
	// 无正向锚点：取第一个 Lx，但排除前面紧邻否定词的（"未到 L4"）。
	for i := 0; i+1 < len(runes); i++ {
		if runes[i] != 'L' || runes[i+1] < '1' || runes[i+1] > '4' {
			continue
		}
		pre := ""
		if i >= 3 {
			pre = string(runes[i-3 : i])
		}
		if strings.ContainsAny(pre, "未没不非") {
			continue
		}
		return string(runes[i : i+2])
	}
	return ""
}

// compactFindingPrimitive 把一条 finding 节点压成原语视图。
// 返回 nil 表示不值得进 primitives（未验证 / 级别不够 / 无下游 / payload 解析失败）。
//
// 入选门槛（两级）：
//   - critical/high：直接打穿点，照旧进原语；
//   - medium：只有 feedsFor 命中明确下游时才进，标 chainable_only=true——
//     它是串链跳板而非打穿点（未认证文件上传→webshell→RCE、私钥泄露→伪造会话
//     这类中等危害洞，本身不是高危，却是组合拳的关键中间跳）。实测一个任务里
//     高危洞往往只有 1~2 条，把这类 medium 跳板挡在门外会让 planner 的
//     「能串到哪」永远问不出来，组合拳因此起不来。
//   - low 及以下、或 medium 但无已知下游：不进（没有串链价值）。
//
// summaryKnown=true 表示同一条消息的 finding_list 里已经有这条的摘要（同一 id），
// 此时不再重复携带 summary —— 同一条消息里贴两遍同一段摘要是纯 token 浪费，
// planner 按 id 就能在 finding_list 里读到原文。
func compactFindingPrimitive(n *db.Node, summaryKnown bool) map[string]any {
	if n == nil || n.Verification != db.FindingVerifyVerified {
		return nil
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil {
		return nil
	}
	sev, _ := p["severity"].(string)
	vc, _ := p["vulnclass"].(string)
	summary, _ := p["summary"].(string)
	impact, _ := p["impact"].(string)

	isDirect := strings.EqualFold(sev, db.SeverityCritical) || strings.EqualFold(sev, db.SeverityHigh)
	feeds := feedsFor(vc, impact)
	if !isDirect {
		// medium 且确有下游才算串链跳板；没有下游的 medium 和低危洞一律不进。
		if !strings.EqualFold(sev, db.SeverityMedium) || len(feeds) == 0 {
			return nil
		}
	}

	m := map[string]any{
		"id":       n.ID,
		"severity": strings.ToLower(sev),
	}
	if !isDirect {
		m["chainable_only"] = true
	}
	if vc != "" {
		m["vulnclass"] = vc
	}
	if !summaryKnown {
		if s, cut := capRunes(summary, primitiveSummaryMax); s != "" {
			m["summary"] = s
			if cut {
				m["summary_truncated"] = true
			}
		}
	}
	// lv 缺失本身就是信号：说明作者没写清证明了哪一级 —— planner 应优先派复核
	// 把它钉到 L2/L3，而不是直接拿去串链。
	if lv := impactLevel(impact); lv != "" {
		m["lv"] = lv
	} else {
		m["lv_missing"] = true
	}
	if len(feeds) > 0 {
		m["feeds"] = feeds
	}
	return m
}

// feedPhasesFor 用与 feedsFor 同一条规则的匹配结果，给出这条原语下游对应的
// methodology phase id。与 feeds 严格同源——feeds 说「能喂什么」，toPhases 说
// 「对应清单上哪个手法」，两者不会各说一套。未命中的原语返回 nil（终点型）。
func feedPhasesFor(vulnClass, impact string) []string {
	hay := strings.ToLower(vulnClass + " " + impact)
	if strings.TrimSpace(hay) == "" {
		return nil
	}
	for _, r := range feedRules {
		for _, c := range r.classes {
			if strings.Contains(hay, c) {
				return r.toPhases
			}
		}
	}
	return nil
}

// findingPrimitives 从（已按 id 降序的）finding 节点里挑出原语视图。
// listed 是同一份态势里 finding_list 已经列出的 finding id —— 命中的不再重复带
// summary（见 compactFindingPrimitive）。可传 nil。
func findingPrimitives(vulnNodes []*db.Node, listed map[int64]bool) []map[string]any {
	out := make([]map[string]any, 0, primitivesCap)
	for _, n := range vulnNodes {
		if len(out) >= primitivesCap {
			break
		}
		if m := compactFindingPrimitive(n, listed[n.ID]); m != nil {
			out = append(out, m)
		}
	}
	return out
}
