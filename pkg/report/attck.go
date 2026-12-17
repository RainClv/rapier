package report

// P16-3：ATT&CK 参照映射（确定性、离线、零推理）。
//
// 纪律：
//   - 只是一张「漏洞类别 → 公开 ATT&CK 战术/技术编号」的静态参照表，不烧 LLM、
//     不联网、不引入概率分。同一类别永远得到同一组编号。
//   - ATT&CK 描述的是对手行为，漏洞类别描述的是缺陷；两者不是同一件事。因此
//     只收录能够站得住脚的对应，没有标准对应的类别宁可留空，也不牵强附会。
//   - 映射不构成证据、不改 verification、不替 report_finding 升格、不定影响等级；
//     它只帮交付对象在 ATT&CK 框架里定位「这类缺陷通常被怎样利用」。
//
// 这份表刻意不收录 T1xxx 全量目录：那会变成维护另一套知识库，且与「只编排已落库
// 事实」的边界冲突。需要扩展时只加有明确出处的类别级条目。

import (
	"fmt"
	"sort"
	"strings"
)

// ATTACKTechnique 是一条 ATT&CK 参照。Tactic 用框架里的战术名，便于报告读者
// 直接对照；ID/Name 保持官方写法，不在正文里改写编号。
type ATTACKTechnique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// attackRule 是类别关键字 → 技术编号的一条静态规则。关键字命中即收录，规则
// 之间可叠加（例如远程命令执行同时落在 T1190 与 T1059）。
type attackRule struct {
	keywords   []string
	techniques []ATTACKTechnique
}

var (
	attackExploitPublicApp = ATTACKTechnique{
		ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "Initial Access",
	}
	attackCommandScript = ATTACKTechnique{
		ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution",
	}
	attackJavaScript = ATTACKTechnique{
		ID: "T1059.007", Name: "JavaScript", Tactic: "Execution",
	}
	attackUnsecuredCreds = ATTACKTechnique{
		ID: "T1552", Name: "Unsecured Credentials", Tactic: "Credential Access",
	}
	attackBruteForce = ATTACKTechnique{
		ID: "T1110", Name: "Brute Force", Tactic: "Credential Access",
	}
	attackAccountDiscovery = ATTACKTechnique{
		ID: "T1087", Name: "Account Discovery", Tactic: "Discovery",
	}
	attackIngressTool = ATTACKTechnique{
		ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "Command and Control",
	}
	// 后渗透参照（方案 §10）：静态、离线、零推理，不构成证据。
	attackPersistenceReg = ATTACKTechnique{
		ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "Persistence",
	}
	attackPersistenceTask = ATTACKTechnique{
		ID: "T1543", Name: "Create or Modify System Process", Tactic: "Persistence",
	}
	attackCredentialDump = ATTACKTechnique{
		ID: "T1003", Name: "OS Credential Dumping", Tactic: "Credential Access",
	}
	attackLateralRemote = ATTACKTechnique{
		ID: "T1021", Name: "Remote Services", Tactic: "Lateral Movement",
	}
	attackLateralShare = ATTACKTechnique{
		ID: "T1071", Name: "Application Layer Protocol", Tactic: "Command and Control",
	}
	attackDomainPersist = ATTACKTechnique{
		ID: "T1098", Name: "Account Manipulation", Tactic: "Persistence",
	}
	attackExfilChannel = ATTACKTechnique{
		ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "Exfiltration",
	}
	attackExfilOther = ATTACKTechnique{
		ID: "T1048", Name: "Exfiltration Over Alternative Protocol", Tactic: "Exfiltration",
	}
)

// attackRules 顺序即输出顺序，稳定可测。关键字都在小写串上匹配，中文类别按
// 子串匹配（与 templateClassCause 的口径一致）。
var attackRules = []attackRule{
	{
		keywords:   []string{"rce", "remote code", "命令执行", "代码执行", "cwe-78", "cwe-94"},
		techniques: []ATTACKTechnique{attackExploitPublicApp, attackCommandScript},
	},
	{
		keywords:   []string{"sql", "注入", "injection", "cwe-89"},
		techniques: []ATTACKTechnique{attackExploitPublicApp},
	},
	{
		keywords:   []string{"xss", "跨站", "cwe-79"},
		techniques: []ATTACKTechnique{attackJavaScript},
	},
	{
		keywords:   []string{"ssrf", "cwe-918"},
		techniques: []ATTACKTechnique{attackExploitPublicApp},
	},
	{
		keywords:   []string{"私钥", "密钥", "sensitive", "信息泄露", "disclosure", "cwe-200", "cwe-321"},
		techniques: []ATTACKTechnique{attackUnsecuredCreds},
	},
	{
		keywords:   []string{"rate-limit", "brute", "暴力", "枚举", "cwe-307"},
		techniques: []ATTACKTechnique{attackBruteForce, attackAccountDiscovery},
	},
	{
		keywords:   []string{"upload", "上传", "cwe-434"},
		techniques: []ATTACKTechnique{attackExploitPublicApp, attackIngressTool},
	},
	{
		keywords:   []string{"authentication", "unauth", "未授权", "匿名", "cwe-306", "cwe-287"},
		techniques: []ATTACKTechnique{attackExploitPublicApp},
	},
	// 后渗透类别：只在类别文本明确命中时收录（§10）。
	{
		keywords:   []string{"webshell", "持久化", "persistence", "启动项", "计划任务", "scheduled task"},
		techniques: []ATTACKTechnique{attackPersistenceReg, attackPersistenceTask},
	},
	{
		keywords:   []string{"凭据转储", "credential dump", "lsass", "ntds", "sam ", "hash dump", "提权凭据"},
		techniques: []ATTACKTechnique{attackCredentialDump},
	},
	{
		keywords:   []string{"横向", "lateral", "psexec", "winrm", "wmix", "远程服务"},
		techniques: []ATTACKTechnique{attackLateralRemote},
	},
	{
		keywords:   []string{"域控", "domain controller", "dcsync", "域管", "kerberos"},
		techniques: []ATTACKTechnique{attackDomainPersist},
	},
	{
		keywords:   []string{"外带", "exfil", "数据外泄", "dns 隧道", "icmp 隧道"},
		techniques: []ATTACKTechnique{attackExfilChannel, attackExfilOther},
	},
	{
		keywords:   []string{"隐蔽信道", "c2 通道", "tunnel", "隧道"},
		techniques: []ATTACKTechnique{attackLateralShare},
	},
}

// MapATTACK 把漏洞类别映射到 ATT&CK 参照编号。返回切片按 ID 字典序去重排序，
// 保证同输入同输出；无可确定性对应的类别返回空切片（不是瞎猜一个）。
func MapATTACK(class string) []ATTACKTechnique {
	c := strings.ToLower(strings.TrimSpace(class))
	if c == "" {
		return []ATTACKTechnique{}
	}
	seen := map[string]ATTACKTechnique{}
	for _, rule := range attackRules {
		if !containsAny(c, rule.keywords...) {
			continue
		}
		for _, t := range rule.techniques {
			seen[t.ID] = t
		}
	}
	out := make([]ATTACKTechnique, 0, len(seen))
	for _, t := range seen {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ATTACKMarkdown 把映射编成报告里的一节。限定语与映射本身同等重要：读者据此
// 判断这段只是导航提示，不是「已被 ATT&CK 确认」的证据。
func ATTACKMarkdown(class string, techs []ATTACKTechnique) string {
	var b strings.Builder
	b.WriteString("## ATT&CK 参照映射\n\n")
	b.WriteString("以下按漏洞类别做确定性参照，仅用于战术定位：映射不构成漏洞成立的证据，")
	b.WriteString("不改变验证状态，也不替影响等级下结论。\n\n")
	if len(techs) == 0 {
		fmt.Fprintf(&b, "类别「%s」没有可确定性对应的 ATT&CK 战术编号，此处留空；", nzStr(class, "未分类"))
		b.WriteString("没有标准映射时不牵强附会，比给一个看似合理的技术编号更有用。")
		return strings.TrimRight(b.String(), "\n")
	}
	fmt.Fprintf(&b, "本条按类别「%s」对应 %d 项公开技术：\n\n", nzStr(class, "未分类"), len(techs))
	for _, t := range techs {
		fmt.Fprintf(&b, "- %s %s（战术：%s）\n", t.ID, t.Name, t.Tactic)
	}
	b.WriteString("\n上述编号是类别级参照，具体利用链仍以本报告的流量证据与复现流程为准。")
	return strings.TrimRight(b.String(), "\n")
}
