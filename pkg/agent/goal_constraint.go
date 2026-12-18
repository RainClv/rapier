package agent

import (
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 目标约束层（方案 §4.3，唯一范式级缺口）。
//
// 现状问题：goal 是文本节点 + 主观 goal_met，planner 每轮只看「我看到了什么就扩什么」。
// 这一层给原子动作补弱效果标签（weak effect），从目标的文本反向拆出前置条件 DAG，
// 再用「离未满足前置条件的距离」重排 tactical_prior —— 让 planner 从「看到什么扩什么」
// 变成「还差什么补什么」。
//
// 纪律（不做精确转移函数，不做概率升格）：
//   - 弱效果标签是静态规则（classifyEffect），只表达「这一步大概产出什么」；
//   - 前置条件 DAG 从 goal 的 acceptance 文本 + 手法 id 粗拆，不做完备世界模型
//     （CubeBench 证明连状态跟踪都没解决，MCTS 只是在错误模型上更精确搜索）；
//   - 输出只进 planning_constraints 提示（参考），不写 verification、不证明目标达成；
//   - 「成功的反向链缓存成可复用 method」在 planner 真正消费后才生效，这里只产出候选。

// effectKind 是原子动作的弱效果标签。粒度刻意粗：产身份 / 产访问 / 产立足 / 产凭据
// / 产可达性 —— 足够回答「下一步缺哪类前置」，不假装能精确建模。
type effectKind string

const (
	effectIdentity   effectKind = "identity"   // 拿到可用身份（Web 会话 / 系统用户）
	effectAccess     effectKind = "access"     // 拿到对目标资源的访问/控制权
	effectFoothold   effectKind = "foothold"   // 拿到主机立足点
	effectCredential effectKind = "credential" // 拿到可复用的凭据
	effectReach      effectKind = "reach"      // 拿到对下一台主机/网段的可达性
)

// phaseEffects 把手法 id 映射到它「大概率产出什么」。与 playbook 的技术语义同源，
// 但只标一类主效果——多效果会让距离计算退化成「全都差一步」。
var phaseEffects = map[string]effectKind{
	"weak-cred": effectIdentity, "auth-bypass": effectIdentity,
	"session-abuse": effectIdentity, "idor": effectAccess,
	"authz-misconfig": effectAccess, "api-abuse": effectAccess,
	"file-upload": effectFoothold, "cmdi": effectFoothold,
	"ssti": effectFoothold, "deserialization": effectFoothold,
	"postex": effectFoothold, "persistence": effectFoothold,
	"host-privesc":      effectAccess,
	"credential-access": effectCredential,
	"lateral-movement":  effectReach, "ad-attack": effectReach,
	"cloud-container": effectCredential, "port-scan": effectReach,
	"ssrf": effectReach,
}

// goalPrereq 是目标文本拆出的一个前置条件（弱标签）。
type goalPrereq struct {
	effect   effectKind
	evidence string // 触发这个前置的文本锚点，便于 planner 核对「为什么认为缺这个」
}

// goalPrereqs 从 goal 文本 + acceptance 反向拆前置条件。
// 关键词是弱信号（「域控」「横向」「凭据」「root」「拿到数据」），只用来补规划提示，
// 不把文本当证据。识别不出时返回 nil——此时 planner 照旧用 tactical_prior。
func goalPrereqs(text, acceptance string) []goalPrereq {
	hay := strings.ToLower(text + " " + acceptance)
	var out []goalPrereq
	add := func(e effectKind, anchor string) {
		if strings.Contains(hay, anchor) {
			out = append(out, goalPrereq{effect: e, evidence: anchor})
		}
	}
	add(effectCredential, "凭据")
	add(effectCredential, "hash")
	add(effectCredential, "password")
	add(effectCredential, "口令")
	add(effectReach, "横向")
	add(effectReach, "内网")
	add(effectReach, "域控")
	add(effectReach, "域名")
	add(effectFoothold, "主机")
	add(effectFoothold, "shell")
	add(effectFoothold, "webshell")
	add(effectAccess, "root")
	add(effectAccess, "system")
	add(effectAccess, "后台")
	add(effectAccess, "数据")
	add(effectIdentity, "登录")
	add(effectIdentity, "身份")
	return out
}

// satisfiedEffects 从已验证 finding 的 payload 反推当前已经产出了哪些效果标签，
// 供距离计算把「已经有的前置」剪掉。只收 verified（未验证的自述不算产出）。
func satisfiedEffects(vulnNodes []*db.Node) map[effectKind]bool {
	got := make(map[effectKind]bool)
	for _, n := range vulnNodes {
		if n == nil || n.Verification != db.FindingVerifyVerified {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		vc, _ := p["vulnclass"].(string)
		impact, _ := p["impact"].(string)
		for ph, eff := range phaseEffects {
			if strings.Contains(strings.ToLower(vc+" "+impact), ph) {
				got[eff] = true
			}
		}
	}
	return got
}

// ConstraintView 是注入 planning_constraints 的只读视图。gap 是还没满足的前置效果；
// ranked 是把 tactical_prior 按「离缺口的接近程度」重排后的下一跳（同一批候选，只排序）。
type ConstraintView struct {
	GoalID  int64            `json:"goal_id"`
	Missing []string         `json:"missing"` // 未满足的前置效果标签
	Gaps    []string         `json:"gaps"`    // 触发前置的文本锚点，供核对
	Ranked  []map[string]any `json:"ranked"`  // 重排后的 tactical_prior 候选
}

// BuildGoalConstraints 为目标生成约束视图。输入 goals 是已加载的目标节点，
// chain 是 tacticalPrior 的输出（保持不变，函数只做重排，不改字段）。
//
// 重排逻辑：每条候选的 to_phase 有弱效果 eff；若 eff ∈ missing，则排在前面
// （这一步正好补缺口）；否则排在后面。missing 为空（目标拆不出前置，或前置全满足）
// 时保持原顺序——避免凭空制造「还差什么」。
func BuildGoalConstraints(goals []*db.Node, vulnNodes []*db.Node, chain []map[string]any) []ConstraintView {
	if len(chain) == 0 {
		return nil
	}
	satisfied := satisfiedEffects(vulnNodes)
	out := make([]ConstraintView, 0, len(goals))
	for _, g := range goals {
		if g == nil || isGoalDone(g.State) {
			continue
		}
		var p map[string]any
		if json.Unmarshal(g.Payload, &p) != nil {
			continue
		}
		text, _ := p["text"].(string)
		acceptance, _ := p["acceptance"].(string)
		prereqs := goalPrereqs(text, acceptance)
		if len(prereqs) == 0 {
			continue
		}
		missing := make([]string, 0, len(prereqs))
		gaps := make([]string, 0, len(prereqs))
		missingSet := make(map[effectKind]bool)
		for _, pr := range prereqs {
			gaps = append(gaps, pr.evidence)
			if !satisfied[pr.effect] {
				if !missingSet[pr.effect] {
					missingSet[pr.effect] = true
					missing = append(missing, string(pr.effect))
				}
			}
		}
		if len(missing) == 0 {
			continue
		}
		// 稳定重排：补缺口的候选优先，同组内保持 tacticalPrior 的原始顺序。
		ranked := make([]map[string]any, 0, len(chain))
		for _, cand := range chain {
			ph, _ := cand["to_phase"].(string)
			if missingSet[phaseEffects[ph]] {
				ranked = append(ranked, cand)
			}
		}
		for _, cand := range chain {
			ph, _ := cand["to_phase"].(string)
			if !missingSet[phaseEffects[ph]] {
				ranked = append(ranked, cand)
			}
		}
		out = append(out, ConstraintView{GoalID: g.ID, Missing: missing, Gaps: gaps, Ranked: ranked})
	}
	return out
}

// isGoalDone 识别 goal 的完成态。goal 节点 state 是自由文本（没有专门常量），
// 与 tools.go:1940 的判定口径一致。
func isGoalDone(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "done", "achieved", "completed", "verified", "reproduced":
		return true
	}
	return false
}
