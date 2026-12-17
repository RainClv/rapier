package agent

import (
	"context"
	"encoding/json"
	"sort"
	"sync"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// 本文件把「内置工具」从纯代码变成可枚举、可被 DB 覆盖的目录：
//   - BuiltinToolSeeds()：把三个执行 agent 的内置工具集展开成 seed 记录（key +
//     描述 + 参数 schema + 默认绑定的 agent），供服务端开机幂等播种进 tools 表。
//   - ToolResolve 钩子：运行时按 DB 里的 tools 行对已装配的工具做「按 agent 过滤 +
//     覆盖描述/schema + 注入参数默认值」。key/handler 仍在代码层，DB 只改「散文与默认值」。
// handler（Call 行为）永远来自代码——DB 改不了它，只能改模型看到的说明与缺省入参。

// ToolSeed 是一个内置工具的可播种快照：key 即 CoreTool.Name()（与 handler 死绑，
// UI 只读），Desc/Schema 取自代码里的工具定义，Agents 是代码默认把它给了哪些 agent。
type ToolSeed struct {
	Key      string         // = CoreTool.Name()，主键，不可改
	Desc     string         // 顶层描述（可在 UI 覆盖）
	Schema   map[string]any // 参数 JSON-Schema（结构只读，description/default 可在 UI 改）
	Agents   []string       // 默认绑定的 agent key（worker/planner/mainagent）
	Deferred bool           // 默认延迟下发 schema（见 defaultDeferred）
}

// builtinToolsByAgent 用一个「只读空壳」ToolSet（nil stores）构造每个执行 agent 的
// 领域工具集。工具构造函数只把闭包塞进 Spec、构造期不解引用 store，所以 nil 安全——
// 这些工具在这里只用来读 Name()/Description()/InputSchema()，绝不 Call。
//
// 刻意【不含】SDK 通用工具 actool.DefaultTools()（Read/Write/Edit/MultiEdit/LS/Glob/
// Grep/Bash）：它们每个 agent 都固定拥有、没有「绑定到谁」的取舍，且说明大多在 Prompt()
// 里（本表只覆盖 Description()，会造成半覆盖误导）。不 seed → 无 DB 行 → ToolResolve
// 原样放行、不覆盖，行为与从前一致。只有 rapier 自己的领域工具入表可管。
func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	return map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		// goals（目标拆解器）默认绑 set_goals + set_constraints：靠它们把拆出的目标、
		// 抽出的操作约束写进库。与 mainagent 共用同一受管工具，web 端可改描述/schema、按 agent 勾选。
		"goals": {ts.setGoals(), ts.setConstraints()},
		// auto 默认绑漏洞上报 + 资产管理工具，其他域工具可在 UI 按需勾选。
		// 新库由此 seed 写入；老库由 seedAutoDefaultBindings 迁移。
		"auto": {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		// pentest（独立渗透 agent）：整包复用 WorkerTools——它是自己的规划者和执行者，
		// 必须能真正发请求/起作业/跑 nuclei/recon/接管检测，而不只是读写图谱。
		// 需要任务上下文的工具（report_finding / node_detail 等）在对话页会自行降级提示。
		// 新库由此 seed 写入；老库由 seedPentestDefaultBindings 迁移。
		// codeaudit 的绑定不在此处 seed：它走 server/orchestration.go 的
		// seedCodeauditDefaultBindings（v2：scan_source_tree/audit_diff/...），
		// 这里若再放一条旧组合（startAuditTask/addFinding/listFindings）只会成为永不生效的死定义。
		"pentest": ts.WorkerTools(),
	}
}

// defaultUnbound：这些 system 工具会照常入目录（web 端可见、可手动按 agent 勾选），但
// 默认【不绑任何 agent】——ToolResolve 对空绑定的工具对所有 agent 一律丢弃,须显式 opt-in。
// 之所以仍留在某个 agent 的 base 工具集里(如 goal_met 在 PlannerTools):一是让 seed 能
// 构造它拿到 desc/schema,二是用户手动绑回后运行时 base 里有它、ToolResolve 才留得住。
//
// goal_met：绕过逐个 prove_goal、直接从全局宣布【整个任务完成】,权重大且有误判风险,又与
// 「prove_goal 标记最后一个目标 → 自动收官」重复,故默认不给任何 agent,需要时再手动绑。
var defaultUnbound = map[string]bool{
	"goal_met": true,
}

// defaultDeferred：默认【延迟下发 schema】的工具——仍留在工具集里可调用，只是
// schema 不进每轮的 tools 列表，只在 <available-deferred-tools> 里露名字，模型
// 需要时经 SearchExtraTools 取 schema、ExecuteExtraTool 调用（机制见
// internal/norma/tool/deferred.go）。
//
// 判据是「实测 0 调用 + 有等价替代路径 + prompt 主文未点名」三条同时成立：
//   - 「实测 0 调用」只能当旁证，不能当删减/下线依据。历史上此处引用过「累计 1694
//     次调用、活工具 69 条、活零调用 28 条」，该快照在本仓库主库已无法复现
//     （2026-12-03 复算：tool_usage 同一分钟内两次查询从 135 次/25 个工具涨到 243
//     次/30 个工具，零调用却从 59 条变 53 条，全部落在单任务的 23 分钟窗口内）。
//     样本只覆盖 1 个任务、83 个已绑定工具里只碰到 30 个，零调用清单随会话推进
//     持续变化——一个几分钟就会变的数字不能支撑不可逆的删减，只能支撑可回滚的
//     defer。复算方式：从 tools 表取 agents 绑定做 catalog、从 tool_usage 取
//     tool_key 计数做 counts 后做差集，不要手工抄数字。
//   - 「有等价替代」：这些域工具被 Bash/http_request/Read 覆盖（job_* ↔ Bash 后台、
//     scan_with_nuclei ↔ Bash 跑 nuclei、read_output ↔ Read、poc_scaffold ↔ 自写脚本），
//     或只在特定场景（登录态、竞态、被动情报）才需要，模型从名字即可判断要不要搜。
//   - 「prompt 未点名」：add_hint / expand_digest / create_* / update_*
//     在 planner、mainagent、worker、auto 的提示词正文里被明文指导，一旦 defer 会
//     出现「提示让用、工具列表里却没有」的割裂，故一律不在此表。
//     （traffic_blob 已于 2026-11-25 并入 traffic_get：hash+offset 续读大正文。）
//
// 收益不是省 token（cache 命中后这些 token 只按 10% 计），而是【收敛选择空间】：
// 2026-12-03 实测（按 tools 表 agents 绑定 + deferred 标志复算）worker 绑定 42 个
// 工具，其中 20 个 defer、每轮常驻 schema 21.1KB；pentest 41/20、20.3KB；
// planner 22 个全常驻 14.9KB；mainagent 21 个全常驻 16.8KB；auto 26/7、12.0KB。
// 候选池收敛的收益是真的，但「0 调用 = defer 零损失」的假设已被实测推翻：
// 旧基线 ExecuteExtraTool 错误率 27.2%（25/92）；重新清零后按 id 关联 transcript
// 里的 tool_use / tool_result 全量重算，159 次代理调用 29 次失败 = 18.2%：
//   - job_status 8/27、job_output 7/44：作业 ID 是进程内注册表，重启后必失效；
//   - mcp__browser__browser_navigate 8/12：证书/浏览器占用等外部错误，非工具面问题；
//   - passive_recon 4/5：其中 2 次是整数写成字符串，2 次是上游网络超时。
//
// 字符串→数字的旧坑已由 tool.NormalizeInput 消化，本轮补上数字→字符串（19 位
// job_id 用 json.Number 原样搬运）。**job_* 并非「0 调用」**（实测 122 次代理调用、
// job_start 51 次全成功），defer 只是把调用挪到二级分发，并未消灭需求；若后续
// 该工具错误率仍高，应取消 defer 或修作业注册表持久化，而不是继续堆 prompt 约束。
var defaultDeferred = map[string]bool{
	// worker · 会话管理（登录入口 session_login 保留，它是「登录→越权」能力入口，
	// 且 http_request 的描述里点名引用；list/logout 只是管理动作）
	"session_list":   true,
	"session_logout": true,
	// worker · 后台作业（Bash 后台 + read_output 可覆盖；注意实测并非 0 调用：
	// job_* 经 ExecuteExtraTool 共 122 次，失败集中在重启后失效的旧 job_id）
	"job_start":  true,
	"job_status": true,
	"job_output": true,
	"job_stop":   true,
	// worker · 扫描器（worker 实际用 Bash 直接跑 nuclei；nuclei_parse 依赖 scan 的产物格式）
	"scan_with_nuclei":      true,
	"nuclei_parse":          true,
	"import_scan":           true, // P16-2：客户外扫报告按需解析，同 nuclei_parse 走搜索召回
	"import_assets":         true, // P16-4：资产清单批量解析，落图仍走 insert_assets 闸门，按需搜索召回
	"validate_finding":      true, // P14-1：按洞类断言集，与 waf_probe/login_check 同类，按需搜索召回
	"honeypot_probe":        true, // P15-1：蜜罐疑似识别，前置探查场景按需搜索召回
	"browser_xss_assert":    true, // P14-3：浏览器执行断言，需要 playwright 时才搜索召回
	"finding_check_history": true, // P19-8：复检台账只读查询，判断刚核过别重派，按需召回
	// worker · 确定性执行器（各有等价路径，实测 0 调用）
	"poc_scaffold":            true, // 模型自写 PoC 脚本
	"race_burst":              true, // 竞态用 Bash 并发脚本
	"read_output":             true, // 大输出回读用 SDK Read
	"passive_recon":           true, // 被动情报用 http_request 直连 crt.sh/RDAP
	"takeover_check":          true, // 接管判定用 http_request + 人工判据
	"replay_finding_evidence": true, // 机械重放，仅复核场景触发
	// 后渗透：只把 playbook 正文【未点名】的低频工具延迟召回；被点名的一律常驻——
	// 本文件顶部判据明确写了「prompt 未点名」才可 defer，否则出现「提示让用、工具
	// 列表里却没有」的割裂。实测教训：task25 全程用 record_fact 记后渗透成果，
	// postex 四表却全空，链停在入口——根因是 playbook 点名了 session_register /
	// cmd_record / credential_store / foothold_register / evasion_assert，它们却被 defer，
	// worker 搜不到就放弃了。这几个已常驻（DB 复核 deferred=f）；close/cleanup/loot/
	// status/channel 仍按需召回。2026-12-11 复核：工具常驻后仍有 record_fact 替代收证的
	// 倾向，已在 playbook 把 postex_cmd_record 定为产出主线，不再只靠"工具在列表里"。
	"postex_session_close":    true,
	"postex_foothold_cleanup": true,
	"postex_loot_record":      true,
	"postex_status":           true,
	"postex_channel_open":     true,
	"checkpoint_status":       true, // 低频，按需搜索召回
	"checkpoint_mark":         true,
}

// DefaultDeferredToolKeys 返回需一次性迁移（老库已有行）标记延迟的工具 key。
// 与 BuiltinToolSeeds 的 Deferred 字段同源，供服务端一次性迁移使用。
func DefaultDeferredToolKeys() []string {
	out := make([]string, 0, len(defaultDeferred))
	for k := range defaultDeferred {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BuiltinToolSeeds 把各 agent 的内置工具集去重合并成 seed 列表：同名工具（如 list_assets
// 多个 agent 都有）合成一条，Agents 取并集；defaultUnbound 里的工具则强制绑定为空。
//
// 目录完全由代码常量派生，与 DB 状态无关，因此进程内缓存一次；后台管理接口每次
// 请求都调它，重建一次要构造 6 份 ToolSet（实测 143µs）。返回切片浅拷贝，避免
// 调用方 append/重排污染缓存；Schema 只读（调用方只做 json.Marshal）。
var (
	builtinSeedsOnce  sync.Once
	builtinSeedsCache []ToolSeed
)

func BuiltinToolSeeds() []ToolSeed {
	builtinSeedsOnce.Do(func() { builtinSeedsCache = buildBuiltinToolSeeds() })
	return append([]ToolSeed(nil), builtinSeedsCache...)
}

func buildBuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "pentest"}

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // 入目录、可手动绑，但默认不给任何 agent（存 [] 而非 null，与其它工具一致）
		}
		out = append(out, ToolSeed{
			Key:      k,
			Desc:     a.tool.Description(),
			Schema:   a.tool.InputSchema(),
			Agents:   agents,
			Deferred: defaultDeferred[k],
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// 缺省入参 get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	// 默认值在装配期算一次：DecorateTool 每个 run 会包十几个工具，而 Call 是每轮
	// 都走的热路径，没理由在每次调用时重新遍历 schema 并 json.Marshal 默认值。
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema, defaults: scalarDefaults(schema)}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.CoreTool
	desc     string
	schema   map[string]any
	defaults map[string]json.RawMessage // 装配期预解好的标量默认值
}

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.defaults), tc)
}

// injectDefaults fills pre-extracted scalar defaults into the input JSON whenever
// the model omitted the field or left it empty/null. Structure (names/types/required)
// is untouched — only缺省值 are merged in.
func injectDefaults(in json.RawMessage, defs map[string]json.RawMessage) json.RawMessage {
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
