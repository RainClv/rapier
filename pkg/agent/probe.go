package agent

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 测点签名表：把「某个方向要有测点，端点面上得长什么样」变成**代码里的确定性判据**。
//
// 为什么需要它（这是 3.11~3.14 系列的收口）：
//
//	3.11 把方法学清单从 23 项扩到 33 项、把 phase 与 skill 从 1:1 改成 1:N；
//	3.13 把记录代理实测到的端点面（method/path/req_ct/params）送给 planner。
//	但从「端点面」到「哪些方向在本任务上有测点」这一步，仍然是**模型自己在脑子里
//	做匹配**：33 个 phase × 十几个端点 × 四个字段，要判断「有没有 multipart」、
//	「有没有 xml 请求体」、「参数名里有没有 id」——这是确定性匹配工作，交给模型
//	既不可靠（漏判=永久绕开真实攻击面）又费 token。
//
//	用户已经确认过前提：「没有 XML 接口就没有 XXE，没有上传点就没有文件上传是
//	没问题的」——**方向适用性由资产面判断是对的**。本文件就是把这个判断从模型
//	手里拿过来、由代码做掉，模型只读结论。
//
// 铁律一：**只给正向证据，永不排除**。
//
//	本表能回答「这个方向在已观测端点面上【有】测点吗」，能回答不了「【没有】
//	测点」。因为 observed_endpoints 不是全集——没出现只说明还没访问到。任何
//	据此断言「本任务没有上传面」的做法都会让模型永久绕开真实攻击面，而这比
//	不给数据更糟。所以：planner 侧只看到「这些方向有测点」，看不到「这些方向
//	没测点」；worker 侧只拿到本方向的具体端点，不拿到否定结论。
//
// 铁律二：**无法从端点面判定的方向就不进表**。
//
//	业务逻辑漏洞要看业务语义、CORS 要看响应头（端点面里没有响应头）、请求走私
//	要看协议解析差异、子域接管要看 DNS——这些在端点面上没有可观测特征，硬凑
//	一个弱判据只会制造假阳性（"有测点"→派了却打不动）。它们不出现在 probed 里，
//	等同于「本表不表态」，而不是「判为没有」。

// probeSpec 描述一个方向要有测点，端点面上得满足什么条件。
//
// 同一 phase 的多个条件之间是**或**关系：任一条件命中即认为该端点对该方向
// 有测点。取「或」而不是「与」是因为测点判据本质是「存在一种可打的位置」。
type probeSpec struct {
	// phase 是方法学清单里的 id（与 methodology_phases 一致）。
	phase string
	// reqCTAny：请求 Content-Type 含任一子串即命中（请求侧 CT 决定「能往
	// 请求体里塞什么」——这是 XML 面 / multipart 上传面的唯一可靠判据）。
	reqCTAny []string
	// respCTAny：响应 Content-Type 含任一子串即命中。
	respCTAny []string
	// paramAny：查询参数名命中任一即命中（参数名是注入面的直接证据）。
	// 短词走词边界、长词走子串，见 paramMatches。
	paramAny []string
	// pathAny：路径命中任一即命中（GraphQL、登录面这类靠路径认）。
	// 走「段首匹配」，见 pathMatches。
	pathAny []string
	// needParams：只要端点带查询参数就算有测点（通用注入面）。
	needParams bool
	// broad 标记「宽判据」方向：判据几乎恒成立（任何带参数的端点都能测注入），
	// 作为 planner 侧的筛选信号没有区分度。宽判据只进 worker 侧的具体测点，
	// 不进 planner 的 probe 列表（见 probeBlock）。
	broad bool
}

// probeSpecs 是测点签名表。顺序即输出顺序（probed 列表按它排），保持稳定，
// 以免同一批数据两次渲染出不同顺序——态势每轮重发，顺序抖动会作废前缀缓存。
//
// 每个条目的判据选择都遵循同一个原则：**只用端点面上真正观测得到的字段**
// （method / path / req_ct / resp_ct / params），不猜业务语义。
var probeSpecs = []probeSpec{
	// —— 有专属请求体格式的方向：判据最硬 ——
	{phase: "file-upload", reqCTAny: []string{"multipart"}},
	{phase: "xxe", reqCTAny: []string{"xml"}, respCTAny: []string{"xml"}},
	{phase: "deserialization", reqCTAny: []string{"octet-stream", "java-serialized", "x-java"}},

	// —— 有专属路径的方向 ——
	{phase: "graphql", pathAny: []string{"graphql"}},
	{phase: "websocket", pathAny: []string{"websocket", "socket.io", "ws"}},

	// —— 登录面 / 令牌面：三个方向共用登录路径，但**参数判据各不相同**，
	// 否则三者会同时命中、probe 列表里出现三行同义项，等于没筛。
	{phase: "auth-bypass",
		pathAny:  []string{"login", "signin", "sign-in", "auth", "oauth", "sso"},
		paramAny: []string{"password", "passwd", "pwd", "username", "user", "account", "credential"}},
	{phase: "weak-cred",
		pathAny:  []string{"login", "signin", "sign-in", "auth", "oauth", "sso"},
		paramAny: []string{"password", "passwd", "pwd", "username", "account", "credential", "admin", "demo", "test"}},
	{phase: "session-abuse",
		pathAny:  []string{"login", "signin", "auth", "oauth", "sso", "token", "session", "jwt"},
		paramAny: []string{"token", "session", "sid", "jwt", "cookie", "csrf"}},

	// —— 参数名能认出对象的越权面 ——
	{phase: "idor", paramAny: []string{"id", "uid", "uuid", "no", "num", "order", "user", "group", "project", "file"}},

	// —— 参数名能认出目的地的方向 ——
	{phase: "ssrf", paramAny: []string{"url", "uri", "host", "domain", "webhook", "callback", "image", "img", "avatar", "proxy", "fetch", "site", "target"}},
	{phase: "open-redirect", paramAny: []string{"url", "redirect", "next", "return", "goto", "target", "callback", "continue", "dest", "redir"}},
	{phase: "crlf", paramAny: []string{"url", "redirect", "file", "filename", "domain", "host", "email", "subject"}},
	{phase: "path-traversal", paramAny: []string{"file", "path", "doc", "dir", "folder", "attachment", "download", "template"}},

	// —— 宽判据：判据几乎恒成立，作为筛选信号没有区分度 ——
	// 「有查询参数就能测注入」对吗？对——但它对**每一个**带参数的端点都成立，
	// 于是 probe 列表里会常年挂着 sqli/xss/cmdi/ssti/nosql/hpp/api-abuse 七行，
	// 把真正的信号（上传面、XML 面、越权面、目的地参数）挤到列表尾部。
	// 所以它们只进 worker 侧的具体测点（worker 拿到"哪些端点带参数"确实有用），
	// 不进 planner 侧的 probe 列表。prototype-pollution 同理：JSON 请求体
	// 几乎覆盖所有 POST API，它证明不了任何原型链风险。
	{phase: "prototype-pollution", reqCTAny: []string{"json"}, broad: true},
	{phase: "sqli", needParams: true, broad: true},
	{phase: "nosql", needParams: true, broad: true},
	{phase: "xss", needParams: true, broad: true},
	{phase: "hpp", needParams: true, broad: true},
	{phase: "cmdi", needParams: true, broad: true},
	{phase: "ssti", needParams: true, broad: true},
	{phase: "api-abuse", needParams: true, broad: true},
}

// paramMatches 判断参数名是否命中关键词。
//
// **短词（≤3 字符）走词边界，长词走子串**。这条分界是必须的：
//   - 'id' 按子串匹配会命中 valid / void / grid —— 这些参数与对象标识毫无关系，
//     却会让 idor 被判成"有测点"，planner 于是把越权排到前面去派；
//   - 'no' 会命中 notification、'url' 会命中 urls、'user' 会命中 userid。
//
// 词边界匹配下，id / user_id / order_id / no / order_no 照样命中，
// valid / notification / userid 不再误伤。
//
// 长词（order / username / callback / avatar…）保持子串匹配：它们的形态千变万化
// （orderId / order_id / orderNo），词边界会漏掉大半，而漏判的代价是让一个
// 真实攻击面不被看见。
func paramMatches(param, kw string) bool {
	if kw == "" {
		return false
	}
	if len(kw) > 3 {
		return strings.Contains(param, kw)
	}
	return matchKeyword(param, kw)
}

// pathMatches 判断路径是否命中关键词：**段首匹配**——关键词必须出现在路径的
// 一个片段开头（前面是 '/'、'-' 或字符串起点），且后面不紧跟字母数字。
//
// 为什么不用朴素子串：'auth' 是 '/api/authorize' 的前缀、'ws' 是 '/api/news'
// 的中段。朴素子串会把它们全判成认证面 / WebSocket 面，planner 于是优先去派
// 一个根本没有登录面或 ws 端点的方向。段首匹配下 '/api/login'、
// '/api/oauth/callback'、'/api/ws'、'/api/socket.io' 照样命中，
// '/api/author'、'/api/news' 不再误伤。
func pathMatches(path, kw string) bool {
	if kw == "" {
		return false
	}
	from := 0
	for {
		i := strings.Index(path[from:], kw)
		if i < 0 {
			return false
		}
		abs := from + i
		beforeOK := abs == 0 || path[abs-1] == '/' || path[abs-1] == '-'
		after := abs + len(kw)
		afterOK := after >= len(path) || !isAlnumByte(path[after])
		if beforeOK && afterOK {
			return true
		}
		from = abs + 1
	}
}

// probeSpecFor 返回某个 phase 的测点签名；没有签名 = 本表对该方向不表态。
func probeSpecFor(phase string) (probeSpec, bool) {
	phase = normalizePhase(phase)
	for _, s := range probeSpecs {
		if s.phase == phase {
			return s, true
		}
	}
	return probeSpec{}, false
}

// matches 判断一个端点是否构成该方向的测点。
//
// 判据一律用**子串包含**，不做精确相等：参数名与 CT 的实际形态千变万化
// （orderId / order_id / userId / user-id 都该被认成对象标识），精确匹配会漏掉
// 大半真实情况——漏判的代价是让一个真实攻击面不被看见。
//
// 例外是**短词**：id / no / url / ws 这类按子串匹配会大面积误伤
// （valid、notification、author、news），它们改走词边界 / 段首匹配——
// 见 paramMatches 与 pathMatches。
func (s probeSpec) matches(e ObservedEndpoint) bool {
	if s.needParams && len(e.Params) > 0 {
		return true
	}
	reqCT := strings.ToLower(e.ReqCT)
	for _, k := range s.reqCTAny {
		if k != "" && strings.Contains(reqCT, k) {
			return true
		}
	}
	respCT := strings.ToLower(e.RespCT)
	for _, k := range s.respCTAny {
		if k != "" && strings.Contains(respCT, k) {
			return true
		}
	}
	path := strings.ToLower(e.Template)
	for _, k := range s.pathAny {
		if pathMatches(path, k) {
			return true
		}
	}
	for _, p := range e.Params {
		lp := strings.ToLower(p)
		for _, k := range s.paramAny {
			if paramMatches(lp, k) {
				return true
			}
		}
	}
	return false
}

// probeEndpointsFor 返回能承载该 phase 的实测端点（按打分序，取前 limit 条）。
//
// 供 worker 用：worker 领到「测文件上传」这条意图时，不必自己重新枚举端点找
// 上传入口——直接拿到「POST /api/upload（multipart）」。省下的是整轮枚举的
// token 与时间，而这条意图的价值恰恰在后面那步。
func probeEndpointsFor(phase string, rows []ObservedEndpoint, limit int) []ObservedEndpoint {
	spec, ok := probeSpecFor(phase)
	if !ok {
		return nil
	}
	out := make([]ObservedEndpoint, 0, len(rows))
	for _, e := range rows {
		if spec.matches(e) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := endpointScore(out[i]), endpointScore(out[j])
		if pi != pj {
			return pi > pj
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Method < out[j].Method
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// probedPhases 返回在已观测端点面上**有测点**的方向 id。
//
// 只返回正向结论：一个方向没有出现在这里，既不代表它没有测点、也不代表它
// 不值得做——只代表「在目前观测到的端点面上没看到它的测点」。调用方必须把
// 这层含义原样传达给模型，不能反过来说「不在列表=没测点」。
//
// 顺序按 probeSpecs 的声明序（稳定），不是按命中数——命中数每轮都在变，用它
// 排序会让列表顺序抖动，作废 prompt 前缀缓存。
//
// includeBroad=false 时跳过宽判据方向（判据几乎恒成立、作为筛选信号没有区分度），
// 用于 planner 侧的 probe 块；worker 侧按具体 phase 取端点，不走这个列表。
// ProbedPhases 是 probedPhases 的导出包装，供 HTTP 层（入口画像接口）复用同一套判据。
// 语义与内部版本一致：返回的是「本端点面上存在测点」的正向证据，不是排除清单。
func ProbedPhases(rows []ObservedEndpoint) []string {
	return probedPhases(rows, false)
}

func probedPhases(rows []ObservedEndpoint, includeBroad bool) []string {
	if len(rows) == 0 {
		return nil
	}
	out := make([]string, 0, len(probeSpecs))
	for _, s := range probeSpecs {
		if s.broad && !includeBroad {
			continue
		}
		for _, e := range rows {
			if s.matches(e) {
				out = append(out, s.phase)
				break
			}
		}
	}
	return out
}

// probeNote 是这个块的固定说明文案。它每轮重复发送，所以必须**短**且**稳定**：
// 文案一改就作废前缀缓存里后面所有内容。语义只写一件事——这是正向证据，
// 不是排除清单。
const probeNote = "本任务已观测到的端点面上【存在测点】的手法（代码按请求体格式/参数名/路径判定）：" +
	"这些方向在本任务上有可打的位置，优先派它们，并带上具体端点。" +
	"**这是正向证据，不是排除清单**：没列出来的方向不代表没有测点，只代表" +
	"目前观测到的端点面上还没看到它的测点——否定结论必须自己发请求验证过才能下。"

// probeBlock 渲染 planner 侧的测点结论块。返回 nil 表示没有可说的。
//
// 只列「有测点」的方向，不列「没测点」的：后者既费 token，又极易被读成排除
// 依据（进而让模型永久绕开真实攻击面）。这是本块最重要的语义约束。
//
// uncovered 是方法学清单里**尚无结论**的方向 id（已按价值排序）。只保留其中
// 有测点的那些，顺序沿用 uncovered —— planner 看到的顺序就是「先打哪个」，
// 不用它自己再排一次；而且 uncovered 顺序只随覆盖状态变化、相对稳定，
// 不会像「按命中数排」那样每轮抖动、作废前缀缓存。
//
// 宽判据方向（broad：任何带参数的端点都能测注入那一类）**不进这个块**：
// 它们几乎恒成立，列进来会把真正的信号挤到列表末尾。它们只进 worker 侧的
// 具体测点——worker 拿到「哪些端点带参数」确实有用，planner 拿到则只是噪音。
//
// uncovered 为空 = 清单上每项都已有结论 = 没有该提示的新增价值 → 返回 nil。
func probeBlock(rows []ObservedEndpoint, uncovered []string) map[string]any {
	if len(rows) == 0 || len(uncovered) == 0 {
		return nil
	}
	probed := make(map[string]bool, len(probeSpecs))
	for _, p := range probedPhases(rows, false) {
		probed[p] = true
	}
	kept := make([]string, 0, len(uncovered))
	for _, u := range uncovered {
		u = normalizePhase(u)
		if probed[u] {
			kept = append(kept, u)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return map[string]any{
		"note":   probeNote,
		"phases": kept,
	}
}

// probePointsLimit 是 worker 侧「本方向测点端点」的数量上限。
//
// 6 条足够：worker 拿到的是「可打位置」，不是「全部资产」——它的职责是把一条
// 方向挖到底，不是把端点清单读一遍。上限再高也只是把 planner 侧的端点表在
// worker 上下文里重抄一遍，纯浪费。
const probePointsLimit = 6

// probePointsForIntent 渲染 worker 侧「本方向的具体测点」块。返回空串表示不注入。
//
// 这是本文件对 worker 的价值交付：worker 领到「测文件上传」这条意图时，本来要
// 自己枚举端点、认出哪个是上传入口（找 multipart 请求体、或路径含 upload）——
// 那是整轮枚举的 token 与时间，而这轮枚举的价值恰恰在后面「打」的那一步。
//
// 只给测点、只给正向结论：不给「本方向没有测点」，那会把 worker 引向
// 「那就换方向」的放弃，而实测端点面根本不是全集。
func probePointsForIntent(intent *db.Node, resolver func() []ObservedEndpoint) string {
	if intent == nil || resolver == nil {
		return ""
	}
	var p struct {
		Phase   string `json:"phase"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return ""
	}
	phase := normalizePhase(p.Phase)
	if phase == "" {
		phase = inferPhase(p.Summary)
	}
	if phase == "" {
		return ""
	}
	rows := resolver()
	if len(rows) == 0 {
		return ""
	}
	eps := probeEndpointsFor(phase, rows, probePointsLimit)
	if len(eps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【本方向已观测到的可打位置（代码按端点面判定，直接下手，别再自己枚举）】：\n")
	for _, e := range eps {
		b.WriteString("- " + e.Method + " " + e.Template)
		var attrs []string
		if e.ReqCT != "" {
			attrs = append(attrs, "请求体 "+e.ReqCT)
		}
		if len(e.Params) > 0 {
			attrs = append(attrs, "参数 "+strings.Join(e.Params, ","))
		}
		if e.RespCT != "" {
			attrs = append(attrs, "响应 "+e.RespCT)
		}
		if len(attrs) > 0 {
			b.WriteString("（" + strings.Join(attrs, "；") + "）")
		}
		b.WriteString("\n")
	}
	b.WriteString("以上是本任务**已观测到**的位置，不等于全部——它们属于任务资产面，与本意图锚定的资产" +
		"未必一一对应，自行取舍；发现新的入口照常记 fact。")
	return b.String()
}
