package agent

import (
	"sort"
	"strings"
)

// 端点面（observed endpoints）：把「记录代理实际抓到过的请求」汇总成一张端点清单，
// 注入 planner 态势。
//
// 为什么需要它——这是「没有 XML 接口就没有 XXE」这类判断的**唯一实测依据**：
//   - 资产表里的 endpoint 记录只有模型主动调 insert_assets 才有，实测跨库 0 条；
//     于是 planner 判断"本任务有没有上传点"时手上是空的，只能靠猜。
//   - 与此同时记录代理早就把每个请求的 host / method / 路径模板 / 请求 CT 写进了
//     exchanges 表。数据一直在，缺的只是汇总与投递。
//
// 与"排除方向"的区别（关键，别搞混）：
//   - 这里给的是**正向证据**：看到 multipart → 上传面存在；看到 text/xml → XML 面存在。
//     这类结论永远不会错，因为它是观察到的。
//   - 它**不能**用来排除：没看到 multipart 只说明"还没访问到上传点"，不等于没有。
//     枚举未完成时任何否定结论都是假的，而假阴性没有任何后续信号会纠正它。
//
// 所以 note 里必须写清"这不是全集"。少了这句，模型会把「没观察到」读成「不存在」，
// 永久绕开一个真实攻击面——这比不给这块数据更糟。

// ObservedEndpoint 是端点面的一行。字段名与 traffic.EndpointSurface 对齐，由 engine
// 转换后注入；agent 包不直接依赖 traffic（领域层不反向依赖存储子系统）。
type ObservedEndpoint struct {
	Method   string   `json:"method"`
	Template string   `json:"template"` // 归一化路径：/api/user/{id}
	ReqCT    string   `json:"req_ct"`   // 请求 Content-Type（已去 charset/boundary）
	RespCT   string   `json:"resp_ct"`  // 响应 Content-Type
	Params   []string `json:"params"`   // 查询参数名
	Hits     int      `json:"hits"`     // 该端点被抓到的请求数
}

// observedEndpointLimit 是注入态势的端点数上限。
//
// 12 条覆盖绝大多数目标的主攻击面（登录、查询、上传、管理接口），而全覆盖在
// 大范围任务里能到几百条——那会把态势撑爆却没多给信息。超出的只报计数，
// 让 planner 知道"还有更多"。
const observedEndpointLimit = 12

// ObservedEndpointFetchLimit 是 engine 向流量库预取的条数：比最终展示的
// observedEndpointLimit 大很多，留出重新排序的空间——SQL 只按命中次数取前 N，
// 而真正该展示的是「带查询参数 / 带非表单请求体」的端点，它们未必最高频
// （一个被反复请求的静态资源能轻松压过只用过两次的上传接口）。
//
// 静态资源已在 SQL 层剔除（traffic.EndpointSurface），所以这 120 条基本都是
// 真实端点：留这么大是为了让「只用过一次的上传接口」有机会进窗口——按命中次数
// 排序时它天然靠后，而它开启的整条上传链比高频列表接口值钱得多。
const ObservedEndpointFetchLimit = 120

// observedEndpointBlock 把端点面渲染成态势块。返回 nil 表示无数据（不占用上下文）。
//
// 排序：先按「有测点」再按命中次数。判据是"这个端点能不能打"——有查询参数或有
// 请求体的端点才有注入/上传面，一个命中 50 次的静态 GET /logo.png 不值得占位。
func observedEndpointBlock(rows []ObservedEndpoint) map[string]any {
	if len(rows) == 0 {
		return nil
	}
	// 先剔掉纯静态资源。它们没有参数、没有请求体，打不出任何东西，却常常是命中
	// 次数最高的一批（浏览器会把 logo/css/js 拉满），混进来白占位置和体积。
	// 判据刻意保守：只认「GET + 无查询参数 + 响应是图片/样式/脚本/字体」——
	// 拿不准的一律保留，漏掉一个真实端点比多留一条噪音代价大得多。
	kept := make([]ObservedEndpoint, 0, len(rows))
	for _, e := range rows {
		if !isStaticAsset(e) {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	// 稳定性：同权重下按 method+template 字典序，避免同一批数据两次渲染出不同顺序
	// （态势每轮重发，顺序抖动会让前缀缓存白失效）。
	sort.SliceStable(kept, func(i, j int) bool {
		pi, pj := endpointScore(kept[i]), endpointScore(kept[j])
		if pi != pj {
			return pi > pj
		}
		if kept[i].Template != kept[j].Template {
			return kept[i].Template < kept[j].Template
		}
		return kept[i].Method < kept[j].Method
	})
	hidden := 0
	if len(kept) > observedEndpointLimit {
		hidden = len(kept) - observedEndpointLimit
		kept = kept[:observedEndpointLimit]
	}
	out := make([]any, 0, len(kept))
	for _, e := range kept {
		m := map[string]any{"method": e.Method, "path": e.Template}
		if e.ReqCT != "" {
			m["req_ct"] = e.ReqCT
		}
		if len(e.Params) > 0 {
			m["params"] = e.Params
		}
		if e.Hits > 1 {
			m["hits"] = e.Hits
		}
		out = append(out, m)
	}
	blk := map[string]any{
		"shown": len(kept),
		"rows":  out,
		"note": "记录代理实测到的端点（属本任务资产，路径已归一）。req_ct=请求体格式、params=查询参数名——" +
			"这两个字段决定某个方向在本任务上有没有测点：有 multipart 才有上传面，请求体能是 xml 才有 XXE 面，" +
			"有参数才有注入面。**但这不是全集**：只含代理抓到过请求的端点，未出现可能只是还没访问到，" +
			"不能据此断言某方向不存在——否定结论必须自己发请求验证过才能下。",
	}
	if hidden > 0 {
		blk["hidden"] = hidden
	}
	return blk
}

// isStaticAsset 判断一个端点是否属于「纯静态资源」——没有参数、没有请求体，
// 访问它不会产生任何可测的攻击面。
//
// 只认最保守的形状：GET + 无查询参数 + 响应 Content-Type 是图片/样式/脚本/字体。
// 特别保留 GET + text/html（那是页面，往往带隐藏参数与表单）以及所有拿不准的
// 情况：误删一个真实端点的代价，远大于多留一条噪音。
func isStaticAsset(e ObservedEndpoint) bool {
	if !strings.EqualFold(e.Method, "GET") || len(e.Params) > 0 || e.ReqCT != "" {
		return false
	}
	ct := e.RespCT
	switch {
	case strings.HasPrefix(ct, "image/"),
		strings.HasPrefix(ct, "font/"),
		strings.HasPrefix(ct, "application/font"),
		strings.HasPrefix(ct, "application/x-font"),
		ct == "text/css",
		ct == "text/javascript",
		ct == "application/javascript",
		ct == "application/x-javascript":
		return true
	}
	return false
}

// endpointScore 给端点排优先级：有请求体的（能承载 XML/JSON/multipart 注入）最高，
// 其次有查询参数的（经典注入面），再次纯路径参数。命中次数只作为加分项，不能
// 让一个高频静态资源压过真正的业务端点。
//
// 权重取值不是随手定的：非表单请求体给 5 而不是 4，是为了压过「有查询参数且被
// 抓过多次」的端点（3+1=4）——上传接口往往只被请求过一次，但它开启的整条
// 上传→RCE 链比一个高频列表接口值钱得多，同分时字典序会把它挤到后面。
func endpointScore(e ObservedEndpoint) int {
	s := 0
	if e.ReqCT != "" && e.ReqCT != "application/x-www-form-urlencoded" {
		s += 5
	} else if e.ReqCT != "" {
		s += 2
	}
	if len(e.Params) > 0 {
		s += 3
	}
	if e.Hits > 1 {
		s++
	}
	return s
}
