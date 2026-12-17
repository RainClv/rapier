package agent

import (
	"fmt"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// 端点覆盖度块的渲染 + 「下一步去哪」的指向。
//
// 三个维度在 RAPIER 里各有账本，但从来没有摆在一起过：
//   - endpoint/parameter：`assets`(type=endpoint) 的 url/method/params（insert_assets 早已支持）；
//   - vuln-class：锚到该端点的 fact 的 `payload.phase`（P1-10 记账）；
//   - 「去了没去」：fact 锚点即已测（与资产覆盖度同口径）。
//
// 所以这里只做两件事：把账本压成规划者能一眼扫完的几行，再给一条具体指向。
// 不做「自动判定还差什么」的推理——那会把噪声当结论，而这块的价值恰恰是
// **让规划者看见自己的空白**，判断留给人/模型。

const (
	// 每轮最多展示的端点数与单行字段上限。实测最坏情况（长 url + 满参数 + 满手法）
	// 5 行实测 ≈1.2KB（长 url + 满参数 + 满手法），这是"能留在每轮态势里"的上限；
	// 再多就让模型自己去 list_untested_assets。
	endpointRowsShown  = 5
	endpointLabelMax   = 80 // e 字段的 url 上限
	endpointParamsCap  = 4  // 单端点最多展示的参数名
	endpointClassesCap = 4  // 单端点最多展示的手法
)

// endpointLabel 把端点压成一行：`METHOD url`。url 太长时保留尾部（路径是判别信息，
// 域名多是重复的前缀）。
func endpointLabel(method, url string, max int) string {
	if max <= 0 {
		max = 120
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "?"
	}
	u := strings.TrimSpace(url)
	if u == "" {
		u = "(无 url)"
	}
	if len(u) > max {
		u = "…" + u[len(u)-(max-1):]
	}
	return m + " " + u
}

// endpointBlock 渲染 `coverage.endpoints`。limit 控制展示行数（0 = 默认）。
func endpointBlock(cov *db.EndpointCoverage, limit int) map[string]any {
	if cov == nil {
		return nil
	}
	if limit <= 0 {
		limit = endpointRowsShown
	}
	rows := make([]map[string]any, 0, limit)
	for _, r := range cov.Rows {
		if len(rows) >= limit {
			break
		}
		m := map[string]any{
			"id":  r.AssetID,
			"e":   endpointLabel(r.Method, r.URL, endpointLabelMax),
			"f":   r.Facts,
			"v":   r.Findings,
			"new": !r.Tested,
		}
		if names := paramNames(r.Params, endpointParamsCap); len(names) > 0 {
			m["p"] = names
		}
		if cls := capStrings(r.Classes, endpointClassesCap); len(cls) > 0 {
			m["cls"] = cls
		}
		rows = append(rows, m)
	}
	out := map[string]any{
		"total":  cov.Total,
		"tested": cov.Tested,
		"rows":   rows,
		"note":   "端点账本：new=没有任何事实锚过；p=已登记参数；cls=已试过的手法（事实 phase）；f/v=锚定事实/漏洞数。只含已登记到资产图的端点。",
	}
	if cov.ParamRows == 0 {
		out["params_recorded"] = 0
	}
	if cov.Truncated {
		out["more"] = cov.Total - len(rows)
	}
	return out
}

func paramNames(ps []db.EndpointParam, max int) []string {
	if len(ps) == 0 || max <= 0 {
		return nil
	}
	out := make([]string, 0, max)
	seen := make(map[string]bool, len(ps))
	for _, p := range ps {
		n := strings.ToLower(strings.TrimSpace(p.Name))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
		if len(out) >= max {
			break
		}
	}
	return out
}

func capStrings(in []string, max int) []string {
	if len(in) == 0 {
		return nil
	}
	if max > 0 && len(in) > max {
		in = in[:max]
	}
	return in
}

// nextEndpointAction 给出一条具体指向：{"why","do"}。uncovered 是本轮 methodology
// 里还没覆盖的手法 id（按权重降序），用来挑"这个端点该补哪一类"。
//
// 规则是显式的、可解释的，按"信息量最大"的顺序取第一条命中：
//  1. 端点账本为空 → 先记账（否则接口级覆盖无从判断）；
//  2. 有端点登记但没有参数 → 先做参数发现（矩阵缺一维就等于没有矩阵）；
//  3. 有未测端点且带参数 → 打这个端点，并点名一个未覆盖手法；
//  4. 端点都碰过但仍有未覆盖手法 → 换手法重打最有价值的端点；
//  5. 都齐了 → 明说"端点层已覆盖"，把注意力推回资产/主机层。
func nextEndpointAction(cov *db.EndpointCoverage, uncovered []string) map[string]string {
	if cov == nil {
		return nil
	}
	if cov.Total == 0 {
		return map[string]string{
			"why": "任务已有探索事实，但范围内没有任何 endpoint 资产：接口级覆盖无法判断（纯 IP/端口任务可忽略此条）",
			"do":  "若本任务涉及 HTTP 接口：把枚举到的接口按 insert_assets(type=endpoint, url+method+params) 登记，否则只能反复打同一批页面",
		}
	}
	if cov.ParamRows == 0 {
		return map[string]string{
			"why": fmt.Sprintf("%d 个端点都没有参数记录，端点×参数矩阵缺一维", cov.Total),
			"do":  "对这些端点做参数发现（param-discovery：query/body/header/path），把参数按 insert_assets 的 params 字段补登记",
		}
	}
	// 3. 未测端点（优先带参数的）
	var pick *db.EndpointCoverageRow
	for i := range cov.Rows {
		if cov.Rows[i].Tested {
			continue
		}
		if pick == nil || len(cov.Rows[i].Params) > len(pick.Params) {
			pick = &cov.Rows[i]
		}
	}
	if pick != nil {
		cls := suggestClass(uncovered, pick.Classes)
		do := endpointLabel(pick.Method, pick.URL, 100)
		if names := paramNames(pick.Params, endpointParamsCap); len(names) > 0 {
			do += "（参数 " + strings.Join(names, "/") + "）"
		}
		if cls != "" {
			do += " → 建议手法：" + cls
		}
		return map[string]string{
			"why": "仍有未测端点，它已带参数但没有任何事实锚点",
			"do":  do,
		}
	}
	// 4. 全测过，但仍有手法没铺满：挑"还有没试过的手法"的端点里参数最多的那个。
	var (
		pick2   *db.EndpointCoverageRow
		pickCls string
	)
	for i := range cov.Rows {
		cls := suggestClass(uncovered, cov.Rows[i].Classes)
		if cls == "" {
			continue
		}
		if pick2 == nil || len(cov.Rows[i].Params) > len(pick2.Params) {
			pick2, pickCls = &cov.Rows[i], cls
		}
	}
	if pick2 != nil {
		return map[string]string{
			"why": "端点都已被事实锚过，但方法论仍有未覆盖手法",
			"do":  endpointLabel(pick2.Method, pick2.URL, 100) + " → 换手法重打：" + pickCls,
		}
	}
	return map[string]string{
		"why": "端点层已覆盖（全部被事实锚过，没有未覆盖手法的首选目标）",
		"do":  "不要重复打同一批接口：转向同主机其它端口/资产，或对已有漏洞做深入利用（提权/横向）",
	}
}

// suggestClass 从 uncovered（按权重序）里挑第一个"该端点还没试过"的手法。
// tried 为 nil 时不看已试集合；若全部都已试过则返回空串。
func suggestClass(uncovered []string, tried []string) string {
	seen := make(map[string]bool, len(tried))
	for _, t := range tried {
		seen[strings.ToLower(strings.TrimSpace(t))] = true
	}
	for _, u := range uncovered {
		c := strings.ToLower(strings.TrimSpace(u))
		if c == "" || seen[c] {
			continue
		}
		return c
	}
	return ""
}
