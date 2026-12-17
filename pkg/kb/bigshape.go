// Package kb 的 B 轨结果整形（省 token）。
//
// 大库原始表为「一 CVE × 一产品版本一行」的长表，热门 CVE 动辄几百行、几十 KB，
// 对挖洞决策的信息密度很低。这里把长表压成结构化摘要：影响面数字 + 按厂商聚合
// 的产品清单 + 少量原始样例。verbose 时仍可取全量。
//
// 设计原则（与 RAPIER "少于无" 一致）：
//   - 默认给「够做判断的最小集」：受影响厂商/产品清单是决策关键，逐版本号不是；
//   - 不丢可追溯性：保留 cpe 样例 + 精确计数，需要全量可 verbose；
//   - OSV summary==details 是大概率（实测 95%），重复字段直接省掉。
package kb

import "sort"

// ImpactSummary 是 CPE 影响面的压缩表示。
type ImpactSummary struct {
	CPETotal     int              `json:"cpe_total"`           // 原始 CPE 行数（精确）
	VendorCount  int              `json:"vendor_count"`        // 受影响厂商数
	ProductCount int              `json:"product_count"`       // 受影响产品数（vendor:product 去重）
	ByVendor     []VendorProducts `json:"by_vendor"`           // 按厂商聚合的产品清单
	Sample       []string         `json:"sample,omitempty"`    // 原始 CPE 样例（格式参考）
	Truncated    bool             `json:"truncated,omitempty"` // 产品清单是否被截断
}

// VendorProducts 是一个厂商及其受影响产品列表。
type VendorProducts struct {
	Vendor   string   `json:"vendor"`
	Products []string `json:"products"`
	Count    int      `json:"count"` // 该产品数（truncated 时 > len(Products)）
}

// RefGroup 是按来源聚类的参考链接。
type RefGroup struct {
	Source string   `json:"source"`
	Count  int      `json:"count"`
	URLs   []string `json:"urls"`
}

const (
	defaultProductCap = 40 // 默认最多展示的产品数（按厂商聚合后）
	refURLCapPerGroup = 6  // 每个来源最多保留几条 URL
	cpeSampleCap      = 3  // 原始 CPE 样例条数
)

// AggregateImpact 把 CPE 长表压成影响面摘要。
// productCap<=0 用默认；verbose=true 时不截断（ByVendor 含全部产品）。
func AggregateImpact(cpes []CveCpe, productCap int, verbose bool) ImpactSummary {
	out := ImpactSummary{CPETotal: len(cpes)}
	byVendor := map[string]map[string]struct{}{}
	for _, c := range cpes {
		v := c.Vendor
		if v == "" {
			v = "unknown"
		}
		p := c.Product
		if p == "" {
			p = "unknown"
		}
		if byVendor[v] == nil {
			byVendor[v] = map[string]struct{}{}
		}
		byVendor[v][p] = struct{}{}
	}
	out.VendorCount = len(byVendor)

	// 收集所有 (vendor, product)，按 (vendor, count desc, product) 稳定排序。
	type vp struct{ v, p string }
	var all []vp
	for v, prods := range byVendor {
		for p := range prods {
			all = append(all, vp{v, p})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v < all[j].v
		}
		return all[i].p < all[j].p
	})
	out.ProductCount = len(all)

	// 按厂商聚合展示，受产品上限约束。
	capN := productCap
	if capN <= 0 {
		capN = defaultProductCap
	}
	shown := 0
	group := map[string]*VendorProducts{}
	var order []string
	for _, x := range all {
		g := group[x.v]
		if g == nil {
			g = &VendorProducts{Vendor: x.v}
			group[x.v] = g
			order = append(order, x.v)
		}
		g.Count++
		if verbose || shown < capN {
			g.Products = append(g.Products, x.p)
			shown++
		} else {
			out.Truncated = true
		}
	}
	for _, v := range order {
		out.ByVendor = append(out.ByVendor, *group[v])
	}

	// 原始 CPE 样例（verbose 全给；否则只给几条作格式参考）。
	for i, c := range cpes {
		if !verbose && i >= cpeSampleCap {
			break
		}
		out.Sample = append(out.Sample, c.CPE)
	}
	return out
}

// CompactRefs 把参考链接按 source 聚类：同源合并计数，URL 限量。
// verbose=true 时保留全部 URL。
func CompactRefs(refs []CveRef, verbose bool) []RefGroup {
	bySource := map[string][]string{}
	var order []string
	for _, r := range refs {
		src := r.Source
		if src == "" {
			src = "other"
		}
		if _, ok := bySource[src]; !ok {
			order = append(order, src)
		}
		bySource[src] = append(bySource[src], r.URL)
	}
	// 大来源排前（exploit/补丁常来自同一权威源，先展示）。
	sort.SliceStable(order, func(i, j int) bool { return len(bySource[order[i]]) > len(bySource[order[j]]) })
	out := make([]RefGroup, 0, len(order))
	for _, src := range order {
		urls := bySource[src]
		g := RefGroup{Source: src, Count: len(urls)}
		lim := len(urls)
		if !verbose && lim > refURLCapPerGroup {
			lim = refURLCapPerGroup
		}
		g.URLs = append(g.URLs, urls[:lim]...)
		out = append(out, g)
	}
	return out
}

// CompactOsv 精简单条 OSV：summary==details 或 details 为空时省掉 details。
func CompactOsv(v OsvVuln) map[string]any {
	m := map[string]any{
		"oid": v.OID, "cve": v.CVE, "severity": v.Severity,
		"package": v.Package, "ecosystem": v.Ecosystem,
		"has_fix": v.HasFix,
	}
	if v.Summary != "" {
		m["summary"] = v.Summary
	}
	// details 只在与 summary 不同且非空时保留——实测 95% 重复。
	if v.Details != "" && v.Details != v.Summary {
		m["details"] = v.Details
	}
	if v.Aliases != "" {
		m["aliases"] = v.Aliases
	}
	return m
}
