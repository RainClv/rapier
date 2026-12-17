package server

// 漏洞情报「一键拉取最新」：后端直接调 NVD / OSV 官方 API 拉最近 N 天的 CVE，
// 归一化后写入增量情报层。前端只需点一个按钮，无需 Python / token / 命令行。
//
// 出网走 guardedEgressClient（SSRF 防护 + 全局代理），与项目其它出网点一致。
// NVD key 可选：环境变量 NVD_API_KEY；无 key 也可用，只是限流更严（脚本已控制节奏）。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/kb"
)

const (
	nvdEndpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	osvBulkURL  = "https://api.osv.dev/v1/querybulk"
	nvdPageSize = 2000
	maxFetchNVD = 5000 // 单次拉取上限，防止按钮一次拉爆
)

type intelFetchResult struct {
	OK        bool   `json:"ok"`
	Check     bool   `json:"check,omitempty"`    // true=只检查不写入
	Fetched   int    `json:"fetched"`            // 从 NVD 拉到的 CVE 数
	Available int    `json:"available"`          // 其中本地尚无的条数（检查更新用）
	Upserted  int    `json:"upserted"`           // 实际写入增量层的条数
	Days      int    `json:"days"`
	Source    string `json:"source"`
	LastSync  string `json:"last_sync,omitempty"`
	FetchedAt string `json:"fetched_at"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// kbIntelFetch 实现 POST /api/kb/intel/fetch。
// body: {"days": 7, "source": "all"|"nvd"|"osv"}，缺省 days=7 / source=all。
func (s *Server) kbIntelFetch(w http.ResponseWriter, r *http.Request) {
	if !kb.IntelEnabled() {
		writeErr(w, http.StatusServiceUnavailable, "增量情报层未启用（检查 data/kb/big 写权限或 RAPIER_KB_INTEL_DB）")
		return
	}
	var body struct {
		Days   int    `json:"days"`
		Source string `json:"source"`
		Check  bool   `json:"check"` // true=只检查有多少新情报，不写入
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err != io.EOF {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if body.Days <= 0 {
		body.Days = 7
	}
	if body.Days > 90 {
		body.Days = 90
	}
	if body.Source == "" {
		body.Source = "all"
	}
	if body.Source != "all" && body.Source != "nvd" && body.Source != "osv" {
		writeErr(w, http.StatusBadRequest, "source 必须是 all / nvd / osv")
		return
	}

	res, err := s.fetchIntel(r.Context(), body.Days, body.Source, body.Check)
	if err != nil {
		res.Error = err.Error()
		writeJSON(w, http.StatusOK, res) // 拉取失败也回 200 + error，前端据此 toast
		return
	}
	res.OK = true
	res.Check = body.Check
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) fetchIntel(ctx context.Context, days int, source string, check bool) (*intelFetchResult, error) {
	now := time.Now().UTC()
	start := now.AddDate(0, 0, -days)
	res := &intelFetchResult{
		Days: days, Source: source, FetchedAt: now.Format(time.RFC3339), Check: check,
	}

	// OSV 单源没有「按发布日期批量查」端点，直接给提示，不出网、也不碰代理配置。
	if source == "osv" {
		res.Hint = "OSV 需先由 NVD 产出 CVE 列表再反查包信息，请选择「全部」源。"
		return res, nil
	}

	client := guardedEgressClient(s.m.GlobalProxy())
	var items []kb.IntelItem
	if source == "all" || source == "nvd" {
		nvdItems, err := fetchNVD(ctx, client, start, now)
		if err != nil {
			return res, err
		}
		items = append(items, nvdItems...)
		res.Fetched = len(nvdItems)
	}
	// 用已拉到的 CVE 反查 OSV，补齐开源包名/生态（best-effort）。
	if len(items) > 0 {
		fetchOSVEnrich(ctx, client, items) // best-effort，失败不阻断
	}
	items = mergeIntelItems(items)

	// 检查更新：只算本地缺多少条，不写库、不动 last_sync。
	if check {
		ids := make([]string, 0, len(items))
		for _, it := range items {
			ids = append(ids, it.CVE)
		}
		existing, err := kb.IntelExistingCount(ids)
		if err != nil {
			return res, err
		}
		res.Available = len(ids) - existing
		if res.Available > 0 {
			res.Hint = fmt.Sprintf("窗口内发现 %d 条本地尚无的新情报，点「更新到最新」写入。", res.Available)
		} else {
			res.Hint = "已是最新：窗口内的 CVE 本地都已收录。"
		}
		return res, nil
	}

	stamp := now.Format(time.RFC3339)
	if len(items) > 0 {
		n, err := kb.IntelUpsertBatch(items)
		if err != nil {
			return res, fmt.Errorf("写入增量层失败: %w", err)
		}
		res.Upserted = n
		if err := kb.IntelSetMeta("last_sync", stamp); err != nil {
			return res, fmt.Errorf("写入同步时间失败: %w", err)
		}
		res.LastSync = stamp
	} else {
		res.Hint = "窗口内没有拉到新 CVE，可加大天数或稍后重试（NVD 无 key 时限流可能返回空）。"
	}
	return res, nil
}

// fetchNVD 按发布窗口分页拉取 NVD CVE。
func fetchNVD(ctx context.Context, client *http.Client, start, end time.Time) ([]kb.IntelItem, error) {
	apiKey := os.Getenv("NVD_API_KEY")
	var out []kb.IntelItem
	idx := 0
	for idx < maxFetchNVD {
		q := url.Values{}
		q.Set("pubStartDate", start.Format("2006-01-02T15:04:05.000"))
		q.Set("pubEndDate", end.Format("2006-01-02T15:04:05.000"))
		q.Set("resultsPerPage", fmt.Sprint(nvdPageSize))
		q.Set("startIndex", fmt.Sprint(idx))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nvdEndpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if apiKey != "" {
			req.Header.Set("apiKey", apiKey)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("请求 NVD 失败: %s", safeEgressErr(err))
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("NVD 返回 HTTP %d：%s（无 key 时限流常见，设 NVD_API_KEY 可提速）",
				resp.StatusCode, strings.TrimSpace(string(body))[:min(200, len(body))])
		}
		if err != nil {
			return nil, err
		}
		var payload struct {
			TotalResults    int `json:"totalResults"`
			Vulnerabilities []struct {
				CVE json.RawMessage `json:"cve"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, fmt.Errorf("解析 NVD 响应失败: %w", err)
		}
		for _, v := range payload.Vulnerabilities {
			if it, ok := parseNVDCVE(v.CVE); ok {
				out = append(out, it)
			}
		}
		idx += len(payload.Vulnerabilities)
		if len(payload.Vulnerabilities) == 0 || idx >= payload.TotalResults {
			break
		}
		// NVD 公开 API 限流：无 key 约 5 请求/30s，有 key 约 50 请求/30s。
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(6 * time.Second):
		}
	}
	return out, nil
}

func parseNVDCVE(raw json.RawMessage) (kb.IntelItem, bool) {
	var c struct {
		ID          string `json:"id"`
		Published   string `json:"published"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics struct {
			CVSSMetricV31 []cvssMetric `json:"cvssMetricV31"`
			CVSSMetricV30 []cvssMetric `json:"cvssMetricV30"`
			CVSSMetricV2  []cvssMetric `json:"cvssMetricV2"`
		} `json:"metrics"`
		Weaknesses []struct {
			Description []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"description"`
		} `json:"weaknesses"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.ID == "" {
		return kb.IntelItem{}, false
	}
	summary := ""
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			summary = d.Value
			break
		}
	}
	if summary == "" && len(c.Descriptions) > 0 {
		summary = c.Descriptions[0].Value
	}
	sev, vector, score := "", "", 0.0
	for _, arr := range [][]cvssMetric{c.Metrics.CVSSMetricV31, c.Metrics.CVSSMetricV30, c.Metrics.CVSSMetricV2} {
		if len(arr) > 0 {
			sev = arr[0].CVSSData.BaseSeverity
			if sev == "" {
				sev = arr[0].BaseSeverity
			}
			vector, score = arr[0].CVSSData.VectorString, arr[0].CVSSData.BaseScore
			break
		}
	}
	cwe := ""
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") {
				cwe = d.Value
				break
			}
		}
		if cwe != "" {
			break
		}
	}
	refs := make([]string, 0, len(c.References))
	for _, rr := range c.References {
		if rr.URL != "" {
			refs = append(refs, rr.URL)
		}
	}
	if len(refs) > 20 {
		refs = refs[:20]
	}
	return kb.IntelItem{
		CVE: c.ID, Summary: summary, Severity: strings.ToUpper(sev),
		CVSSVector: vector, CVSSScore: score, CWE: cwe,
		References: refs, Published: c.Published[:min(10, len(c.Published))], Source: "nvd",
	}, true
}

type cvssMetric struct {
	BaseSeverity string     `json:"baseSeverity"`
	CVSSData     cvssData   `json:"cvssData"`
}
type cvssData struct {
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
}

// fetchOSVEnrich 用已拉到的 CVE 反查 OSV，把包名/生态补进对应条目（best-effort）。
func fetchOSVEnrich(ctx context.Context, client *http.Client, items []kb.IntelItem) {
	byCVE := make(map[string]*kb.IntelItem, len(items))
	ids := make([]string, 0, len(items))
	for i := range items {
		byCVE[items[i].CVE] = &items[i]
		ids = append(ids, items[i].CVE)
	}
	for i := 0; i < len(ids); i += 1000 {
		end := min(i+1000, len(ids))
		payload, _ := json.Marshal(map[string]any{"ids": ids[i:end]})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvBulkURL, strings.NewReader(string(payload)))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return
		}
		var osvResp struct {
			Results []struct {
				Vuln json.RawMessage `json:"vuln"`
			} `json:"results"`
		}
		if json.Unmarshal(body, &osvResp) != nil {
			return
		}
		for _, r := range osvResp.Results {
			cve, products, ecos := parseOSVVuln(r.Vuln)
			if cve == "" {
				continue
			}
			if it := byCVE[cve]; it != nil {
				it.Products = uniqAppend(it.Products, products)
				it.Vendors = uniqAppend(it.Vendors, ecos)
			}
		}
	}
}

func parseOSVVuln(raw json.RawMessage) (string, []string, []string) {
	var v struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return "", nil, nil
	}
	cve := ""
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			cve = a
			break
		}
	}
	if cve == "" && strings.HasPrefix(v.ID, "CVE-") {
		cve = v.ID
	}
	var prods, ecos []string
	for _, a := range v.Affected {
		if a.Package.Name != "" {
			prods = append(prods, a.Package.Name)
		}
		if a.Package.Ecosystem != "" {
			ecos = append(ecos, a.Package.Ecosystem)
		}
	}
	return cve, prods, ecos
}

func uniqAppend(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, x := range append(append([]string{}, a...), b...) {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}

// mergeIntelItems 按 CVE 去重（这里 NVD 单源，主要防同编号重复行）。
func mergeIntelItems(items []kb.IntelItem) []kb.IntelItem {
	by := make(map[string]kb.IntelItem, len(items))
	var order []string
	for _, it := range items {
		if _, ok := by[it.CVE]; !ok {
			order = append(order, it.CVE)
			by[it.CVE] = it
			continue
		}
		cur := by[it.CVE]
		cur.Products = uniqAppend(cur.Products, it.Products)
		cur.Vendors = uniqAppend(cur.Vendors, it.Vendors)
		by[it.CVE] = cur
	}
	sort.Strings(order)
	out := make([]kb.IntelItem, 0, len(order))
	for _, cve := range order {
		out = append(out, by[cve])
	}
	return out
}
