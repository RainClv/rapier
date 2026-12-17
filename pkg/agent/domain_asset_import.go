package agent

// P16-4：资产清单的确定性解析层。
//
// 与 import_scan 同一纪律：只解析、不写图。输出 assets[] 必须交 insert_assets
// 落图，保住资产闸门与 provenance；自保护判定留在 insert_assets，本工具不预先
// 过滤——「先过滤再落图」会让模型以为白名单是解析层给的，掩盖真实闸门。

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	defaultAssetImportLimit = 200
	maxAssetImportLimit     = 1000
)

// importedAsset 与 insert_assets 入参同构，解析结果可直接交给它落图。
type importedAsset struct {
	Type        string `json:"type"`
	Domain      string `json:"domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Port        int    `json:"port,omitempty"`
	Method      string `json:"method,omitempty"`
	AppName     string `json:"app_name,omitempty"`
}

type parsedAssetImport struct {
	Assets    []importedAsset `json:"assets"`
	Total     int             `json:"total"`
	Unique    int             `json:"unique"`
	Skipped   int             `json:"skipped"`
	Truncated bool            `json:"truncated"`
	ByType    map[string]int  `json:"by_type"`
}

// validDomain 只认字面合法的主机名，不做语义推断（不查 DNS、不猜根域）。
func validDomain(s string) bool {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if len(s) < 3 || len(s) > 253 || strings.ContainsAny(s, " \t/:@?#") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 63 {
			return false
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// inferAsset 按字面形态推断类型：URL→service，IP/IP:port→ip/service，域名→subdomain。
// 推断不出来就跳过，不把自由文本硬塞进资产图。
func inferAsset(raw string) (importedAsset, bool) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.HasPrefix(v, "#") {
		return importedAsset{}, false
	}
	if u, err := url.Parse(v); err == nil {
		if (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return importedAsset{Type: "service", URL: v}, true
		}
	}
	if host, port, err := net.SplitHostPort(v); err == nil {
		if p, perr := strconv.Atoi(port); perr == nil && p > 0 && p < 65536 {
			switch {
			case net.ParseIP(host) != nil:
				return importedAsset{Type: "service", IP: host, Port: p, ServiceName: "tcp"}, true
			case validDomain(host):
				return importedAsset{Type: "service", Domain: strings.ToLower(host), Port: p, ServiceName: "tcp"}, true
			}
		}
	}
	if net.ParseIP(v) != nil {
		return importedAsset{Type: "ip", IP: v}, true
	}
	if validDomain(v) {
		return importedAsset{Type: "subdomain", Domain: strings.ToLower(v)}, true
	}
	return importedAsset{}, false
}

// normalizeImportedAsset 补齐显式字段与推断字段的合并，并校验组合是否够落图。
func normalizeImportedAsset(a importedAsset) (importedAsset, bool) {
	typ := strings.ToLower(strings.TrimSpace(a.Type))
	switch typ {
	case "root_domain", "subdomain":
		if a.Domain == "" {
			return a, false
		}
		a.Type = typ
	case "ip":
		if net.ParseIP(a.IP) == nil {
			return a, false
		}
		a.Type = "ip"
	case "app":
		if strings.TrimSpace(a.AppName) == "" {
			return a, false
		}
		a.Type = "app"
	case "endpoint":
		if a.URL == "" || a.Method == "" {
			return a, false
		}
		a.Type = "endpoint"
		a.Method = strings.ToUpper(a.Method)
	case "service":
		if a.URL != "" {
			a.Type = "service"
			return a, true
		}
		if a.Port <= 0 || a.Port > 65535 || (a.IP == "" && a.Domain == "") {
			return a, false
		}
		if a.ServiceName == "" {
			a.ServiceName = "tcp"
		}
		a.Type = "service"
	default:
		// 没有 type 时按最具体的字段推断，显式字段优先保留。
		raw := a.URL
		if raw == "" {
			raw = a.IP
		}
		if raw == "" {
			raw = a.Domain
		}
		if raw == "" {
			raw = a.AppName
		}
		inf, ok := inferAsset(raw)
		if !ok {
			return a, false
		}
		if a.IP != "" && inf.IP == "" {
			inf.IP = a.IP
		}
		if a.Domain != "" && inf.Domain == "" {
			inf.Domain = a.Domain
		}
		if a.Port > 0 {
			inf.Port = a.Port
		}
		if a.ServiceName != "" {
			inf.ServiceName = a.ServiceName
		}
		return inf, true
	}
	return a, true
}

// parseAssetTXT 每行一个资产；空行与 # 开头视为注释。
func parseAssetTXT(r io.Reader) (parsedAssetImport, error) {
	res := parsedAssetImport{ByType: map[string]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var assets []importedAsset
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		res.Total++
		a, ok := inferAsset(line)
		if !ok {
			res.Skipped++
			continue
		}
		assets = append(assets, a)
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("TXT 读取失败：%v", err)
	}
	return finalizeAssetImport(res, assets, defaultAssetImportLimit), nil
}

// parseAssetCSV 首行表头决定字段映射；type 列可缺省，缺省时按值推断。
func parseAssetCSV(r io.Reader) (parsedAssetImport, error) {
	res := parsedAssetImport{ByType: map[string]int{}}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if err != nil {
		return res, fmt.Errorf("CSV 表头读取失败：%v", err)
	}
	idx := make(map[string]int, len(header))
	for i, h := range header {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, key string) string {
		if i, ok := idx[key]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	var assets []importedAsset
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Skipped++
			continue
		}
		a := importedAsset{
			Type:        get(row, "type"),
			Domain:      get(row, "domain"),
			IP:          get(row, "ip"),
			URL:         get(row, "url"),
			ServiceName: get(row, "service_name"),
			Method:      get(row, "method"),
			AppName:     get(row, "app_name"),
		}
		if p := get(row, "port"); p != "" {
			if n, perr := strconv.Atoi(p); perr == nil {
				a.Port = n
			}
		}
		res.Total++
		a, ok := normalizeImportedAsset(a)
		if !ok {
			res.Skipped++
			continue
		}
		assets = append(assets, a)
	}
	return finalizeAssetImport(res, assets, defaultAssetImportLimit), nil
}

// parseAssetJSON 接受资产数组或 {"assets":[...]}；元素可为字符串或对象。
func parseAssetJSON(r io.Reader) (parsedAssetImport, error) {
	res := parsedAssetImport{ByType: map[string]int{}}
	data, err := io.ReadAll(io.LimitReader(r, 64<<20+1))
	if err != nil {
		return res, err
	}
	if len(data) > 64<<20 {
		return res, fmt.Errorf("清单过大（上限 64MB）")
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(data, &raws); err != nil {
		var wrapper struct {
			Assets []json.RawMessage `json:"assets"`
		}
		if err2 := json.Unmarshal(data, &wrapper); err2 != nil {
			return res, fmt.Errorf("JSON 解析失败（需数组或 {\"assets\":[...]}）：%v", err)
		}
		raws = wrapper.Assets
	}
	var assets []importedAsset
	for _, raw := range raws {
		res.Total++
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			a, ok := inferAsset(s)
			if !ok {
				res.Skipped++
				continue
			}
			assets = append(assets, a)
			continue
		}
		var a importedAsset
		if err := json.Unmarshal(raw, &a); err != nil {
			res.Skipped++
			continue
		}
		a, ok := normalizeImportedAsset(a)
		if !ok {
			res.Skipped++
			continue
		}
		assets = append(assets, a)
	}
	return finalizeAssetImport(res, assets, defaultAssetImportLimit), nil
}

// assetDedupKey 按 domain/ip/url 去重；type 与 service 组合参与键，避免同端口不同服务误合并。
func assetDedupKey(a importedAsset) string {
	v := a.Domain
	if a.IP != "" {
		v = a.IP
	}
	if a.URL != "" {
		v = a.URL
	}
	if a.AppName != "" {
		v = a.AppName
	}
	return strings.ToLower(a.Type) + "\x00" + strings.ToLower(strings.TrimSpace(v)) +
		"\x00" + a.ServiceName + "\x00" + strconv.Itoa(a.Port) + "\x00" + strings.ToUpper(a.Method)
}

func finalizeAssetImport(res parsedAssetImport, assets []importedAsset, limit int) parsedAssetImport {
	if limit <= 0 {
		limit = defaultAssetImportLimit
	}
	if limit > maxAssetImportLimit {
		limit = maxAssetImportLimit
	}
	seen := make(map[string]bool, len(assets))
	uniq := make([]importedAsset, 0, len(assets))
	for _, a := range assets {
		k := assetDedupKey(a)
		if seen[k] {
			continue
		}
		seen[k] = true
		uniq = append(uniq, a)
	}
	res.Unique = len(uniq)
	for _, a := range uniq {
		res.ByType[a.Type]++
	}
	sort.SliceStable(uniq, func(i, j int) bool {
		if uniq[i].Type != uniq[j].Type {
			return uniq[i].Type < uniq[j].Type
		}
		return assetDedupKey(uniq[i]) < assetDedupKey(uniq[j])
	})
	if len(uniq) > limit {
		uniq = uniq[:limit]
		res.Truncated = true
	}
	res.Assets = uniq
	return res
}

// importAssets 工具：只读解析资产清单，输出 assets[] 交 insert_assets 落图。
func (t *ToolSet) importAssets() actool.CoreTool {
	return readTool("import_assets",
		"批量解析资产清单（CSV / TXT / JSON）成 assets[]，按 domain/ip/url 去重并归一化类型，输出可直接交给 insert_assets 落图。只读解析：不写图、不做自保护判定——必须把 assets[] 交 insert_assets 走闸门，平台自身/环回/云元数据地址会被拒。路径限任务目录内，单文件上限 64MB。",
		obj(map[string]any{
			"path":   str("资产清单路径，相对任务目录，支持通配符（如 assets/hosts.txt）"),
			"format": str("csv | txt | json | auto（默认按扩展名推断）"),
			"limit":  intp("最多返回条数，默认 200，上限 1000（超出只给计数）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Path   string `json:"path"`
				Format string `json:"format"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			files, err := t.resolveScanFiles(req.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			format := strings.ToLower(strings.TrimSpace(req.Format))
			if format == "" || format == "auto" {
				ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(files[0]), "."))
				switch ext {
				case "csv", "txt", "json":
					format = ext
				default:
					return actool.Errorf(fmt.Sprintf("无法从扩展名 %q 推断格式，请显式传 format", ext)), nil
				}
			}
			if format != "csv" && format != "txt" && format != "json" {
				return actool.Errorf(fmt.Sprintf("format 只支持 csv / txt / json / auto，当前为 %q", req.Format)), nil
			}

			acc := parsedAssetImport{ByType: map[string]int{}}
			var assets []importedAsset
			var readErrs []string
			for _, fp := range files {
				f, oerr := os.Open(fp)
				if oerr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+oerr.Error())
					continue
				}
				var parse func(io.Reader) (parsedAssetImport, error)
				switch format {
				case "csv":
					parse = parseAssetCSV
				case "json":
					parse = parseAssetJSON
				default:
					parse = parseAssetTXT
				}
				one, perr := parse(f)
				f.Close()
				if perr != nil {
					readErrs = append(readErrs, filepath.Base(fp)+": "+perr.Error())
					continue
				}
				acc.Total += one.Total
				acc.Skipped += one.Skipped
				assets = append(assets, one.Assets...)
			}
			acc = finalizeAssetImport(acc, assets, req.Limit)

			names := make([]string, 0, len(files))
			for _, fp := range files {
				if rel, rerr := filepath.Rel(t.taskRoot(), fp); rerr == nil {
					names = append(names, rel)
				} else {
					names = append(names, filepath.Base(fp))
				}
			}
			out := map[string]any{
				"format":    format,
				"source":    names,
				"total":     acc.Total,
				"unique":    acc.Unique,
				"skipped":   acc.Skipped,
				"truncated": acc.Truncated,
				"by_type":   acc.ByType,
				"assets":    acc.Assets,
				"note":      "只读解析，未写图：把 assets[] 交 insert_assets 落图；自保护地址由 insert_assets 闸门拒绝",
			}
			if len(readErrs) > 0 {
				out["read_errors"] = readErrs
			}
			return jsonResult(out)
		})
}
