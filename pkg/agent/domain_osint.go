package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// P8-1 被动情报查询：免密钥外部源（crt.sh 证书透明度 / RDAP 注册信息）。
//
// 设计边界（与 P7-1 nuclei_parse 同构）：
//   - 本工具是【只读查询层】——发外部 HTTP 请求，把非结构化响应确定性解析成清单。
//   - 它【不写资产图】。落图必须走 insert_assets：那里有资产闸门（EvaluateAssetGate）、
//     自保护（CheckSelfTarget）、provenance（SetTaskAssetSource）与自动入范围（AddAutoScope）。
//     直接调 db.UpsertSubdomain 会绕开这些防线，严禁。
//   - crt.sh 结果额外返回现成的 assets 数组，agent 原样交给 insert_assets 即可完成登记。
//
// 只保留免密钥源（crt.sh / rdap）：仓库没有面向外部 API 的凭证受控读取体系
// （config 只管 DSN，LLMProfile.APIKey 是 LLM 专用），带 key 的商业测绘源
// （FOFA / Shodan）已随设置项一并移除。

const (
	osintMaxBody      = 8 << 20 // 8MiB：crt.sh 对证书多的域会很大
	osintQueryTimeout = 25 * time.Second
	osintDefaultLimit = 200
	osintMaxLimit     = 1000
	osintUserAgent    = "RAPIER/passive-recon"
)

// 包级变量是测试注入点（httptest），生产运行期不修改。
var (
	crtshBaseURL = "https://crt.sh"
	rdapBaseURL  = "https://rdap.org"
)

// 严格 FQDN 校验：拒绝 IP 字面量、localhost、URL 元字符，防止把 domain 拼进 URL 后
// 变成 SSRF 或路径穿越。总长 ≤253，单标签 ≤63。
var osintDomainRE = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func validOSINTDomain(d string) bool {
	d = strings.TrimSuffix(strings.TrimSpace(d), ".")
	// 纯数字标签形态（如 127.0.0.1）虽能匹配域名正则，但语义上是 IP 字面量，
	// 必须显式拒绝——否则 domain 会变成 SSRF 入口。IPv6 字面量同样拒绝。
	if net.ParseIP(d) != nil {
		return false
	}
	return len(d) <= 253 && osintDomainRE.MatchString(d)
}

// fetchOSINTBody 拉响应体，带大小上限（读 max+1 字节以检测截断，避免半截 JSON 被当成功）。
func fetchOSINTBody(ctx context.Context, client *http.Client, rawURL string, cfg db.SelfProtectConfig) ([]byte, error) {
	// 目标静态自保护：OSINT 查询 URL 来自内置源配置（可被运营覆写），仍需在
	// 发起前判一次字面量本机/平台端口（拨号守卫放行代理跳后的唯一静态闸门）。
	if v := db.CheckSelfTarget(cfg, nil, nil, []string{rawURL}); v.Blocked {
		return nil, fmt.Errorf("拒绝访问：%s", v.Reason)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("User-Agent", osintUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("源返回 HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, osintMaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	if len(b) > osintMaxBody {
		return nil, fmt.Errorf("响应超过 %d 字节上限", osintMaxBody)
	}
	return b, nil
}

// --- crt.sh 证书透明度 ---

type crtshEntry struct {
	NameValue string `json:"name_value"`
}

// parseCRTSh 从 crt.sh 的 JSON 数组里提取目标域的子域。
// 处理：换行分隔的 SAN、通配符前缀、大小写、前后空白、非目标域后缀、去重、排序、上限。
// 返回 (子域清单, 是否截断, 错误)。纯函数，可单测。
func parseCRTSh(body []byte, root string, limit int) ([]string, bool, error) {
	var entries []crtshEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, false, fmt.Errorf("crt.sh 响应不是 JSON 数组: %w", err)
	}
	root = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(root), "."))
	seen := make(map[string]struct{}, len(entries)*2)
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.ToLower(strings.TrimSpace(name))
			name = strings.TrimSuffix(name, ".")
			// 去通配符前缀：*.a.example.com → a.example.com
			name = strings.TrimPrefix(name, "*.")
			if !validOSINTDomain(name) {
				continue
			}
			// 只保留目标域本身及其子域：crt.sh 会返回同证书上的无关域，必须过滤。
			if name != root && !strings.HasSuffix(name, "."+root) {
				continue
			}
			seen[name] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	truncated := limit > 0 && len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return out, truncated, nil
}

// --- RDAP 注册信息 ---

type osintRegistrar struct {
	roles []string
	fn    string
}

type rdapParsed struct {
	Domain      string   `json:"domain"`
	Registrar   string   `json:"registrar,omitempty"`
	Created     string   `json:"created,omitempty"`
	Updated     string   `json:"updated,omitempty"`
	Expires     string   `json:"expires,omitempty"`
	Statuses    []string `json:"statuses,omitempty"`
	Nameservers []string `json:"nameservers,omitempty"`
}

// parseRDAP 从 RFC 7483 RDAP JSON 里抽取确定性字段。所有嵌套访问都做类型断言，
// 缺字段/畸形字段跳过而非报错——RDAP 各注册局实现参差不齐。
func parseRDAP(body []byte, domain string) (rdapParsed, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return rdapParsed{}, fmt.Errorf("RDAP 响应不是 JSON 对象: %w", err)
	}
	out := rdapParsed{Domain: domain}

	// events: registration / last update / expiration
	if events, ok := raw["events"].([]any); ok {
		for _, item := range events {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			action, _ := m["eventAction"].(string)
			date, _ := m["eventDate"].(string)
			if date == "" {
				continue
			}
			switch action {
			case "registration":
				out.Created = date
			case "expiration":
				out.Expires = date
			case "last update of RDAP database", "last changed":
				out.Updated = date
			}
		}
	}

	// status: 字符串数组
	if statuses, ok := raw["status"].([]any); ok {
		for _, item := range statuses {
			if s, ok := item.(string); ok && s != "" {
				out.Statuses = append(out.Statuses, s)
			}
		}
		sort.Strings(out.Statuses)
	}

	// nameservers: ldhName
	if nss, ok := raw["nameservers"].([]any); ok {
		for _, item := range nss {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if ns, ok := m["ldhName"].(string); ok && ns != "" {
				out.Nameservers = append(out.Nameservers, strings.ToLower(strings.TrimSuffix(ns, ".")))
			}
		}
		sort.Strings(out.Nameservers)
	}

	// entities: roles 含 registrar 的，取 vcardArray 里的 fn（注册商名）
	var registrars []osintRegistrar
	if entities, ok := raw["entities"].([]any); ok {
		for _, item := range entities {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var ent osintRegistrar
			if roles, ok := m["roles"].([]any); ok {
				for _, r := range roles {
					if s, ok := r.(string); ok {
						ent.roles = append(ent.roles, strings.ToLower(s))
					}
				}
			}
			ent.fn = vcardFN(m["vcardArray"])
			if ent.fn != "" {
				registrars = append(registrars, ent)
			}
		}
	}
	for _, r := range registrars {
		for _, role := range r.roles {
			if role == "registrar" {
				out.Registrar = r.fn
				break
			}
		}
		if out.Registrar != "" {
			break
		}
	}
	return out, nil
}

// vcardFN 从 jCard 结构 ["vcard", [["fn",{},"text","..."], ...]] 里取 fn 值。
func vcardFN(v any) string {
	arr, ok := v.([]any)
	if !ok || len(arr) < 2 {
		return ""
	}
	rows, ok := arr[1].([]any)
	if !ok {
		return ""
	}
	for _, row := range rows {
		cells, ok := row.([]any)
		if !ok || len(cells) < 4 {
			continue
		}
		key, ok := cells[0].(string)
		if ok && strings.EqualFold(key, "fn") {
			if fn, ok := cells[3].(string); ok {
				return strings.TrimSpace(fn)
			}
		}
	}
	return ""
}

// passiveRecon 是免密钥被动情报查询工具。
// 用 readTool（只读）：查外部 API，不写图、不改任务状态。
func (t *ToolSet) passiveRecon() actool.CoreTool {
	return readTool("passive_recon",
		"被动情报查询（纯查询，不写资产图）：source=crtsh 查证书透明度日志枚举子域（免密钥）；source=rdap 查域名注册信息（免密钥）。把非结构化响应确定性解析成清单，不靠模型猜。\n"+
			"两个源的 assets 字段都是可直接交给 insert_assets 的数组——原样传入即完成登记（闸门与 provenance 由 insert_assets 负责，本工具不绕过）。crt.sh 已按目标根域过滤，只保留归属该域的资产。\n"+
			"rdap 结果可作为 record_fact 的事实来源。查询走任务代理与自保护守卫。",
		obj(map[string]any{
			"source": map[string]any{
				"type":        "string",
				"enum":        []string{"crtsh", "rdap"},
				"description": "情报源：crtsh=证书透明度子域枚举；rdap=域名注册信息",
			},
			"domain": str("要查询的域名（根域名，如 example.com；不接受 IP、localhost 或带路径的值）"),
			"limit":  intp("返回资产上限（可选）：crtsh 默认 200 最大 1000；rdap 忽略"),
		}, "source", "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.runEnv.WorkDir == "" {
				return actool.Errorf("passive_recon 仅在 worker 任务内可用（未配置运行环境）"), nil
			}
			var q struct {
				Source string `json:"source"`
				Domain string `json:"domain"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &q); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			q.Source = strings.ToLower(strings.TrimSpace(q.Source))
			if q.Source != "crtsh" && q.Source != "rdap" {
				return actool.Errorf("source 必须是 crtsh 或 rdap"), nil
			}
			q.Domain = strings.TrimSpace(q.Domain)
			if !validOSINTDomain(q.Domain) {
				return actool.Errorf("domain 不是合法域名（须为 FQDN，如 example.com；不接受 IP/localhost/URL）"), nil
			}
			if q.Limit <= 0 {
				q.Limit = osintDefaultLimit
			}
			if q.Limit > osintMaxLimit {
				q.Limit = osintMaxLimit
			}

			client, err := t.domainClient()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			qctx, cancel := context.WithTimeout(ctx, osintQueryTimeout)
			defer cancel()

			switch q.Source {
			case "crtsh":
				u := crtshBaseURL + "/?q=" + url.QueryEscape(q.Domain) + "&output=json"
				body, err := fetchOSINTBody(qctx, client, u, t.selfProtectConfig())
				if err != nil {
					return actool.Errorf("crt.sh 查询失败: " + err.Error()), nil
				}
				subs, truncated, err := parseCRTSh(body, q.Domain, q.Limit)
				if err != nil {
					return actool.Errorf("crt.sh 解析失败: " + err.Error()), nil
				}
				assets := make([]assetInputItem, 0, len(subs))
				for _, s := range subs {
					assets = append(assets, assetInputItem{Type: "subdomain", Domain: s})
				}
				return jsonResult(map[string]any{
					"source":     "crtsh",
					"domain":     q.Domain,
					"subdomains": subs,
					"count":      len(subs),
					"truncated":  truncated,
					"assets":     assets,
					"note":       "把 assets 原样交给 insert_assets 登记（闸门/provenance 由它负责）；本工具不写图。",
				})

			case "rdap":
				u := rdapBaseURL + "/domain/" + url.PathEscape(strings.TrimSuffix(q.Domain, "."))
				body, err := fetchOSINTBody(qctx, client, u, t.selfProtectConfig())
				if err != nil {
					return actool.Errorf("RDAP 查询失败: " + err.Error()), nil
				}
				parsed, err := parseRDAP(body, q.Domain)
				if err != nil {
					return actool.Errorf("RDAP 解析失败: " + err.Error()), nil
				}
				return jsonResult(map[string]any{
					"source": "rdap",
					"result": parsed,
					"note":   "注册信息属事实性观测，可作为 record_fact 的事实来源；本工具不写图。",
				})

			}
			return actool.Errorf("unreachable"), nil
		})
}
