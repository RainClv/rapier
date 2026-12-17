package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// subdomain_enum 是零外部依赖的确定性子域枚举工具：用进程内 dnsx 对内置/自定义
// 字典做 DNS 解析，替代 subfinder/amass/massdns/ffuf 这些环境里不一定装了的外部
// 二进制。纯查询层，不写图——结果规范成 assets[] 交 insert_assets，闸门与
// provenance 由后者负责（与 passive_recon 同一契约）。
//
// 两个决定输出真伪的关键处理：
//   - 泛解析（wildcard DNS）：先用一个随机不存在的子域取基线 IP 集；候选子域若
//     解析结果全部落在基线内，视为泛解析假阳性丢弃。不做这一步，开 wildcard
//     的域会让字典里每个词都"命中"，爆出满屏假资产。
//   - 毒 IP：A/AAAA 里回环/链路本地/组播一律不进 assets（口径同 enrich.usableIP，
//     保留 RFC1918 内网段——内网授权测试的目标就在那里）。
//
// 出网：DNS 查询走 dnsx 的公共 resolver（UDP 53），不经记录代理、不产生 HTTP
// 流量留痕——这与 web_search 的 DeepSeek 源同类，是查询层而非目标探测。

const (
	subEnumDefaultLimit = 200
	subEnumMaxLimit     = 1000
	subEnumWorkers      = 12 // 并发解析度；dnsx 内部 resolver 轮询并发安全
)

// 常用子域前缀。刻意保持中等规模：够覆盖真实资产，又不至于单次查询把 resolver
// 打爆或被限流。模型可经 words 追加自己的字典，与内置表合并去重。
var builtinSubWords = []string{
	"www", "api", "mail", "smtp", "pop", "imap", "ftp", "ssh", "vpn",
	"admin", "login", "auth", "sso", "oauth", "account", "portal", "dashboard",
	"dev", "test", "staging", "stage", "prod", "qa", "uat", "sandbox", "demo",
	"git", "gitlab", "github", "jenkins", "ci", "build", "deploy", "repo",
	"cdn", "static", "assets", "img", "images", "media", "upload", "download",
	"docs", "doc", "wiki", "help", "support", "kb", "blog", "news", "forum",
	"app", "apps", "mobile", "m", "wap", "web", "webmail", "mx", "ns", "dns",
	"db", "database", "redis", "cache", "elasticsearch", "es", "search", "log",
	"monitor", "metrics", "grafana", "kibana", "alert", "status", "health",
	"pay", "payment", "billing", "shop", "store", "order", "crm", "erp", "oa",
	"internal", "intranet", "corp", "office", "hr", "finance", "sales",
	"beta", "alpha", "preview", "old", "new", "temp", "backup", "archive",
	"dev1", "dev2", "test1", "api1", "api2", "web1", "web2", "srv1", "srv2",
	"a", "b", "c", "v1", "v2", "v3", "secure", "ssl", "proxy", "gateway",
}

// subResolveResult 是单次 DNS 查询的规范化结果。做成小结构而非直接暴露 dnsx
// 类型，便于测试注入与 IP 过滤。
type subResolveResult struct {
	A     []string
	AAAA  []string
	CNAME []string
}

// resolveSubdomain 是包级注入点。生产用进程内 dnsx 单例；单测替换为 fake，
// 从而不依赖公网 DNS 即可验证泛解析过滤/IP 过滤/去重/排序。
var resolveSubdomain = newSubResolver()

var (
	subResolverOnce sync.Once
	subResolverInst *dnsx.DNSX
)

// subBaseResolvers 优先用系统 /etc/resolv.conf 的 nameserver——受限出网环境里
// 公共 DNS（8.8.8.8 等）的 UDP 53 常被挡，而系统 resolver 可达。读不到才回退
// dnsx 的公共列表。
func subBaseResolvers() []string {
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		port := cfg.Port
		if port == "" {
			port = "53"
		}
		out := make([]string, 0, len(cfg.Servers))
		for _, s := range cfg.Servers {
			if net.ParseIP(s) == nil {
				continue
			}
			out = append(out, "udp:"+s+":"+port)
		}
		if len(out) > 0 {
			return out
		}
	}
	return dnsx.DefaultResolvers
}

func newSubResolver() func(context.Context, string) (subResolveResult, error) {
	return func(ctx context.Context, host string) (subResolveResult, error) {
		subResolverOnce.Do(func() {
			r, err := dnsx.New(dnsx.Options{
				BaseResolvers: subBaseResolvers(),
				MaxRetries:    2,
				QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
				Timeout:       4 * time.Second,
			})
			if err != nil {
				return // inst 保持 nil，下面报未初始化
			}
			subResolverInst = r
		})
		if subResolverInst == nil {
			return subResolveResult{}, fmt.Errorf("DNS 解析器不可用")
		}
		// dnsx.QueryMultiple 不接 ctx，靠 Options.Timeout 限单次；外层用 goroutine
		// 汇总时检查 ctx.Err()。这里直接调用，超时由 dnsx 自己兜。
		data, err := subResolverInst.QueryMultiple(host)
		if err != nil || data == nil {
			return subResolveResult{}, fmt.Errorf("no answer")
		}
		return subResolveResult{A: data.A, AAAA: data.AAAA, CNAME: data.CNAME}, nil
	}
}

// subdomainEnum 返回 subdomain_enum 工具。
func (t *ToolSet) subdomainEnum() actool.CoreTool {
	return readTool("subdomain_enum",
		"确定性子域枚举（DNS 字典爆破，纯查询不写资产图）：用进程内解析器对字典做 A/AAAA/CNAME 解析，"+
			"替代 subfinder/amass/massdns/ffuf 等外部二进制，环境里没装任何扫描器也能用。"+
			"内置约 100 个常见前缀，可用 words 追加自己的字典（与内置合并去重）。\n"+
			"自动做泛解析检测（随机子域取基线，命中基线的假阳性丢弃）与毒 IP 过滤（回环/链路本地/组播不入结果，"+
			"保留 RFC1918 内网段）。\n"+
			"返回的 assets 字段是可直接交给 insert_assets 的数组——原样传入即完成登记（闸门/provenance 由 insert_assets 负责，"+
			"本工具不写图）。落图后会自动触发 DNS/HTTP 富化补齐记录与指纹。\n"+
			"只解析域名，不对目标端口发包；DNS 查询走公共 resolver，不经记录代理、不留 HTTP 流量。",
		obj(map[string]any{
			"domain": str("要枚举的根域名（如 example.com；不接受 IP、localhost、带路径的值）"),
			"words": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "追加的子域前缀（可选），与内置字典合并去重；只接受单标签 [a-z0-9-]",
			},
			"limit": intp("返回资产上限（可选，默认 200 最大 1000）"),
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.runEnv.WorkDir == "" {
				return actool.Errorf("subdomain_enum 仅在 worker 任务内可用（未配置运行环境）"), nil
			}
			var q struct {
				Domain string   `json:"domain"`
				Words  []string `json:"words"`
				Limit  int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &q); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.Domain)), ".")
			if !validOSINTDomain(domain) {
				return actool.Errorf("domain 不是合法域名（须为 FQDN，如 example.com；不接受 IP/localhost/URL）"), nil
			}
			if q.Limit <= 0 {
				q.Limit = subEnumDefaultLimit
			}
			if q.Limit > subEnumMaxLimit {
				q.Limit = subEnumMaxLimit
			}

			words := mergeSubWords(q.Words)
			results := resolveWords(ctx, domain, words)

			// 泛解析基线：用一个随机不可能存在的子域取 IP 集。若它有 A/AAAA，
			// 说明该域开了 wildcard，后续命中该集合的结果视为假阳性。
			wildcard := detectWildcard(ctx, domain)

			type found struct {
				host string
				ips  []string
			}
			hits := make([]found, 0, len(results))
			for host, r := range results {
				ips := usableSubIPs(append(append([]string{}, r.A...), r.AAAA...))
				if len(ips) == 0 {
					continue
				}
				if wildcardCovered(ips, wildcard) {
					continue
				}
				hits = append(hits, found{host: host, ips: ips})
			}
			sort.Slice(hits, func(i, j int) bool { return hits[i].host < hits[j].host })

			truncated := len(hits) > q.Limit
			if truncated {
				hits = hits[:q.Limit]
			}
			subs := make([]string, 0, len(hits))
			assets := make([]assetInputItem, 0, len(hits))
			for _, h := range hits {
				subs = append(subs, h.host)
				assets = append(assets, assetInputItem{
					Type:        "subdomain",
					Domain:      h.host,
					RecordType:  "A",
					RecordValue: h.ips,
				})
			}
			return jsonResult(map[string]any{
				"domain":            domain,
				"words_tried":       len(words),
				"subdomains":        subs,
				"count":             len(subs),
				"wildcard_detected": len(wildcard) > 0,
				"wildcard_ips":      wildcard,
				"truncated":         truncated,
				"assets":            assets,
				"note":              "把 assets 原样交给 insert_assets 登记（闸门/provenance 由它负责）；本工具不写图，落图后自动富化。",
			})
		})
}

// mergeSubWords 合并内置字典与模型追加的字典，规范化为单标签并去重。
func mergeSubWords(extra []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(builtinSubWords)+len(extra))
	add := func(w string) {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || seen[w] || !validSubWord(w) {
			return
		}
		seen[w] = true
		out = append(out, w)
	}
	for _, w := range builtinSubWords {
		add(w)
	}
	for _, w := range extra {
		add(w)
	}
	return out
}

// validSubWord 只接受单标签 [a-z0-9-]（首尾须字母数字），拒绝点号/通配/路径等——
// 防止模型把 "*.foo" 或 "a.example.com/../" 之类拼进域名。
func validSubWord(w string) bool {
	if w == "" || len(w) > 63 {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return w[0] != '-' && w[len(w)-1] != '-'
}

// resolveWords 并发解析 <word>.<domain>，返回 host → 结果。ctx 取消后立即停止派发。
func resolveWords(ctx context.Context, domain string, words []string) map[string]subResolveResult {
	out := make(map[string]subResolveResult, len(words))
	var mu sync.Mutex
	sem := make(chan struct{}, subEnumWorkers)
	var wg sync.WaitGroup
	for _, w := range words {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(word string) {
			defer wg.Done()
			defer func() { <-sem }()
			host := word + "." + domain
			r, err := resolveSubdomain(ctx, host)
			if err != nil || (len(r.A) == 0 && len(r.AAAA) == 0 && len(r.CNAME) == 0) {
				return
			}
			mu.Lock()
			out[host] = r
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	return out
}

// detectWildcard 用固定形态的随机子域探测泛解析。返回基线 IP 集（可能为空）。
func detectWildcard(ctx context.Context, domain string) []string {
	probe := fmt.Sprintf("rapier-wc-%d.%s", time.Now().UnixNano(), domain)
	r, err := resolveSubdomain(ctx, probe)
	if err != nil {
		return nil
	}
	return usableSubIPs(append(append([]string{}, r.A...), r.AAAA...))
}

// wildcardCovered 判断子域的所有 IP 是否都被 wildcard 基线覆盖——是则视为泛解析
// 假阳性。无基线时恒 false。
func wildcardCovered(ips, wildcard []string) bool {
	if len(wildcard) == 0 {
		return false
	}
	set := make(map[string]bool, len(wildcard))
	for _, w := range wildcard {
		set[w] = true
	}
	for _, ip := range ips {
		if !set[ip] {
			return false
		}
	}
	return true
}

// usableSubIPs 过滤不可作为资产结果的 IP，口径同 enrich.usableIP：挡回环/未指定/
// 链路本地/组播，保留 RFC1918。去重。
func usableSubIPs(ips []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ips))
	for _, s := range ips {
		s = strings.TrimSpace(s)
		if seen[s] || !subIPUsable(s) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func subIPUsable(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsInterfaceLocalMulticast() && !ip.IsMulticast()
}
