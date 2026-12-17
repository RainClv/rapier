package agent

// P8-3 子域接管检测（takeover_check）：纯查询 + 确定性判定，不写图。
//
// 判定逻辑（避免纯 CNAME 误报）：
//  1. DNS 查 CNAME，看目标是否落在已知托管平台后缀（GitHub Pages / Heroku / S3 ...）；
//  2. 若命中，HTTP GET 该子域，检查响应体是否含该平台的「未绑定页面」特征串；
//  3. CNAME 命中 + 响应命中 → likely；CNAME 命中但响应不匹配/不可达 → possible；
//     CNAME 不在已知平台 → none。
//
// 设计边界（与 P8-1/P8-2 同构）：
//   - 只读查询层：查 DNS + 发 HTTP，把结果确定性判定，不靠模型猜。
//   - 不写资产图。返回的 assets 带 CNAME 证据，交给 insert_assets 登记（闸门/
//     自保护/provenance 由它负责），直接调 db.UpsertSubdomain 绕过防线，严禁。
//   - 指纹表内置默认 + settings KV 的 JSON 覆盖（运营可编辑，不硬编码死）。
//   - HTTP 探测走 domainClient()（自保护拨号守卫）；DNS 查询是解析不是访问目标，
//     与 enrich 层一致不挂守卫。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	takeoverMaxBody    = 512 << 10 // 未绑定页特征串都在前几 KB，512KiB 足够
	takeoverDNSTimeout = 5 * time.Second
)

// takeoverFingerprint 是一个托管平台的接管指纹：CNAME 目标后缀 + 未绑定页面特征串。
// settings 里的 JSON 覆盖用同样的结构（cname_suffix / body_marker）。
type takeoverFingerprint struct {
	Platform    string   `json:"platform"`
	CNAMESuffix []string `json:"cname_suffix"`
	BodyMarker  []string `json:"body_marker"`
}

// defaultTakeoverFingerprints 是内置指纹表。marker 用整句而非泛化的 "404"，
// 避免把正常的 404 页面误判成可接管（这是 takeover 检测最常见的误报源）。
var defaultTakeoverFingerprints = []takeoverFingerprint{
	{Platform: "GitHub Pages", CNAMESuffix: []string{".github.io"}, BodyMarker: []string{"there isn't a github pages site here", "for root urls (like http://example.com/)"}},
	{Platform: "Heroku", CNAMESuffix: []string{".herokuapp.com"}, BodyMarker: []string{"no such app", "heroku | no such app"}},
	// S3 的 CNAME 形态多（s3.amazonaws.com / s3-website.<region>.amazonaws.com / s3.<region>.amazonaws.com），
	// 统一用 .amazonaws.com 兜底，靠 body_marker（NoSuchBucket 等）区分真正的未绑定桶，避免误判其它 AWS 服务。
	{Platform: "AWS S3", CNAMESuffix: []string{".amazonaws.com"}, BodyMarker: []string{"the specified bucket does not exist", "nosuchbucket", "nosuchkey"}},
	{Platform: "Azure Web Apps", CNAMESuffix: []string{".azurewebsites.net"}, BodyMarker: []string{"404 web site not found", "error 404 - web app not found"}},
	{Platform: "Shopify", CNAMESuffix: []string{".myshopify.com"}, BodyMarker: []string{"sorry, this shop is currently unavailable"}},
	{Platform: "Fastly", CNAMESuffix: []string{".fastly.net"}, BodyMarker: []string{"fastly error: unknown domain", "unknown domain"}},
	{Platform: "GitLab Pages", CNAMESuffix: []string{".gitlab.io"}, BodyMarker: []string{"the page could not be found", "the page you're looking for could not be found"}},
	{Platform: "Pantheon", CNAMESuffix: []string{".pantheonsite.io"}, BodyMarker: []string{"404 error unknown site!"}},
	{Platform: "Surge.sh", CNAMESuffix: []string{".surge.sh"}, BodyMarker: []string{"project not found"}},
	{Platform: "Bitbucket", CNAMESuffix: []string{".bitbucket.io"}, BodyMarker: []string{"repository not found"}},
	{Platform: "Vercel", CNAMESuffix: []string{".vercel.app", ".vercel.dev"}, BodyMarker: []string{"the deployment could not be found on vercel", "404: not_found"}},
}

// lookupCNAME 是 DNS 查询注入点（测试替换）。用 net.Resolver 的 LookupCNAME：
// 无 CNAME 时返回原 host，调用方据此判断「未命中」。
var lookupCNAME = func(ctx context.Context, host string) (string, error) {
	return (&net.Resolver{}).LookupCNAME(ctx, host)
}

// takeoverProbeURL 构造探测 URL（测试注入点，生产用 https://<domain>/）。
var takeoverProbeURL = func(scheme, domain string) string { return scheme + "://" + domain + "/" }

// builtinTakeoverFingerprints 返回内置指纹表副本（判定只读，拷贝避免调用方误改）。
// 曾支持 settings JSON 覆盖；该配置项已随 FOFA 一并移除，指纹表固定为内置。
func builtinTakeoverFingerprints() []takeoverFingerprint {
	out := make([]takeoverFingerprint, len(defaultTakeoverFingerprints))
	copy(out, defaultTakeoverFingerprints)
	return out
}

// classifyTakeover 是判定纯函数（可单测）：CNAME 后缀命中平台 + 响应命中未绑定
// 特征串 → likely；只命中 CNAME（含 probe=false / 无响应体）→ possible；否则 none。
func classifyTakeover(cname string, probe bool, status int, body []byte, fps []takeoverFingerprint) (verdict, platform, evidence string) {
	cname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cname), "."))
	if cname == "" {
		return "none", "", ""
	}
	for _, fp := range fps {
		for _, suffix := range fp.CNAMESuffix {
			if !strings.HasSuffix(cname, strings.ToLower(suffix)) {
				continue
			}
			if !probe {
				return "possible", fp.Platform, "只查了 CNAME（probe=false），未做响应指纹探测"
			}
			if len(body) == 0 {
				return "possible", fp.Platform, fmt.Sprintf("CNAME 命中平台，但 HTTP 探测无响应体（status=%d）", status)
			}
			lower := strings.ToLower(string(body))
			for _, m := range fp.BodyMarker {
				if m != "" && strings.Contains(lower, strings.ToLower(m)) {
					return "likely", fp.Platform, m
				}
			}
			return "possible", fp.Platform, "CNAME 命中平台，但响应体未命中未绑定特征串（可能已认领或平台改版，需人工确认）"
		}
	}
	return "none", "", ""
}

// probeTakeover 发 HTTP GET 读响应体。与 fetchOSINTBody 不同：这里刻意允许 4xx/5xx
// ——未绑定页面通常就是 404，拒绝非 2xx 会让 takeover 检测永远判不出来。
func probeTakeover(ctx context.Context, client *http.Client, rawURL string, cfg db.SelfProtectConfig) (int, []byte, error) {
	// 目标静态自保护：takeover 探测 URL 由 CNAME 拼出，仍须在发起前判一次
	// （拨号守卫放行代理跳后，这一层是字面量本机/平台端口的唯一闸门）。
	if v := db.CheckSelfTarget(cfg, nil, nil, []string{rawURL}); v.Blocked {
		return 0, nil, fmt.Errorf("拒绝访问：%s", v.Reason)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("构造探测请求失败: %w", err)
	}
	req.Header.Set("User-Agent", osintUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, takeoverMaxBody))
	return resp.StatusCode, b, err
}

// takeoverCheck 是只读工具：查 CNAME + 可选 HTTP 指纹探测，返回确定性判定。
func (t *ToolSet) takeoverCheck() actool.CoreTool {
	return readTool("takeover_check",
		"子域接管检测（纯查询，不写资产图）：查子域的 CNAME 是否指向已知托管平台（GitHub Pages/Heroku/AWS S3/Azure 等），再 GET 该子域检查响应是否命中平台「未绑定页面」特征串。verdict=likely 表示高可信可接管、possible 表示 CNAME 命中但需人工确认、none 表示非已知平台。\n"+
			"返回的 assets 带 CNAME 证据，原样交给 insert_assets 登记即可（闸门/provenance 由它负责，本工具不绕过）。likely 的证据可直接作为 report_finding 的事实来源。\n"+
			"指纹表内置（GitHub Pages / Heroku / S3 / Azure 等 11 个平台）。DNS 解析不做目标访问，HTTP 探测走任务代理与自保护守卫。",
		obj(map[string]any{
			"domain": str("要检测的子域名（FQDN，如 sub.example.com；不接受 IP/localhost/URL）"),
			"probe":  map[string]any{"type": "boolean", "description": "是否做 HTTP 响应指纹探测（默认 true；false 只查 CNAME，verdict 最高为 possible）"},
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.runEnv.WorkDir == "" {
				return actool.Errorf("takeover_check 仅在 worker 任务内可用（未配置运行环境）"), nil
			}
			var q struct {
				Domain string `json:"domain"`
				Probe  *bool  `json:"probe"`
			}
			if err := json.Unmarshal(in, &q); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			domain := strings.TrimSpace(q.Domain)
			if !validOSINTDomain(domain) {
				return actool.Errorf("domain 不是合法域名（须为 FQDN，如 sub.example.com；不接受 IP/localhost/URL）"), nil
			}
			probe := true
			if q.Probe != nil {
				probe = *q.Probe
			}

			fps := builtinTakeoverFingerprints()

			// DNS 解析 CNAME（解析不是访问目标，不挂自保护拨号守卫）。
			dctx, cancel := context.WithTimeout(ctx, takeoverDNSTimeout)
			cname, err := lookupCNAME(dctx, domain)
			cancel()
			if err != nil {
				return actool.Errorf("DNS 查询失败: " + err.Error()), nil
			}
			cname = strings.TrimSuffix(strings.TrimSpace(cname), ".")

			status, body, probeNote := 0, []byte(nil), ""
			if probe && cname != "" && cname != strings.TrimSuffix(strings.ToLower(domain), ".") {
				client, err := t.domainClient()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				qctx, cancel := context.WithTimeout(ctx, osintQueryTimeout)
				defer cancel()
				// 先 https，网络错误才回退 http（4xx 不是错误，是 takeover 证据）。
				status, body, err = probeTakeover(qctx, client, takeoverProbeURL("https", domain), t.selfProtectConfig())
				if err != nil {
					status, body, err = probeTakeover(qctx, client, takeoverProbeURL("http", domain), t.selfProtectConfig())
					if err != nil {
						probeNote = "HTTP 探测不可达：" + err.Error()
					}
				}
			}

			verdict, platform, evidence := classifyTakeover(cname, probe, status, body, fps)
			if probeNote != "" {
				evidence = evidence + "；" + probeNote
			}

			// 资产始终带上（CNAME 本身是事实性观测），风险档位由 verdict 表达。
			assets := make([]assetInputItem, 0, 1)
			if cname != "" && !strings.EqualFold(cname, domain) {
				assets = append(assets, assetInputItem{
					Type:        "subdomain",
					Domain:      domain,
					RecordType:  "CNAME",
					RecordValue: []string{cname},
				})
			}
			out := map[string]any{
				"source":      "takeover",
				"domain":      domain,
				"cname":       cname,
				"platform":    platform,
				"verdict":     verdict,
				"status_code": status,
				"evidence":    evidence,
				"assets":      assets,
				"note":        "把 assets 原样交给 insert_assets 登记（闸门/provenance 由它负责）；likely 的证据可作 report_finding 事实来源。本工具不写图。",
			}
			return jsonResult(out)
		})
}
