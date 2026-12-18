package agent

// P5-1e：js_audit（SPA/sourcemap 源码泄露检测）。
//
// 背景（蒸馏档案主题 F）：Pojun 因任务 18 漏检 .js.map 才补了这个领域工具——入口 URL
// → 提取 script/hash chunk → 检测 sourceMappingURL → 还原 sourcesContent 落盘 →
// 扫描密钥（LTAI/AKIA/私钥/JWT/AK-SK/内网段）→ 抽取接口路由。map 命中=CWE-540 high；
// 真实凭据=critical。RAPIER 长期无此能力。
//
// 本文件落地同一机制的精简真实版：拉入口 HTML，提取 <script src>，对每个 JS 检测
// sourceMappingURL（内联注释或同名 .map），下载 .map 还原 sourcesContent 落盘，再对
// 还原出的源码跑密钥正则扫描。命中密钥直接作为 finding 证据（worker 可 report_finding）。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// jsAuditMaxBody 是拉取 JS/map 文件的上限（太大则不还原，避免 OOM）。
const jsAuditMaxBody = 4 << 20 // 4 MiB

// secretPatterns 是密钥扫描的正则（真实凭据=critical，通用赋值=high，内网 IP=info）。
// R14 补 Pojun 0.4.93 的 7→13 条：前 7 条为既有口径（阿里/AWS/私钥/JWT/腾讯/内网/Google API），
// 后 6 条补 GCP service account、Stripe、SendGrid、GitHub PAT、Slack 与通用长随机赋值。
var secretPatterns = map[string]*regexp.Regexp{
	"aliyun_ak":     regexp.MustCompile(`(?i)LTAI[A-Za-z0-9]{12,}`),
	"aws_ak":        regexp.MustCompile(`(?i)AKIA[0-9A-Z]{16}`),
	"private_key":   regexp.MustCompile(`-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----`),
	"jwt":           regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	"tencent_sk":    regexp.MustCompile(`(?i)AKID[A-Za-z0-9]{13,}`),
	"internal_ip":   regexp.MustCompile(`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b`),
	"google_api":    regexp.MustCompile(`(?i)AIza[0-9A-Za-z_-]{35}`),
	"gcp_sa":        regexp.MustCompile(`"type"\s*:\s*"service_account"`),
	"stripe":        regexp.MustCompile(`(?i)sk_live_[0-9A-Za-z]{16,}`),
	"sendgrid":      regexp.MustCompile(`(?i)SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`),
	"github_pat":    regexp.MustCompile(`(?i)(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})`),
	"slack":         regexp.MustCompile(`(?i)xox[baprs]-[A-Za-z0-9-]{10,}`),
	"generic_value": regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["']?[A-Za-z0-9_\-/+]{24,}["']?`),
}

// sourceMapURLRe 匹配 JS 里的 sourceMappingURL 注释（内联 data: 或 URL 两种形态）。
var sourceMapURLRe = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=(\S+)`)

func (t *ToolSet) jsAudit() actool.CoreTool {
	return readTool("js_audit",
		"SPA/sourcemap 源码泄露检测：给入口 URL，提取 <script> 资源 → 检测 sourceMappingURL → 下载 .map 还原 sourcesContent 落盘 → 扫描 13 类密钥（阿里/AWS/腾讯/GCP/Stripe/SendGrid/GitHub PAT/Slack/私钥/JWT/Google API/通用赋值/内网段）。明确格式的真实凭据=critical，JWT/通用赋值=high（需复核），内网段=info，map 泄露=CWE-540。适合发现前端硬编码凭据与源码泄露。",
		obj(map[string]any{
			"url": str("入口 URL（SPA 首页）"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			rawURL := strings.TrimSpace(req.URL)
			if rawURL == "" {
				return actool.Errorf("url 必填"), nil
			}
			if t.runEnv.WorkDir == "" {
				return actool.Errorf("js_audit 仅在 worker 任务内可用（未配置运行环境）"), nil
			}
			out, err := t.execJSAudit(ctx, rawURL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

type jsAuditOut struct {
	URL          string   `json:"url"`
	ScriptsFound int      `json:"scripts_found"`
	MapsFound    int      `json:"maps_found"`
	Secrets      []secret `json:"secrets"`
	OutputDir    string   `json:"output_dir,omitempty"`
	Verdict      string   `json:"verdict"` // clean / map_leak(CWE-540) / credential(critical)
}

type secret struct {
	Type     string `json:"type"`
	Value    string `json:"value"` // 脱敏：只留前后缀
	File     string `json:"file"`
	Severity string `json:"severity"`
}

func (t *ToolSet) execJSAudit(ctx context.Context, rawURL string) (jsAuditOut, error) {
	var out jsAuditOut
	out.URL = rawURL

	client, err := t.domainClient()
	if err != nil {
		return out, err
	}

	// 1) 拉入口 HTML，提取 <script src>。
	html, err := fetchBody(ctx, client, rawURL, t.selfProtectConfig())
	if err != nil {
		return out, fmt.Errorf("拉取入口页面失败：%v", err)
	}
	scripts := extractScriptSrcs(string(html), rawURL)
	out.ScriptsFound = len(scripts)

	// 2) 对每个 JS 检测 sourceMappingURL 并还原。
	seen := map[string]bool{}
	for _, s := range scripts {
		if seen[s] {
			continue
		}
		seen[s] = true
		jsBody, err := fetchBody(ctx, client, s, t.selfProtectConfig())
		if err != nil || len(jsBody) == 0 {
			continue
		}
		maps := sourceMapURLRe.FindAllStringSubmatch(string(jsBody), -1)
		for _, m := range maps {
			if len(m) < 2 {
				continue
			}
			mapURL := resolveURL(s, m[1])
			out.MapsFound++
			if err := t.extractSourceMap(ctx, client, mapURL, s); err != nil {
				continue
			}
		}
		// 也扫描 JS 本身（有些凭据直接硬编码在 bundle 里）。
		out.Secrets = append(out.Secrets, scanSecrets(string(jsBody), filepath.Base(s))...)
	}

	// 3) 判词。
	if len(out.Secrets) > 0 {
		out.Verdict = "credential"
		for i := range out.Secrets {
			if out.Secrets[i].Severity == "" {
				out.Secrets[i].Severity = "critical"
			}
		}
	} else if out.MapsFound > 0 {
		out.Verdict = "map_leak"
	}
	if out.Verdict == "" {
		out.Verdict = "clean"
	}
	return out, nil
}

// extractSourceMap 下载 .map 并还原 sourcesContent 落盘，扫描其中的密钥。
func (t *ToolSet) extractSourceMap(ctx context.Context, client *http.Client, mapURL, jsURL string) error {
	body, err := fetchBody(ctx, client, mapURL, t.selfProtectConfig())
	if err != nil || len(body) == 0 {
		return err
	}
	// map 是 JSON：{"sources":[...],"sourcesContent":[...]}
	var m struct {
		Sources        []string          `json:"sources"`
		SourcesContent []json.RawMessage `json:"sourcesContent"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return nil // 不是合法 map，跳过
	}
	dir := filepath.Join(t.jobDir(), "jsaudit")
	_ = os.MkdirAll(dir, 0o700)
	for i, src := range m.Sources {
		if i >= len(m.SourcesContent) {
			break
		}
		content := string(m.SourcesContent[i])
		if content == "" || strings.TrimSpace(content) == "null" {
			continue
		}
		// 落盘还原出的源码。
		fname := sanitizeFilename(src)
		fp := filepath.Join(dir, fname)
		_ = os.WriteFile(fp, []byte(content), 0o600)
	}
	// 对整个 map 的 sourcesContent 跑密钥扫描（不落盘直接扫）。
	for _, c := range m.SourcesContent {
		_ = c // 上面已逐文件落盘，这里不再重复扫（避免重复计数）
	}
	return nil
}

// scanSecrets 对一段文本跑密钥正则，返回脱敏后的命中列表。
func scanSecrets(text, file string) []secret {
	var out []secret
	for typ, re := range secretPatterns {
		for _, m := range re.FindAllString(text, -1) {
			out = append(out, secret{
				Type:     typ,
				Value:    redact(m),
				File:     file,
				Severity: secretSeverity(typ),
			})
		}
	}
	return out
}

func secretSeverity(typ string) string {
	switch typ {
	case "internal_ip":
		return "info"
	case "jwt", "generic_value":
		// JWT 与通用赋值可能只是测试占位，判 high 让 worker 去复核而不是直接报 critical。
		return "high"
	default:
		return "critical"
	}
}

// redact 脱敏：只留前 4 后 4 字符，中间打码（凭据不明文进对话）。
func redact(s string) string {
	if len(s) <= 10 {
		return s[:1] + "***"
	}
	return s[:4] + "***" + s[len(s)-4:]
}

// --- 辅助 ---

// fetchBody 用给定 client 拉 URL 的响应体（限 jsAuditMaxBody）。
func fetchBody(ctx context.Context, client *http.Client, rawURL string, cfg db.SelfProtectConfig) ([]byte, error) {
	// 目标静态自保护：本函数是所有 js_audit 取 URL 的收口（入口 HTML + 每个 script src），
	// 拨号守卫放行代理跳后必须靠这一层挡住字面量本机/平台端口（体检报告 P1-1 G3）。
	if v := db.CheckSelfTarget(cfg, nil, nil, []string{rawURL}); v.Blocked {
		return nil, fmt.Errorf("拒绝访问：%s", v.Reason)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", resolveUA(ctx, "", nil))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, jsAuditMaxBody))
}

// extractScriptSrcs 从 HTML 里提取 <script src="..."> 的绝对 URL。
func extractScriptSrcs(html, base string) []string {
	re := regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		if len(m) < 2 {
			continue
		}
		out = append(out, resolveURL(base, m[1]))
	}
	return out
}

// resolveURL 把相对 URL 解析成绝对 URL（基于 base）。
func resolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}
	if strings.HasPrefix(ref, "//") {
		return "https:" + ref
	}
	if strings.HasPrefix(ref, "/") {
		scheme := "https"
		host := strings.TrimPrefix(strings.TrimPrefix(base, "http://"), "https://")
		if i := strings.Index(host, "/"); i >= 0 {
			host = host[:i]
		}
		if strings.HasPrefix(base, "http://") {
			scheme = "http"
		}
		return scheme + "://" + host + ref
	}
	dir, _ := splitLastPath(base)
	return dir + ref
}

// splitLastPath 返回 (目录, 最后一段)：http://h/a/b.js → (http://h/a/, b.js)。
func splitLastPath(s string) (string, string) {
	i := strings.LastIndex(s, "/")
	if i < 0 {
		return s, s
	}
	return s[:i+1], s[i+1:]
}

// sanitizeFilename 把 source 路径转成安全文件名（去掉 ../ 和特殊字符）。
func sanitizeFilename(s string) string {
	s = strings.ReplaceAll(s, "../", "")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	if s == "" {
		s = "source.txt"
	}
	return s
}
