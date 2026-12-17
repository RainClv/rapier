package agent

// 原生领域执行器 P5-1：http_request / session_login / session_list / session_logout。
//
// 背景（历史蒸馏记录见 Git 提交）：RAPIER 工具面长期只有「图操作 +
// 通用 bash/exec」，HTTP 探测全靠 worker 手写 curl——每轮 Bash 占 tool_use 大头，
// 且「组命令 → 再调 Bash」是双重 LLM 往返。Pojun 从 0.4.64 起落地了这批原生执行器，
// 证明它们的收益是双重的：省 token（一次调用返回结构化结果，不必再解析 curl 输出）
// + 防注入（不再依赖模型自觉给 curl 传 -x/-k）。本文件落地其中「HTTP + 登录态」的
// 最小闭环：http_request 原生发请求、session_login 写任务级 cookie jar 供后续复用，
// 使「登录 → 越权 → 回读」成为 worker 的基本能力，而非模型手工维护 cookie 的杂技。
//
// 安全边界：
//   - HTTP 探测统一走 recording MITM 代理（与 Bash 的 proxyEnv、WebFetch 同一通道），
//     因此同样被流量留痕；代理关闭时直连。CA 证书用于 HTTPS 校验（不关校验）。
//   - 拨号阶段挂 db.SelfProtectDialControl：挡「打自己」（本机/链路本地/平台端口），
//     放行 RFC1918 私网（内网是渗透测试合法目标）。
//   - 凭据（密码/token/cookie）不明文写进返回给模型的结果里；cookie jar 落盘权限 0600。

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/internal/auditctx"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// domain HTTP 探测的响应体落盘阈值：超过则只回正文片段 + body_file 指针，正文落盘
// 到 <taskDir>/sessions/ 下。与 SDK 的 ToolOutputDir spill 是两回事——那是工具输出
// 整体溢出，这是「响应体本身就是产物」的结构化落盘，让模型能拿到 body_file 指针去
// 回读，而不是把整个响应体塞进上下文。
const (
	httpBodyInlineLimit = 2000 // 内联返回的正文上限（字符）
	httpRequestTimeout  = 30 * time.Second
	loginBreakerWindow  = 2 // 连续 N 次 401/403 触发熔断
	loginBreakerTTL     = 30 * time.Minute
)

// domainSessionDir 返回任务级会话目录：<WorkDir>/tasks/<taskID>/sessions/。
// cookie jar、大响应落盘都在这下面，任务级（跨 intent 存活，符合 P5-1 的
// 「任务级 cookie jar」语义）。taskID<=0（测试/未入任务）时退到 <WorkDir>/domain/。
func (t *ToolSet) domainSessionDir() string {
	base := t.runEnv.WorkDir
	if base == "" {
		base = "."
	}
	if t.taskID > 0 {
		return filepath.Join(base, "tasks", fmt.Sprintf("%d", t.taskID), "sessions")
	}
	return filepath.Join(base, "domain")
}

// domainClient 构造一个走 recording 代理、信任其 CA、挂自保护拨号守卫的 http.Client。
// 每次调用新建：cookie jar 需要按 session 隔离，http.Client 本身无状态，廉价可重建。
func (t *ToolSet) domainClient() (*http.Client, error) {
	return t.domainClientFor(false)
}

// domainClientFor 是 domainClient 的内部版本。noRecord=true 仅用于确定性探测：
// 不走录制代理、不写流量库，但保留自保护拨号守卫与 CA 信任。模型工具 schema
// 永远不会暴露这个开关，留证粒度由代码判定，不交给模型自行选择。
// selfProtectConfig 返回带任务级 allow 规则的自保护配置。
// 静态判定（CheckSelfTarget）与拨号钩子（SelfProtectDialControl）必须用同一份配置：
// 若静态判定另用 LoadSelfProtectConfig()（只读 env、无任务 allow），任务授权的本地靶场
// 会在静态层就被拒，根本走不到拨号层——这正是任务 allow 规则"看起来没生效"的根因。
func (t *ToolSet) selfProtectConfig() db.SelfProtectConfig {
	cfg := db.LoadSelfProtectConfig()
	if len(t.runEnv.AllowedLocalTargets) > 0 {
		cfg.AllowLocal = true
		cfg.AllowedLocalTargets = t.runEnv.AllowedLocalTargets
	}
	return cfg
}

func (t *ToolSet) domainClientFor(noRecord bool) (*http.Client, error) {
	if t.runEnv.WorkDir == "" {
		return nil, fmt.Errorf("领域执行器未配置运行环境（http_request 仅在 worker 任务内可用）")
	}
	// 收集实际生效的代理端点喂给拨号守卫：走代理时 Transport 拨的是代理而非目标，
	// 不认这一点就会把 127.0.0.1:8099 当平台自身端口拒掉（体检报告 P1-1）。
	// noRecord 时没有代理跳，ProxyHops 必须跟着清空，别把代理静态当成豁免。
	proxy := ""
	if !noRecord {
		proxy = strings.TrimSpace(t.runEnv.Proxy)
	}
	cfg := t.selfProtectConfig()
	cfg.ProxyHops = db.SelfProtectProxyHops(proxy)
	// 任务级 allow 规则已在 selfProtectConfig 里注入；平台自身端口仍由 OwnPorts 优先拒绝。
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			Control:   db.SelfProtectDialControl(cfg),
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if noRecord {
		// 连环境变量里的代理一起关掉，避免沙盒 HTTP_PROXY 把"不录制"偷换成另一条代理。
		tr.Proxy = nil
	}
	if p := proxy; p != "" {
		// -proxy 的命令行默认值与 worker 的 proxyEnv 都是裸 "host:port"，而
		// url.Parse("127.0.0.1:8099") 会把它读成 scheme=127.0.0.1 + opaque，
		// 直接报 "first path segment in URL cannot contain colon"。以前这里
		// 静默吞掉错误，Transport 保留 ProxyFromEnvironment —— 服务进程没有
		// HTTP_PROXY，于是整条链路退回直连：目标若是自签证书（设备管理面
		// 常见 CN=Webserver 且无 IP SAN），Go 的严格校验必然失败，worker 只能
		// 弃用 http_request 改拿 Bash 手搓 python 客户端，既失去流量记录又把
		// 上下文撑到 4-5 万 token。SelfProtectProxyHops 早已按同样规则补过
		// scheme，这里必须对齐，否则豁免认了代理、代理自己却没设上。
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		if pu, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	if ca := t.runEnv.CACert; ca != "" {
		if pem, err := os.ReadFile(ca); err == nil {
			pool, err := x509SystemPool()
			if err == nil {
				pool.AppendCertsFromPEM(pem)
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
				// 纯 IP 目标 + MITM 代理：go-mitmproxy 1.9.2 的 DummyCert 只写 CN、
				// 不写 IP SAN（库自带 TODO），Go 客户端对 IP 严格校验会报
				// "cannot validate certificate ... doesn't contain any IP SANs"，
				// 于是 http_request 访问自签/IP 目标全挂，worker 被迫退回 Bash curl
				// 手工配 CA——既丢流量留证又把上下文撑爆。
				// 修复：走代理时把校验收窄为「证书必须由本 MITM CA 签发」，跳过无意义
				// 的 SAN/主机名匹配（代理是中间人，端到端校验本就不成立），但不是完全
				// 不校验——VerifyPeerCertificate 仍验证签名链到我们自己的 CA。
				if proxy != "" {
					if verifier, verr := mitmCAVerifier(pem); verr == nil {
						tr.TLSClientConfig.InsecureSkipVerify = true
						tr.TLSClientConfig.VerifyPeerCertificate = verifier
					}
				}
			}
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpRequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("重定向次数过多")
			}
			return nil
		},
	}, nil
}

// --- cookie jar 会话复用 ---

// validSessionName 限制会话名只能是单层文件名：模型传进来的 session 会被拼进路径，
// 含有分隔符或 .. 时可在任务目录外读写/删除 cookie jar。
func validSessionName(name string) bool {
	name = strings.TrimSpace(name)
	return name != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, `/\`) && !strings.ContainsRune(name, 0)
}

// sessionJarPath 返回某会话名的 cookie jar 文件路径（Netscape 格式，与 curl 互通）。
func (t *ToolSet) sessionJarPath(name string) string {
	if !validSessionName(name) {
		name = "invalid"
	}
	return filepath.Join(t.domainSessionDir(), strings.TrimSpace(name)+".cookies")
}

// loadSessionJar 读取某会话的 cookie jar，返回一个新的 http.CookieJar。
// 文件不存在返回空 jar（首次使用）。Netscape 格式解析失败则视为空（不阻断）。
func loadSessionJar(path string) (http.CookieJar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return jar, nil
		}
		return nil, err
	}
	cookies := parseNetscapeCookies(string(data))
	for _, c := range cookies {
		// domain 可能带前导点（.example.com），SetCookies 的 URL Host 需去掉。
		host := strings.TrimPrefix(c.Domain, ".")
		if host == "" {
			continue
		}
		jar.SetCookies(&url.URL{Scheme: "http", Host: host, Path: "/"}, []*http.Cookie{c})
	}
	return jar, nil
}

// saveSessionJar 把指定主机的 cookie 写成 Netscape 格式落盘（0600），供 curl 复用。
// cookiejar 接口不暴露枚举，因此调用方必须传入「本次请求实际访问过的主机」——
// 也就是这次登录/请求的 URL host。多个 host 时多次调用合并（追加模式）。
func saveSessionJar(path string, jar http.CookieJar, host string) error {
	if jar == nil || host == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	u := &url.URL{Scheme: "https", Host: host}
	cookies := jar.Cookies(u)
	if len(cookies) == 0 {
		return nil
	}
	// 去掉 host 里的端口（127.0.0.1:8080 → 127.0.0.1），Netscape 的 domain 列不接受端口。
	domainHost := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		domainHost = h
	}
	var b strings.Builder
	b.WriteString("# Netscape HTTP Cookie File\n")
	b.WriteString("# 由 RAPIER session_login 生成，与 curl 互通（curl -b 读取）\n\n")
	for _, c := range cookies {
		domain := c.Domain
		if domain == "" {
			domain = domainHost
		}
		flag := "FALSE"
		if strings.HasPrefix(domain, ".") {
			flag = "TRUE"
		}
		cpath := c.Path
		if cpath == "" {
			cpath = "/"
		}
		secure := "FALSE"
		if c.Secure {
			secure = "TRUE"
		}
		exp := int64(0)
		if !c.Expires.IsZero() {
			exp = c.Expires.Unix()
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			domain, flag, cpath, secure, exp, c.Name, c.Value)
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// sessionHTTPRequest 是 http_request 与 session_login 共用的底层请求执行器。
// 它处理：method/headers/body、session cookie 注入、响应结构化（status/headers/
// 正文片段/耗时/body_sha256/大响应落盘）、以及把新 set-cookie 回写 jar。
type httpRequestIn struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Session string            `json:"session"` // 空 = 无会话态
	Timeout int               `json:"timeout"` // 秒，0 = 默认 30s

	// NoRecord 只给确定性工具的内部探测回调用：跳过录制代理、不写流量库。
	// 不进任何工具 schema，模型无法自行关闭留证；默认 false = 照常录制。
	NoRecord bool `json:"-"`
}

type httpRequestOut struct {
	Status          int               `json:"status"`
	StatusText      string            `json:"status_text"`
	Headers         map[string]string `json:"headers"`
	BodyPreview     string            `json:"body_preview"`        // 内联正文片段（≤ httpBodyInlineLimit）
	BodyFile        string            `json:"body_file,omitempty"` // 大响应落盘路径（相对任务目录）
	BodySHA256      string            `json:"body_sha256"`         // 完整正文哈希（含落盘）
	ContentType     string            `json:"content_type"`
	CertFingerprint string            `json:"cert_fingerprint,omitempty"` // TLS 叶证书 SHA256 前 8 字节，跨入口比对用
	ElapsedMS       int64             `json:"elapsed_ms"`
	ContentLen      int64             `json:"content_length"`
	Truncated       bool              `json:"truncated"`               // 正文是否被截断（含落盘则 false）
	RedirectTo      string            `json:"redirect_to,omitempty"`   // 3xx 的 Location
	FinalURL        string            `json:"final_url"`               // 跟随重定向后的最终 URL
	SessionSaved    bool              `json:"session_saved,omitempty"` // 是否回写了新 cookie 到 session
}

func (t *ToolSet) execHTTP(ctx context.Context, in httpRequestIn) (httpRequestOut, error) {
	var out httpRequestOut
	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		return out, fmt.Errorf("url 必填")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return out, fmt.Errorf("url 必须是合法的 http/https 地址")
	}
	// 静态自保护：字面量本机/平台端口直接拒（拨号钩子兜 DNS 重绑定）。
	// 用带任务 allow 集合的配置，与拨号钩子同源，避免任务授权的靶场在静态层被误拒。
	if v := db.CheckSelfTarget(t.selfProtectConfig(), nil, nil, []string{rawURL}); v.Blocked {
		return out, fmt.Errorf("拒绝访问：%s", v.Reason)
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}

	var body io.Reader
	if in.Body != "" {
		body = strings.NewReader(in.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return out, fmt.Errorf("构造请求失败：%v", err)
	}
	for k, v := range in.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		// 不写死工具指纹：按任务从 UA 池稳定取一个（见 uapool.go）。
		req.Header.Set("User-Agent", resolveUA(ctx, "", t.runEnv.UAPool))
	}
	// P1-1：带上审计关联头。MITM 代理会把它原样写进流量记录，孤儿对账据此
	// 判断「服务端收到过请求、但工具侧没有对应调用」。调用方显式设了同名头
	// 时不覆盖——那可能是被测目标自己的关联语义。
	if corr := auditctx.CorrelationFrom(ctx); corr != "" && req.Header.Get("X-Rapier-Correlation") == "" {
		req.Header.Set("X-Rapier-Correlation", corr)
	}

	// 会话态：加载 cookie jar 并挂到 client。
	var jar http.CookieJar
	jarPath := ""
	if in.Session != "" {
		if !validSessionName(in.Session) {
			return out, fmt.Errorf("会话名不合法：只能是不含路径分隔符的单层名称")
		}
		jarPath = t.sessionJarPath(in.Session)
		jar, err = loadSessionJar(jarPath)
		if err != nil {
			return out, fmt.Errorf("读取会话 %q 的 cookie jar 失败：%v", in.Session, err)
		}
		for _, c := range jar.Cookies(u) {
			req.AddCookie(c)
		}
	}

	client, err := t.domainClientFor(in.NoRecord)
	if err != nil {
		return out, err
	}
	if jar != nil {
		client.Jar = jar
	}

	start := time.Now()
	resp, err := client.Do(req)
	out.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil {
		return out, fmt.Errorf("请求失败：%v", err)
	}
	defer resp.Body.Close()

	out.Status = resp.StatusCode
	out.StatusText = resp.Status
	out.FinalURL = resp.Request.URL.String()
	out.ContentType = resp.Header.Get("Content-Type")
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		out.CertFingerprint = hex.EncodeToString(sum[:8])
	}
	out.Headers = make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		out.Headers[k] = resp.Header.Get(k)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		out.RedirectTo = loc
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return out, fmt.Errorf("读取响应体失败：%v", err)
	}
	out.ContentLen = int64(len(raw))
	sum := sha256.Sum256(raw)
	out.BodySHA256 = hex.EncodeToString(sum[:])

	// 正文处理：小响应内联，大响应落盘给 body_file 指针。
	preview := string(raw)
	if len(preview) > httpBodyInlineLimit {
		out.Truncated = true
		out.BodyPreview = truncateUTF8Safe(preview, httpBodyInlineLimit)
		if jarPath != "" || in.Session != "" {
			// 落盘到任务会话目录，返回相对路径指针。
			dir := t.domainSessionDir()
			if err := os.MkdirAll(dir, 0o700); err == nil {
				fname := fmt.Sprintf("resp_%s_%s.txt", time.Now().Format("20060102T150405"), out.BodySHA256[:12])
				fp := filepath.Join(dir, fname)
				if werr := os.WriteFile(fp, raw, 0o600); werr == nil {
					out.BodyFile = filepath.Join("sessions", fname)
				}
			}
		}
	} else {
		out.BodyPreview = preview
	}

	// 回写新 set-cookie 到 session jar（会话续期/更新登录态）。
	if in.Session != "" && jar != nil {
		if len(resp.Cookies()) > 0 {
			if err := saveSessionJar(jarPath, jar, u.Host); err == nil {
				out.SessionSaved = true
			}
		}
	}
	return out, nil
}

// truncateUTF8Safe 按 rune 边界截断，避免把多字节字符劈成非法 UTF-8（同 P5-6）。
func truncateUTF8Safe(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// --- http_request 工具 ---

func (t *ToolSet) httpRequest() actool.CoreTool {
	return readTool("http_request",
		"原生 HTTP 请求执行器：Go 直接发请求（走记录代理，自动留痕），一次调用返回 status/headers/正文片段/耗时/body_sha256；大响应自动落盘并给 body_file 指针。指定 session=会话名 可复用 session_login 建立的登录态。比手写 curl 更省 token（结构化返回、无需解析），且自动处理代理与证书。",
		obj(map[string]any{
			"url":     str("目标 URL，http/https"),
			"method":  str("HTTP 方法，默认 GET"),
			"headers": map[string]any{"type": "object", "description": "额外请求头（键值对）", "additionalProperties": map[string]any{"type": "string"}},
			// 不声明 type：模型常把 JSON 请求体直接写成对象，声明 string 会让
			// schema 校验先拒掉（"body: expected string"），白白浪费一轮。
			"body":    map[string]any{"description": "请求体（POST/PUT 用）；字符串原样发送，JSON 对象/数组自动序列化成 JSON 文本"},
			"session": str("会话名（复用 session_login 的 cookie），留空=无登录态"),
			"timeout": intp("超时秒数，0=默认 30s"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			in = coerceHTTPBody(in)
			var req httpRequestIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			out, err := t.execHTTP(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

// coerceHTTPBody 把对象/数组形态的 body 压成 JSON 文本，字符串与缺省原样放行。
// 与上面的 schema 放宽配套：schema 放行 ≠ 结构体可解析，两步都做才能既不拒调用、
// 又把请求体如实发出去。
func coerceHTTPBody(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var probe struct {
		Body json.RawMessage `json:"body"`
	}
	if json.Unmarshal(raw, &probe) != nil || len(probe.Body) == 0 {
		return raw
	}
	s := strings.TrimSpace(string(probe.Body))
	if s == "null" || strings.HasPrefix(s, `"`) {
		return raw
	}
	var compact bytes.Buffer
	if json.Compact(&compact, probe.Body) != nil {
		return raw
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	encoded, err := json.Marshal(compact.String())
	if err != nil {
		return raw
	}
	fields["body"] = encoded
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}

// --- session_login / session_list / session_logout ---

// loginAuth 描述一次登录的凭据形态（Pojun 五形态 + 资产 auth 取凭据）。
type loginIn struct {
	Session  string            `json:"session"` // 会话名，登录态写入 <session>.cookies
	URL      string            `json:"url"`     // 登录提交地址
	Type     string            `json:"type"`    // form/json/basic/bearer/cookie，默认 form
	Username string            `json:"username"`
	Password string            `json:"password"`
	Token    string            `json:"token"`    // bearer 的 token 或 cookie 的原始值
	Data     map[string]string `json:"data"`     // form/json 的额外字段
	AssetID  int64             `json:"asset_id"` // 从资产 auth 取凭据（优先于显式 username/password）
}

func (t *ToolSet) sessionLogin() actool.CoreTool {
	return readTool("session_login",
		"登录并建立可复用的任务级会话：向登录地址提交凭据，把服务器返回的 cookie 写成 Netscape cookie jar（与 curl 互通）。后续 http_request(session=同名) 自动携带登录态，使「登录→越权→回读」成为基本能力。凭据可显式给，或 asset_id 从资产 auth 取（明文凭据不进对话）。支持 form/json/basic/bearer/cookie 五种形态。同一会话连续失败会熔断。",
		obj(map[string]any{
			"session":  str("会话名（如 admin），登录态写入该名，后续 http_request 复用"),
			"url":      str("登录提交地址"),
			"type":     str("登录形态：form(默认)/json/basic/bearer/cookie"),
			"username": str("用户名"),
			"password": str("密码"),
			"token":    str("token（bearer 形态的令牌，或 cookie 形态的原始 cookie 串）"),
			"data":     map[string]any{"type": "object", "description": "form/json 的额外字段（键值对）", "additionalProperties": map[string]any{"type": "string"}},
			"asset_id": intp("从资产 auth 取凭据（优先）"),
		}, "session", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req loginIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if strings.TrimSpace(req.Session) == "" {
				return actool.Errorf("session 必填（会话名，后续 http_request 用同名复用）"), nil
			}
			if strings.TrimSpace(req.URL) == "" {
				return actool.Errorf("url 必填（登录提交地址）"), nil
			}
			out, err := t.execLogin(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) execLogin(ctx context.Context, in loginIn) (map[string]any, error) {
	if !validSessionName(in.Session) {
		return nil, fmt.Errorf("会话名不合法：只能是不含路径分隔符的单层名称")
	}
	// 登录熔断：同一会话连续失败（401/403）超过阈值则本地拒绝，不发网络请求。
	if t.loginBreakerTripped(in.Session) {
		return nil, fmt.Errorf("会话 %q 已熔断（连续登录失败过多，约 30 分钟内不再尝试），请检查凭据或换会话名", in.Session)
	}

	rawURL := strings.TrimSpace(in.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("url 必须是合法的 http/https 地址")
	}
	// 与 execHTTP 同源：静态判定也带任务 allow 集合。
	if v := db.CheckSelfTarget(t.selfProtectConfig(), nil, nil, []string{rawURL}); v.Blocked {
		return nil, fmt.Errorf("拒绝访问：%s", v.Reason)
	}

	typ := strings.ToLower(strings.TrimSpace(in.Type))
	if typ == "" {
		typ = "form"
	}
	username, password, token := in.Username, in.Password, in.Token

	// 凭据从资产 auth 取（优先，明文不进对话）。
	if in.AssetID > 0 && t.as != nil {
		if assets, aerr := t.as.GetByIDs([]int64{in.AssetID}); aerr == nil && len(assets) > 0 && assets[0] != nil {
			for _, item := range assets[0].Auth {
				if username == "" {
					username, _ = item["username"].(string)
				}
				if password == "" {
					password, _ = item["password"].(string)
				}
				if token == "" {
					token, _ = item["token"].(string)
				}
			}
		}
	}

	var req *http.Request
	switch typ {
	case "basic":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err == nil && username != "" {
			req.SetBasicAuth(username, password)
		}
	case "bearer":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err == nil && token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	case "cookie":
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err == nil && token != "" {
			req.Header.Set("Cookie", token)
		}
	case "json":
		payload, merr := json.Marshal(in.Data)
		if merr != nil {
			return nil, fmt.Errorf("data 无法序列化：%v", merr)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(string(payload)))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	default: // form
		form := url.Values{}
		for k, v := range in.Data {
			form.Set(k, v)
		}
		if username != "" {
			form.Set("username", username)
		}
		if password != "" {
			form.Set("password", password)
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader(form.Encode()))
		if err == nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("构造登录请求失败：%v", err)
	}
	req.Header.Set("User-Agent", resolveUA(ctx, req.Header.Get("User-Agent"), t.runEnv.UAPool))

	jarPath := t.sessionJarPath(in.Session)
	jar, jerr := loadSessionJar(jarPath)
	if jerr != nil {
		return nil, fmt.Errorf("读取会话 jar 失败：%v", jerr)
	}
	for _, c := range jar.Cookies(u) {
		req.AddCookie(c)
	}

	client, err := t.domainClient()
	if err != nil {
		return nil, err
	}
	client.Jar = jar
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("登录请求失败：%v", err)
	}
	defer resp.Body.Close()

	// 熔断判定：401/403 计失败。
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.recordLoginFailure(in.Session)
	} else {
		t.resetLoginFailures(in.Session)
	}

	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("登录失败：HTTP %d（%s）", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// 落盘 cookie jar（含新 set-cookie）。
	cookies := resp.Cookies()
	_ = saveSessionJar(jarPath, jar, u.Host)

	return map[string]any{
		"session":       in.Session,
		"status":        resp.StatusCode,
		"cookies_saved": len(cookies),
		"cookie_jar":    filepath.Join("sessions", in.Session+".cookies"),
		"note":          "登录态已建立，后续 http_request 用 session=\"" + in.Session + "\" 复用",
	}, nil
}

// --- 登录熔断（目标侧账号保护，与 llmbreaker 的 LLM 侧不同域）---

type loginBreaker struct {
	failures int
	until    time.Time
}

var loginBreakers sync.Map // key: jarPath -> *loginBreaker

func (t *ToolSet) loginBreakerTripped(session string) bool {
	if session == "" {
		return false
	}
	v, ok := loginBreakers.Load(t.sessionJarPath(session))
	if !ok {
		return false
	}
	b := v.(*loginBreaker)
	if b.failures < loginBreakerWindow {
		return false
	}
	if time.Now().After(b.until) {
		loginBreakers.Delete(t.sessionJarPath(session)) // 到期自愈（half-open 简化：直接复位）
		return false
	}
	return true
}

func (t *ToolSet) recordLoginFailure(session string) {
	if session == "" {
		return
	}
	key := t.sessionJarPath(session)
	v, _ := loginBreakers.LoadOrStore(key, &loginBreaker{})
	b := v.(*loginBreaker)
	b.failures++
	if b.failures >= loginBreakerWindow {
		b.until = time.Now().Add(loginBreakerTTL)
	}
}

func (t *ToolSet) resetLoginFailures(session string) {
	if session == "" {
		return
	}
	loginBreakers.Delete(t.sessionJarPath(session))
}

func (t *ToolSet) sessionList() actool.CoreTool {
	return readTool("session_list",
		"列出本任务已建立的登录会话（会话名 + cookie jar 路径），用于确认哪些会话可复用。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			dir := t.domainSessionDir()
			entries, err := os.ReadDir(dir)
			if err != nil {
				return jsonResult(map[string]any{"sessions": []string{}})
			}
			var names []string
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".cookies") {
					names = append(names, strings.TrimSuffix(e.Name(), ".cookies"))
				}
			}
			return jsonResult(map[string]any{"sessions": names})
		})
}

func (t *ToolSet) sessionLogout() actool.CoreTool {
	return readTool("session_logout",
		"删除指定会话的登录态（cookie jar），并复位其登录熔断。",
		obj(map[string]any{"session": str("会话名")}, "session"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Session string `json:"session"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.Session == "" {
				return actool.Errorf("session 必填"), nil
			}
			if !validSessionName(req.Session) {
				return actool.Errorf("会话名不合法：只能是不含路径分隔符的单层名称"), nil
			}
			path := t.sessionJarPath(req.Session)
			os.Remove(path)
			loginBreakers.Delete(path)
			return jsonResult(map[string]any{"removed": req.Session})
		})
}

// ---- HTTP 会话辅助（原 domain_http_helper.go，只服务本文件的两项能力） ----

// mitmCAVerifier 返回一个 VerifyPeerCertificate 回调：只接受由给定 MITM CA 签发的
// 服务端证书链。走 recording 代理时代理重签目标证书且只写 CN 不写 SAN（见
// domainClientFor 注释），标准主机名/IP SAN 校验对这种证书无意义；但绝不能因此
// 完全放行——这里仍严格验证签名链到我们自己的 CA，保证连的是自己的代理而非
// 任意中间人。
func mitmCAVerifier(caPEM []byte) (func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("MITM CA PEM 无法解析")
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("服务端未提供证书")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		intermediates := x509.NewCertPool()
		for _, raw := range rawCerts[1:] {
			if c, e := x509.ParseCertificate(raw); e == nil {
				intermediates.AddCert(c)
			}
		}
		// 只验证链到 MITM CA；不做 DNSName/IP SAN 匹配（代理重签证书只有 CN）。
		_, err = cert.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err
	}, nil
}

// x509SystemPool 返回系统根证书池，供 recording 代理 CA 追加后做 HTTPS 校验。
// 平台不支持 SystemCertPool 时返回 err，调用方退化为「不追加 CA、靠系统默认校验」，
// 此时经 MITM 代理的 HTTPS 会校验失败——那正是「代理没配 CA」应有的表现。
func x509SystemPool() (*x509.CertPool, error) {
	return x509.SystemCertPool()
}

// parseNetscapeCookies 解析 Netscape 格式的 cookie 文件（# 开头为注释，7 列制表符
// 分隔：domain flag path secure expiry name value）。解析失败的行跳过，不整体报错——
// cookie 是增益不是正确性闸门。
func parseNetscapeCookies(text string) []*http.Cookie {
	var out []*http.Cookie
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 7 {
			continue
		}
		domain, _, path, secureStr, expStr, name, value := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
		secure := strings.EqualFold(strings.TrimSpace(secureStr), "TRUE")
		var expires time.Time
		if e, err := strconv.ParseInt(strings.TrimSpace(expStr), 10, 64); err == nil && e > 0 {
			expires = time.Unix(e, 0)
		}
		out = append(out, &http.Cookie{
			Name:    name,
			Value:   value,
			Domain:  domain,
			Path:    path,
			Secure:  secure,
			Expires: expires,
		})
	}
	return out
}
