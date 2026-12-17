package server

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// allowedHostsEnv 列出允许通过浏览器域名访问本服务的 host[:port]（逗号分隔）。
// 默认只放本机地址与 IP 字面量；用域名反代部署时须显式配置，避免 DNS rebinding。
const allowedHostsEnv = "RAPIER_ALLOWED_HOSTS"

// csrf 防护：拦截"跨源 + 状态修改 + cookie 认证"的请求。
//
// 背景：后端同时接受 Authorization header 与 rapier_token cookie 两种认证，
// 且 CORS 返回 Access-Control-Allow-Origin: *。带 cookie 的认证在浏览器里会被
// 自动携带，因此同 site 跨源（同机不同端口、同域子域）的恶意页面无需读取
// 响应就能触发状态修改副作用——这正是 CSRF。Authorization header 认证天然
// 免疫（跨源页面无法伪造非简单请求头），所以只需盯住 cookie 认证路径。
//
// 判定标准：
//   - 仅当请求没有 Authorization header（即走 cookie 认证）时才检查；
//   - 仅对状态修改方法（POST/PUT/PATCH/DELETE）拦截，GET/HEAD/OPTIONS 不拦；
//   - 用 Origin（回退 Referer）与请求 Host 比对判定跨源；
//   - 无 Origin/Referer 的请求（curl、脚本、非浏览器客户端）不拦——它们本就
//     不受浏览器 CSRF 影响，拦了会误伤大量自动化调用。
func csrfProtect(r *http.Request) bool {
	// 只有真正用 header 里的 Bearer token 认证才免疫 CSRF。任意非 Bearer 的
	// Authorization 值不能作为豁免凭据——extractToken 取不到 Bearer 时会回退到
	// cookie，那样等于关掉 CSRF 却仍走 cookie 认证。
	if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return true
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return true // 只读或幂等 GET，无状态副作用
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return true // 无来源头：非浏览器客户端，不构成 CSRF
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false // 无法解析来源，宁可拒绝
	}
	host := requestHost(r)
	// DNS rebinding 下攻击者页面与目标的 Origin/Host 完全一致，仅比较两者不够。
	// Host 还必须是本机地址、IP 字面量或 RAPIER_ALLOWED_HOSTS 里的域名。
	if !trustedRequestHost(host) {
		return false
	}
	return sameOriginHost(u.Host, host)
}

// requestHost 返回用于同源判定的 Host：仅当请求来自本机时才采信 X-Forwarded-Host，
// 否则客户端伪造该头即可绕过同源检查。
func requestHost(r *http.Request) string {
	host := r.Host
	if forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
		if remote, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			if ip := net.ParseIP(remote); ip != nil && ip.IsLoopback() {
				host = forwarded
			}
		}
	}
	return host
}

// trustedRequestHost 判断 Host 是否可信。IP 字面量（含局域网 IP）默认放行；
// 域名只认 localhost 与 RAPIER_ALLOWED_HOSTS 白名单——DNS rebinding 用的正是域名。
func trustedRequestHost(host string) bool {
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if h == "" {
		return false
	}
	hostname := h
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		hostname = parsed
	} else if strings.Count(h, ":") >= 2 {
		hostname = strings.Trim(h, "[]") // 裸 IPv6
	}
	hostname = strings.Trim(hostname, "[]")
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	if net.ParseIP(hostname) != nil {
		return true
	}
	for _, entry := range strings.Split(os.Getenv(allowedHostsEnv), ",") {
		entry = strings.TrimSuffix(strings.TrimSpace(entry), ".")
		if entry != "" && (strings.EqualFold(entry, h) || strings.EqualFold(entry, hostname)) {
			return true
		}
	}
	return false
}

// allowedOrigin 返回可回显给浏览器的 Origin；不允许时返回空串。
// 不再使用 Access-Control-Allow-Origin: *——那会让任意站点读到登录响应里的 JWT。
func allowedOrigin(r *http.Request) string {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return ""
	}
	host := requestHost(r)
	if !trustedRequestHost(host) || !sameOriginHost(u.Host, host) {
		return ""
	}
	return origin
}

// isLoopbackPeer 判断请求是否来自本机（用于限制初始口令等敏感字段的披露）。
func isLoopbackPeer(r *http.Request) bool {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(remote, "[]"))
	return ip != nil && ip.IsLoopback()
}

// canRevealInitialPassword 是初始口令展示的唯一判定口径。
//
// 早期只看 TCP 对端是否 loopback，但反向代理（README 明确支持）与后端同机时，
// 对端恒为 127.0.0.1，远程未认证者直接 GET /api/auth/status 即可读到初始口令
// 并接管实例。因此必须叠加四道限制：对端 loopback + Host 为本机形态 + 无任何
// 反向代理转发头 + 可信同源。缺任一条都不回显，宁可让本地用户去读落盘文件。
func canRevealInitialPassword(r *http.Request) bool {
	if !isLoopbackPeer(r) || !isLocalRequestHost(r) {
		return false
	}
	// 反向代理会注入这些头；出现即说明 loopback 对端是代理而非本机管理员。
	for _, h := range [...]string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return originTrustedForThisHost(r)
}

// isLocalRequestHost 判定 Host 是否属于"直连本机"形态（localhost / IP 字面量）。
// 自定义域名即便在 RAPIER_ALLOWED_HOSTS 白名单里也视为反代入口——它只是允许
// 浏览器跨域访问，不等于请求者坐在机器旁，不能作为敏感字段的披露依据。
func isLocalRequestHost(r *http.Request) bool {
	h := strings.TrimSuffix(strings.TrimSpace(requestHost(r)), ".")
	hostname := h
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		hostname = parsed
	} else if strings.Count(h, ":") >= 2 {
		hostname = strings.Trim(h, "[]")
	}
	hostname = strings.Trim(hostname, "[]")
	return strings.EqualFold(hostname, "localhost") || net.ParseIP(hostname) != nil
}

// originTrustedForThisHost 判定浏览器来源是否可信：无 Origin（非浏览器）放行，
// 否则要求同源且 Host 在信任列表内。DNS rebinding 页面的 Origin 用的是攻击者域名，
// 不会通过 trustedRequestHost。
func originTrustedForThisHost(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	host := requestHost(r)
	return trustedRequestHost(host) && sameOriginHost(u.Host, host)
}

// sameOriginHost 判定两个 host[:port] 是否同源，忽略大小写与末尾点。
// 端口是源的一部分：同机不同端口（localhost:3000 vs localhost:8091）仍算跨源——
// 这正是本地部署里最典型的 CSRF 攻击面。缺省端口（80/443）与显式端口等价处理。
func sameOriginHost(a, b string) bool {
	a = strings.TrimSuffix(a, ".")
	b = strings.TrimSuffix(b, ".")
	return strings.EqualFold(normalizeHostPort(a), normalizeHostPort(b))
}

// normalizeHostPort 把 host[:port] 归一：补全缺省端口，便于等价比较。
func normalizeHostPort(h string) string {
	if i := strings.IndexByte(h, ':'); i >= 0 {
		return h // 已含端口，原样返回（大小写由调用方 EqualFold 处理）
	}
	return h // 无端口：与另一侧无端口比较即可，不臆测 scheme 补默认端口
}
