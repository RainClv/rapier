package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/RainClv/rapier/internal/netguard"
	"github.com/RainClv/rapier/pkg/db"
)

// 本文件集中管理“服务端主动发起、目标 URL 部分或全部来自请求体”的出网口的
// SSRF 防护。背景：notify/http.go 已有同类守卫（blockInternalDial），但那是
// notify 包的私有符号，server 包无法复用；而 server 侧的 LLM 探测接口曾直接
// 用裸 http.Transport{}，成为全项目唯一绕过两级防护的出网点。

const egressAllowLocalEnv = "RAPIER_EGRESS_ALLOW_LOCAL"

// egressBlockError 标记「被出网策略主动拒绝」，与真正的网络故障区分开。
// 必要性：safeEgressCause 会把所有 *net.OpError 收敛成「目标不可达或连接被拒绝」，
// 守卫自己的拒绝理由若也走那条路，前端与日志就只剩一句无从排查的话——曾出现过
// 「本地代理被拨号守卫拦下」被误读成「代理没开」的情况，真正该提示的
// RAPIER_EGRESS_ALLOW_LOCAL 提示被一并吞掉。
type egressBlockError struct{ msg string }

func (e *egressBlockError) Error() string { return e.msg }

func egressBlocked(format string, a ...any) error {
	return &egressBlockError{msg: fmt.Sprintf(format, a...)}
}

// egressAllowLocal 复用 db 层的统一开关读取：本地放行全局只有 RAPIER_ALLOW_LOCAL
// 一个开关，旧 RAPIER_EGRESS_ALLOW_LOCAL / RAPIER_ALLOW_LOCAL_TARGETS 作为兼容别名。
func egressAllowLocal() bool {
	return db.AllowLocalEnabled()
}

// blockedEgressIP 报告目标 IP 是否属于默认不允许访问的地址段。
// 口径与 notify.isBlockedDialIP 保持一致：挡环回 / 链路本地（含云元数据
// 169.254.169.254）/ 未指定 / 组播，放行 RFC1918 私网（自建 LLM 中转、
// 内网代理是合法且常见的部署）。
func blockedEgressIP(ip net.IP) bool {
	return netguard.BlockedTargetIP(ip)
}

// validateEgressURL 在发起请求前校验目标 URL：强制 http/https、拒绝受限 IP
// （含解析到受限地址的域名）。这是第一层防护，挡住字面量内网地址与域名重绑定
// 的初始解析；拨号钩子是第二层，挡住连接建立时的 DNS 重绑定与重定向。
func validateEgressURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("目标地址非法")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("仅支持 http / https，拒绝协议 %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("目标地址缺少主机名")
	}
	// 逃逸开关必须先于地址判定生效：报错文案让用户「设置 RAPIER_ALLOW_LOCAL=1」，
	// 若 IP 字面量分支不认这个开关，就成了「照着提示做了也没用」——拨号守卫认、URL
	// 校验不认，两层的放行口径必须一致（统一读取见 db.AllowLocalEnabled）。
	if egressAllowLocal() {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if blockedEgressIP(ip) {
			return egressBlocked("拒绝访问本机 / 链路本地地址 %s（如确需访问，设置 %s=1）", ip, db.AllowLocalEnv)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := (&net.Resolver{}).LookupIPAddr(ctx, host)
	if err != nil {
		return nil // 解析失败交给拨号守卫兜底，不在此处误伤
	}
	for _, a := range ips {
		if blockedEgressIP(a.IP) {
			return egressBlocked("目标域名 %s 解析到受限地址 %s", host, a.IP)
		}
	}
	return nil
}

// blockInternalEgressDial 是 http.Transport 拨号器的 Control 钩子，在连接建立
// 时校验目标地址。设在拨号阶段而非只校验初始 URL，是为了挡住 DNS 重绑定
// （校验时解析到公网、连接时解析到内网）。
func blockInternalEgressDial(_, address string, _ syscall.RawConn) error {
	if egressAllowLocal() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("无法解析目标地址 %q", host)
	}
	if blockedEgressIP(ip) {
		return egressBlocked("拒绝访问本机 / 链路本地地址 %s（如确需访问，设置 %s=1）", ip, db.AllowLocalEnv)
	}
	return nil
}

// allowedProxyIP 是「代理跳」的地址策略。与目标策略的唯一差别是放行环回。
// 理由：本机 clash / v2ray 监听 127.0.0.1 是最常见的部署，而运行时推理走 SDK、
// 从来不在拨号阶段拦代理；用目标策略去卡它只会得到「配置页加载模型失败、真跑起来
// 却是通的」这种自相矛盾的结论。customtool 的走代理分支早已是同一取舍：连接由
// 代理建立、目标解析不在本地，拨号守卫在那里只会误伤留痕通道。
// 链路本地 / 云元数据 / 组播 / 未指定仍然挡掉——代理落在那类地址上没有正当理由。
func allowedProxyIP(ip net.IP) bool {
	return !netguard.BlockedProxyIP(ip)
}

// blockProxyDial 是走代理时挂的拨号守卫：只挡元数据 / 链路本地，放行环回与私网。
func blockProxyDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("无法解析代理地址 %q", host)
	}
	if !allowedProxyIP(ip) {
		return egressBlocked("出网策略拒绝把 %s 当作代理（链路本地 / 云元数据地址）", ip)
	}
	return nil
}

// validateEgressProxy 在解析请求体里的代理串时校验协议与地址，让「代理写错了」
// 当场报出来，而不是等拨号失败后落到一句含糊的「目标不可达」。空串合法（直连）。
func validateEgressProxy(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("代理地址非法")
	}
	switch u.Scheme {
	case "http", "https", "socks5":
		// net/http 的 Transport.Proxy 支持这三种
	default:
		return fmt.Errorf("代理仅支持 http / https / socks5，拒绝协议 %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("代理地址缺少主机名")
	}
	if ip := net.ParseIP(host); ip != nil && !allowedProxyIP(ip) {
		return fmt.Errorf("拒绝把 %s 当作代理（链路本地 / 云元数据地址）", ip)
	}
	return nil
}

// egressProxyHops 收集「可能成为拨号对象的代理端点」，键是 Transport 拨号时实际
// 用的 host:port。两个来源：显式配置的代理，以及 HTTP(S)_PROXY 环境变量。
// 后者极易被忽略却影响全局——guardedEgressClient 克隆的是 http.DefaultTransport，
// 而它的 Proxy 就是 ProxyFromEnvironment，克隆等于继承了环境代理：此时真正的拨号
// 对象变成「本地代理」而不是目标域名。开发机上 export HTTPS_PROXY=http://127.0.0.1:8080
// 之后启动服务就会踩到：运行时推理（SDK 客户端，无拨号守卫）走本地代理是通的，
// 管理面的加载模型却把那一跳当成本机地址拒掉。
// 只收 HTTP_PROXY / HTTPS_PROXY：标准库的 ProxyFromEnvironment 同样不认 ALL_PROXY。
func egressProxyHops(explicit string) map[string]bool {
	hops := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw // 与标准库 httpproxy 的宽容解析对齐（env 里常见 host:port）
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		port := u.Port()
		if port == "" {
			switch u.Scheme {
			case "https":
				port = "443"
			case "socks5":
				port = "1080"
			default:
				port = "80"
			}
		}
		hops[net.JoinHostPort(u.Hostname(), port)] = true
	}
	add(explicit)
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		add(os.Getenv(k))
	}
	return hops
}

// guardedEgressClient 在默认 Transport 上挂拨号守卫，并拒绝跨主机重定向。
// 守卫按「这一跳是谁」分两档：拨的是代理 → 代理策略（放行环回，见 allowedProxyIP）；
// 拨的是目标本身 → 严格策略。逐跳判定而非「配了代理就整包换成宽松档」，是为了让
// NO_PROXY 与环境变量这两条不走代理的路径仍然受严格保护。
func guardedEgressClient(proxy string) *http.Client {
	base, ok := http.DefaultTransport.(*http.Transport)
	tr := &http.Transport{}
	if ok {
		tr = base.Clone()
	}
	if p := strings.TrimSpace(proxy); p != "" {
		if pu, err := url.Parse(p); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	hops := egressProxyHops(proxy)
	strict := &net.Dialer{Timeout: 10 * time.Second, Control: blockInternalEgressDial}
	viaProxy := &net.Dialer{Timeout: 10 * time.Second, Control: blockProxyDial}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if hops[addr] {
			return viaProxy.DialContext(ctx, network, addr)
		}
		return strict.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := netguard.CheckRedirect(req, via, 5); err != nil {
				return err
			}
			// 配了代理时拨号守卫看到的是代理地址（hops 命中走宽松档），重定向
			// 目标的 IP 由代理解析、Go 侧看不到。这里逐跳重跑 URL + DNS 校验，
			// 堵住「校验时公网、重定向时解析到 169.254.169.254」的 DNS rebinding。
			// 口径与 customToolCheckRedirect 一致。
			return validateEgressURL(req.URL.String())
		},
	}
}

// safeEgressErr 把 *url.Error 之类的错误文本收敛为不含完整 URL / userinfo 的
// 安全描述，避免目标地址（可能含内嵌凭据）回显到前端与日志。
func safeEgressErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Sprintf("请求 %s 失败: %s", ue.Op, safeEgressCause(ue.Err))
	}
	return safeEgressCause(err)
}

func safeEgressCause(err error) string {
	// 守卫的主动拒绝优先透出：它本身就是可操作的信息（含该设哪个环境变量），
	// 被下面那句统一措辞盖掉就完全失去排查价值。
	var be *egressBlockError
	if errors.As(err, &be) {
		return be.msg
	}
	var ne *net.OpError
	if errors.As(err, &ne) {
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			return "连接被拒绝（目标或代理端口未监听）"
		case ne.Timeout() || errors.Is(err, context.DeadlineExceeded):
			return "连接超时（目标或代理不可达）"
		}
		return "目标不可达或连接被拒绝"
	}
	return err.Error()
}
