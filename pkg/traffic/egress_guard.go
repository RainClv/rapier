package traffic

// 8099 流量代理的出口守卫。
//
// 之前 Go 侧所有自保护都只能管到「本地 → 代理」这一跳：目标域名由代理在
// 出口侧解析并拨号，所以从代理绕回平台自己（127.0.0.1:8091 读后台、或域名
// 重绑定回环回）是一条完全没守卫的通道。
//
// 守卫挂在 go-mitmproxy 的 SetUpstreamProxy 回调最前面。选这个点有两个理由：
//   - 它在每一次转发（MITM / 透明隧道 / WebSocket）之前被调用，覆盖全路径；
//   - 返回 error 会被统一处理成 502 / 连接错误，已核对 v1.9.2 源码，绝不
//     fail-open 直连目标。
//
// 两层判定：字面量 host:port 走 db.CheckSelfTarget（自身端口 8091/8099 永不
// 放开；本机默认拒）；域名再即时解析一次，
// 解析结果里出现本机地址就拒——
// 这是静态层「刻意不解析 DNS」留下的口子在这一层的补法。

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/RainClv/rapier/internal/corrctx"
	"github.com/RainClv/rapier/pkg/db"
)

// dnsResolveTimeout 是出口侧域名解析的硬超时。DNS 卡住不能拖死整个代理。
const dnsResolveTimeout = 2 * time.Second

// dnsFailCacheTTL caches only failed/timeout resolutions briefly. Short enough
// that a transient DNS outage recovers quickly, long enough to stop a black-holed
// domain from stalling every request for the full timeout.
const dnsFailCacheTTL = 2 * time.Second

// defaultResolve 返回主机名当前解析到的所有 IP（字符串形态，直接喂给
// db.CheckSelfTarget 的 ips 参数）。
func defaultResolve(ctx context.Context, host string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP.String())
	}
	return out, nil
}

// upstreamHostPort 提取代理请求的实际目标，口径与 go-mitmproxy 自己拨号用的
// helper.CanonicalAddr(req.URL) 一致：优先 req.URL 的 host/port，缺端口时按
// scheme 补默认值；CONNECT 隧道的端口从 req.Host 兜底。
func upstreamHostPort(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	host := req.URL.Hostname()
	if host == "" {
		host = upstreamHost(req) // 透明隧道等形态 req.URL 可能为空
	}
	if host == "" {
		return ""
	}
	port := req.URL.Port()
	if port == "" {
		if _, p, err := net.SplitHostPort(req.Host); err == nil {
			port = p
		}
	}
	if port == "" {
		switch req.URL.Scheme {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// checkEgress 判定一个经代理的请求是否触及自保护红线。
func (t *Traffic) checkEgress(req *http.Request) db.SelfProtectVerdict {
	target := upstreamHostPort(req)
	if target == "" {
		return db.SelfProtectVerdict{}
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return db.SelfProtectVerdict{}
	}
	port, _ := strconv.Atoi(portText)
	cfg := t.guardCfg
	// 任务级 allow 规则贯通到出口层：从关联头解出 task ID，查该任务授权的本地
	// 靶场并合入 cfg。这样本地放行三套闸门（静态判定/拨号/出口守卫）共用同一
	// 数据源，任务授权一次即可全链路放行，不再依赖全局环境变量开关。
	// 无关联头 / 无回调 / 无授权时保持原 cfg，行为与旧版一致。
	if fnPtr := t.taskAllowedTargets.Load(); fnPtr != nil && *fnPtr != nil {
		corr := req.Header.Get("X-Rapier-Correlation")
		if taskID := corrctx.TaskIDFromCorrelation(corr); taskID > 0 {
			if allowed := (*fnPtr)(taskID); len(allowed) > 0 {
				cfg.AllowLocal = true
				cfg.AllowedLocalTargets = allowed
			}
		}
	}
	if v := db.CheckSelfTarget(cfg, nil, nil, []string{target}); v.Blocked {
		return v
	}
	// 字面量没命中，但域名可能重绑定回本机。非 IP 形态才需要解析。
	if net.ParseIP(host) != nil {
		return db.SelfProtectVerdict{}
	}
	// Failed/timeout resolutions are cached briefly: a black-holed domain would
	// otherwise stall every proxied request for the full dnsResolveTimeout.
	// Successful resolutions are deliberately NOT cached — see dnsFail field.
	if exp, ok := t.dnsFail.Load(host); ok {
		if until, ok := exp.(time.Time); ok && time.Now().Before(until) {
			return db.SelfProtectVerdict{} // recent failure → same "allow" verdict, no re-resolve
		}
		t.dnsFail.Delete(host)
	}
	resolve := t.resolve
	if resolve == nil {
		resolve = defaultResolve
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsResolveTimeout)
	defer cancel()
	ips, err := resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		// 解析失败不该变成放行——由调用方按本地靶场策略决定；这里保持
		// 「无法证明有害就放行」，与登记期 CheckSelfTarget 的口径一致。
		t.dnsFail.Store(host, time.Now().Add(dnsFailCacheTTL))
		return db.SelfProtectVerdict{}
	}
	t.dnsFail.Delete(host) // a successful resolve clears any stale failure entry
	// 关键：把解析出的 IP 与原请求端口一起判定。只传裸 IP 时端口为 0，
	// AllowLocal=1 的本地靶场模式下自身端口（8091/8099）会被错误放行——
	// "自身端口永不放开"必须优先于本地逃生口。构造 host:port 候选串即可
	// 让 CheckSelfTarget 的 targetHostPort 同时拿到 host 与 port。
	hostPorts := make([]string, 0, len(ips))
	for _, ip := range ips {
		hostPorts = append(hostPorts, net.JoinHostPort(ip, portText))
	}
	if v := db.CheckSelfTarget(cfg, nil, nil, hostPorts, port); v.Blocked {
		return db.SelfProtectVerdict{Blocked: true, Reason: "目标域名解析到本机或平台自身服务（" + v.Reason + "）"}
	}
	return db.SelfProtectVerdict{}
}
