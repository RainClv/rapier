package db

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// 平台自保护：阻止 agent 把平台自己当成靶标。
//
// 这与 notify 包的出站 SSRF 防护是**反方向**的：notify 防的是"通知投递打出去"
// （isBlockedDialIP 挂在 http.Transport 的拨号钩子上），这里防的是"agent 把
// 127.0.0.1:8091（平台 HTTP API）或 127.0.0.1:8099（流量代理）登记成资产、
// 派成意图、进而让 worker 去打自己"。两条通道互不复用的原因是语境完全不同：
// 出站投递关心凭据不漏给内网，目标集关心的是不自噬——一个要挡私网元数据，
// 一个必须放行 RFC1918 私网（内网本来就是渗透测试的合法目标）。
//
// 判定分两级：
//  1. 平台自身服务（host 是本机 且 port ∈ 自身端口集）→ 无条件拒，无视逃生口。
//     这是蒸馏条目里"自身监听地址永不入目标集"的字面落地。
//  2. 本机地址（环回 / 链路本地 / 未指定 / 组播 / localhost）→ 默认拒；
//     RAPIER_ALLOW_LOCAL=1 可放行（本地靶场是真实用法，一刀切会卡死）。旧开关名兼容见 AllowLocalEnabled。
//
// 刻意**不解析 DNS**：域名 → 本机 IP 的判定会引入 TOCTOU（登记时解析到公网、
// 真正连接时解析回环回），而这层判定是登记期的静态检查，不是拨号期的最终闸门。
// 想挡 DNS 重绑定要在拨号钩子上做——那是执行层的事，见档案 P3-4 记录。

const (
	// AllowLocalEnv 是本地目标放行的**唯一全局开关**，同时驱动 agent 工具静态/拨号
	// 判定（本包）与服务端出站判定（server/egress.go）。默认关闭。
	// 渗透业务的主路径不用它——任务级 allow 规则经 audit 关联头贯通三套闸门；
	// 这个开关只兜底「无任务上下文」的本地访问（如手动探测、配置面自检）。
	//
	// 刻意与 notify 的 RAPIER_NOTIFY_ALLOW_LOCAL 分开：通知投递是发往外部服务的
	// 独立语义，与"本平台访问本机靶场"无关，合并会让只想要前者的部署暴露后者。
	AllowLocalEnv = "RAPIER_ALLOW_LOCAL"

	// 旧开关名，仅作向后兼容别名保留（新部署统一用 AllowLocalEnv）。读取优先级见
	// AllowLocalEnabled。存量部署设了旧开关仍生效，无需改配置即可升级。
	AllowLocalTargetsEnv = "RAPIER_ALLOW_LOCAL_TARGETS"

	// SelfPortsEnv 覆盖平台自身端口集（逗号分隔），自定义监听端口时用。
	// 不设置时用默认值：8091 = main 的 -addr 默认端口，8099 = main 的 -proxy 默认端口。
	SelfPortsEnv = "RAPIER_SELF_PORTS"
)

// AllowLocalEnabled 返回全局「本地目标放行」是否开启。
// 单一读入口：新开关 RAPIER_ALLOW_LOCAL 优先；未设置时兼容旧的两个别名
// （RAPIER_ALLOW_LOCAL_TARGETS / RAPIER_EGRESS_ALLOW_LOCAL），让存量部署平滑过渡。
// 这样功能上只有一个开关，历史配置不会突然失效。
func AllowLocalEnabled() bool {
	if v := strings.TrimSpace(os.Getenv(AllowLocalEnv)); v != "" {
		return envBool(AllowLocalEnv)
	}
	if envBool(AllowLocalTargetsEnv) {
		return true
	}
	// RAPIER_EGRESS_ALLOW_LOCAL 的常量定义在 server 包（避免 db→server 反向依赖），
	// 这里直接按字面量读别名。
	return envBool("RAPIER_EGRESS_ALLOW_LOCAL")
}

// SelfProtectConfig 是自保护判定的运行时配置。零值是安全的：
// OwnPorts=nil 时按默认端口集 {8091, 8099} 处理；AllowLocal=false。
type SelfProtectConfig struct {
	OwnPorts   map[int]bool // 平台自身监听端口；nil → 用默认集合
	AllowLocal bool         // 是否允许环回/链路本地作为目标（本地靶场）

	// ProxyHops 是「已知代理端点」集合，键为拨号地址形态 host:port（见
	// SelfProtectDialControl）。走 recording 代理时 Transport 拨的是代理而非
	// 目标，若不带这个集合，拨号守卫会把 127.0.0.1:8099 当成「平台自身端口」
	// 拒掉，导致所有走代理的原生 HTTP 工具全废（体检报告 P1-1）。
	//
	// 它是**逐跳判定**的关键：命中 ProxyHops 只放行「这一跳是代理」，不等于
	// 放行目标——目标 URL 仍必须在请求发起前由 CheckSelfTarget 静态判定
	// （域名重绑定等拨号期风险由 recording 代理侧的出口守卫兜底）。nil 时
	// 不放行任何代理跳，保持零值安全。
	ProxyHops map[string]bool

	// AllowedLocalTargets 是任务级 allow 规则显式授权的本地目标集合
	// （host:port 或 host，见 targetHostPort）。它让"本地靶场放行"从全局环境
	// 开关降级为任务级授权：某任务的 allow 规则命中本机地址时才放行。
	// 平台自身端口（OwnPorts）仍优先拒绝，任务规则无法覆盖自噬防护。
	AllowedLocalTargets map[string]bool
}

// defaultOwnPorts 是平台自身的默认监听端口。改动 main.go 的 flag 默认值时
// 必须同步这里，否则默认配置会漏保护——更稳妥的是用 SelfPortsEnv 显式覆盖。
func defaultOwnPorts() map[int]bool {
	return map[int]bool{8091: true, 8099: true}
}

// LoadSelfProtectConfig 从环境变量加载配置。每次调用都读 env，
// 因此测试可以用 t.Setenv 改变行为而无需包级全局可变状态（本项目刻意
// 不在 db 包引入包级可变配置：那会让并发测试互相污染）。闸门是低频操作
// （只在 insert_assets / add_intent 时调用），读几个 env 的开销可以忽略。
func LoadSelfProtectConfig() SelfProtectConfig {
	cfg := SelfProtectConfig{
		OwnPorts:   defaultOwnPorts(),
		AllowLocal: AllowLocalEnabled(),
	}
	if raw := strings.TrimSpace(os.Getenv(SelfPortsEnv)); raw != "" {
		ports := make(map[int]bool)
		for _, part := range strings.Split(raw, ",") {
			if p, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && p > 0 && p < 65536 {
				ports[p] = true
			}
		}
		// 配置为空（全是非法值）时保留默认，避免手滑把保护关掉。
		if len(ports) > 0 {
			cfg.OwnPorts = ports
		}
	}
	return cfg
}

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	return v == "1" || strings.EqualFold(v, "true")
}

// SelfProtectProxyHops 收集「可能成为拨号对象的代理端点」，键与拨号钩子里
// 的 address 同形（host:port）。与 server/egress.go 的 egressProxyHops 同构，
// 但独立在 db 包——db 不能反向 import server（会成环）。
//
// 必须同时收集显式代理与 HTTP(S)_PROXY 环境变量：domainClient 的 Transport
// 默认就是 http.ProxyFromEnvironment，即便任务没配 runEnv.Proxy，环境代理仍
// 会接管拨号；只收显式代理会让这条路径继续误伤。两者都收不会放宽目标判定
// ——目标 URL 由 CheckSelfTarget 独立静态判定，与这里的代理跳放行无关。
func SelfProtectProxyHops(explicit string) map[string]bool {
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

// SelfProtectVerdict 是一条自保护判定结果。
type SelfProtectVerdict struct {
	Blocked bool
	Reason  string
}

var (
	verdictAllow = SelfProtectVerdict{}
	verdictOwn   = SelfProtectVerdict{
		Blocked: true,
		Reason:  "平台自身服务地址（HTTP API / 流量代理），永不作为测试目标",
	}
	verdictLocal = SelfProtectVerdict{
		Blocked: true,
		Reason:  "本机/链路本地地址默认不作为目标；如为本地靶场，设置 " + AllowLocalTargetsEnv + "=1",
	}
)

// CheckSelfTarget 判定一组目标候选串（域名 / IP / URL）是否触及自保护红线。
// extraPorts 是候选串之外已知的端口（如 service 资产的 Port 字段）——
// 只在 host 被判为本机时参与自身端口判定，避免误伤"目标服务恰好也用 8091"。
func CheckSelfTarget(cfg SelfProtectConfig, domains, ips, urls []string, extraPorts ...int) SelfProtectVerdict {
	if cfg.OwnPorts == nil {
		cfg.OwnPorts = defaultOwnPorts() // 零值安全：nil 也按默认端口集保护
	}
	// 结构性地不存在本机目标：连 host 都不用解析。
	if len(domains) == 0 && len(ips) == 0 && len(urls) == 0 {
		return verdictAllow
	}

	var localPorts []int
	for _, group := range [][]string{domains, ips, urls} {
		for _, raw := range group {
			host, port := targetHostPort(raw)
			if host == "" {
				continue
			}
			if !isLocalHost(host) {
				continue // 公网/私网目标：不是自己，放行
			}
			// 平台自身端口优先：即使任务 allow 规则显式授权也不能放行（自噬防护）。
			if port > 0 && cfg.OwnPorts[port] {
				// 落入 localPorts，交给下方 verdictOwn 统一拒绝。
			} else if cfg.AllowedLocalTargets != nil &&
				((port == 0 && cfg.AllowedLocalTargets[host]) ||
					(port > 0 && cfg.AllowedLocalTargets[net.JoinHostPort(host, strconv.Itoa(port))])) {
				// 任务级 allow 规则授权的本地目标：视为已授权，跳过本机地址判定。
				// host 级授权只匹配无端口的目标；带端口必须精确匹配 host:port，
				// 避免一条 127.0.0.1 授权隐式放行该主机所有端口。
				continue
			}
			if port > 0 {
				localPorts = append(localPorts, port)
			}
			// 命中本机 host，但端口未知（例如只填了 IP）。记一个 0，
			// 让下面的环回判定生效；extraPorts 稍后补上端口信息。
			localPorts = append(localPorts, 0)
		}
	}
	if len(localPorts) == 0 {
		return verdictAllow
	}
	localPorts = append(localPorts, extraPorts...)

	// 自身端口优先：即使逃生口打开也拒。
	for _, p := range localPorts {
		if p > 0 && cfg.OwnPorts[p] {
			return verdictOwn
		}
	}
	if cfg.AllowLocal {
		return verdictAllow
	}
	return verdictLocal
}

// targetHostPort 从一个候选串里拆出 host 与端口。
// 只把"本机形态"的 host:port 当端口串拆，避免把 example.com:8080 误判成 host。
func targetHostPort(raw string) (host string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			host = u.Hostname()
			if p := u.Port(); p != "" {
				port, _ = strconv.Atoi(p)
			}
			return host, port
		}
	}
	// IPv6 裸地址 / [::1]:port
	if h, p, err := net.SplitHostPort(s); err == nil {
		if isLocalHost(h) {
			port, _ = strconv.Atoi(p)
			return h, port
		}
		return h, port
	}
	return s, 0
}

// normalizeIPv4 把非标准 IPv4 写法归一成严格点分十进制，供 isLocalHost 识别。
// net.ParseIP 只认严格点分十进制，而 OS 的 getaddrinfo 接受等价写法——curl 等
// shell 工具走 OS 解析，能绕过守卫直打 127.0.0.1:8091（体检报告 P1-3）。
//
// 支持的形态（与 inet_aton 的经典规则对齐）：
//   - 单整数：2130706433 / 0x7f000001 / 017700000001（10/16/8 进制）
//   - 点分 1~3 段：127.1（=127.0.0.1）/ 0x7f.1 / 127.0.1（=127.0.0.1）
//   - 严格 4 段：net.ParseIP 已覆盖，这里不处理
//
// 只在所有段都是纯数字/合法前缀时归一；含字母域名（example.com）或非法段
// （>255）返回原串，不误伤。IPv6（含冒号）直接返回原串。
func normalizeIPv4(host string) string {
	h := strings.TrimSpace(host)
	if h == "" || strings.ContainsAny(h, ":") {
		return host // IPv6 / 带端口形态交给上层
	}
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return host
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		n, err := parseIPv4Part(part)
		if err != nil {
			return host // 含非数字字符 → 域名，原样返回
		}
		nums[i] = n
	}
	// inet_aton 规则：a.b.c.d 每段 ≤255；a.b.c 的 c 是 16 位；a.b 的 b 是 24 位；
	// a 单段是完整 32 位。且最后一段的位数上限由「前面有几段」决定。
	switch len(nums) {
	case 4:
		for _, n := range nums {
			if n > 255 {
				return host
			}
		}
	case 3:
		if nums[0] > 255 || nums[1] > 255 || nums[2] > 0xffff {
			return host
		}
	case 2:
		if nums[0] > 255 || nums[1] > 0xffffff {
			return host
		}
	case 1:
		if nums[0] > 0xffffffff {
			return host
		}
	}
	// inet_aton 规则：前 n-1 段各占高 8 位（shift=24,16,8...），
	// 最后一段吃掉剩余全部低位（shift=0）。例：127.1 → 127<<24 | 1 → 127.0.0.1；
	// 127.0.1 → 127<<24 | 0<<16 | 1 → 127.0.0.1；2130706433 单段 → 直接 0x7f000001。
	var addr uint32
	for i, n := range nums {
		shift := uint(0)
		if i < len(nums)-1 {
			shift = uint(8 * (3 - i))
		}
		addr |= uint32(n) << shift
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
}

// parseIPv4Part 解析单段：支持 0x 前缀（16 进制）、0 前缀（8 进制）、纯十进制。
func parseIPv4Part(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	base := 10
	digits := s
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "0x") {
		base, digits = 16, s[2:]
		if digits == "" {
			return 0, fmt.Errorf("bad hex")
		}
	} else if len(s) > 1 && s[0] == '0' {
		base, digits = 8, s[1:]
	}
	return strconv.ParseUint(digits, base, 32)
}

// isLocalHost 判定 host 是否是"本机"形态：环回 / 链路本地 / 未指定 / 组播
// / localhost 域名。不解析 DNS（见文件头注释）。
func isLocalHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") || strings.HasSuffix(strings.ToLower(h), ".localhost") {
		return true
	}
	// 非标准 IPv4 写法（127.1 / 2130706433 / 0x7f000001）先归一再判（P1-3）。
	h = normalizeIPv4(h)
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	// IPv4-mapped IPv6（::ffff:127.0.0.1）还原成 IPv4 再判，否则绕过检查。
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// SelfProtectDialControl 是 http.Transport 拨号器的 Control 钩子，供 agent 领域
// 执行器（http_request 等）在【连接建立时】挡住「打自己」——DNS 重绑定（登记期解析
// 到公网、连接期解析回环回）靠这一层兜底，静态的 CheckSelfTarget 挡不住。
// 口径与 CheckSelfTarget 第二级一致：本机/链路本地默认拒，RAPIER_ALLOW_LOCAL=1
// 放行（本地靶场）；平台自身端口（8091/8099 或 RAPIER_SELF_PORTS）永不放开。
// 任务级 allow 规则经 audit 关联头注入 cfg.AllowedLocalTargets，是业务主路径（见 domain_http.go）。
// 与 server/egress.go 的 blockInternalEgressDial 不同：那边挡的是「服务端出站」的
// 环回/链路本地，这边放行 RFC1918 私网（内网是渗透测试合法目标），只挡本机自噬。
//
// 逐跳判定（体检报告 P1-1）：拨号对象若是已知代理端点（ProxyHops），直接放行这一跳
// ——因为 recording 代理通常就是 127.0.0.1:8099，会被下面的自身端口判定误伤，导致
// 走代理时所有目标全废。**放行代理跳 ≠ 放行目标**：目标 URL 必须在请求发起前由
// CheckSelfTarget 静态判定（agent/domain_http.go 等已调用）；代理出口侧的 DNS
// 重绑定兜底由 recording 代理的出口守卫承担。
func SelfProtectDialControl(cfg SelfProtectConfig) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		// 代理跳前置放行：must be before isLocalHost/OwnPorts，否则 8099 代理被当自身端口拒。
		if cfg.ProxyHops[address] {
			return nil
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			// 无端口形态（罕见），退化为 host 判定。
			host = address
		}
		h := strings.Trim(strings.TrimSpace(host), "[]")
		if !isLocalHost(h) {
			return nil
		}
		if port, err := strconv.Atoi(portStr); err == nil && port > 0 && cfg.OwnPorts[port] {
			return fmt.Errorf("拒绝访问平台自身服务端口 %d（自噬防护，永不放开）", port)
		}
		if cfg.AllowLocal {
			return nil
		}
		return fmt.Errorf("拒绝访问本机/链路本地地址 %s（如为本地靶场，设置 %s=1）", h, AllowLocalTargetsEnv)
	}
}
