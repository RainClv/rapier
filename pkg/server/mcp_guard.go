package server

// 外部 MCP 的自保护注入适配层。
//
// norma 的 mcp / mcphttp 是通用 SDK，不能反向依赖本项目的 db 包；而 MCP 是
// 唯一一类「目标由外部进程自己发起连接」的出网口。这里把 db 侧既有的
// CheckSelfTarget / SelfProtectDialControl 包装成 SDK 认识的钩子，在装配时注入：
//
//   - 连接 URL（含 SSE 服务端推送的回调地址）：静态判定，挡字面量与本机端口；
//   - 拨号守卫：挡 DNS 重绑定——静态判定放行的域名在连接时解析到本机也拒；
//   - 工具参数：递归找出 http(s) URL 再判定。stdio 进程自己发请求，Go 侧
//     只能在参数交给它之前拦，网络层的进程隔离仍不可替代。
//
// 与 WebFetch、http_request 共用同一份 db 配置口径（自身端口 / 环回 / ProxyHops）。

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/mcphttp"
)

// mcpURLRe 只认带 scheme 的 http(s) URL：MCP 工具参数里常混着命令、代码、
// 资产 ID 等文本，只挑真正的网络目标判定，避免误伤非 URL 字段。
var mcpURLRe = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\\]+`)

// mcpTargetKeys 是"值即网络目标"的参数字段名。stdio MCP（如 yakit）的子进程
// 自己发包，Go 侧唯一的拦截点就是参数交给它之前；而扫描类工具的目标常是裸
// IP/域名（targets:["127.0.0.1"]），不带 scheme，mcpURLRe 捞不到。这里按字段名
// 精确识别目标，只对这些字段的裸值跑自保护判定——不扫 note/code/payload 等
// 文本字段，守住"非目标文本里的地址不算目标"的既有约定。
var mcpTargetKeys = map[string]bool{
	"target": true, "targets": true,
	"host": true, "hosts": true,
	"ip": true, "ips": true,
	"domain": true, "domains": true,
	"url": true, "urls": true,
	"dest": true, "destination": true,
	"addr": true, "address": true,
	"endpoint": true, "cidr": true, "network": true,
	// 自定义 stdio MCP 常用这些字段名承载真正的网络目标；不纳入就会被当成
	// 普通文本，只跑静态 URL 判定、跳过 DNS 重绑定检查。
	"base_url": true, "baseurl": true, "server_url": true, "serverurl": true,
	"api_url": true, "apiurl": true, "callback": true, "callback_url": true,
	"webhook": true, "webhook_url": true, "listen": true, "listen_addr": true,
}

// mcpSelfProtectCfg 加载统一口径的配置。ProxyHops 必须收集环境代理，
// 否则 Transport 经 HTTP(S)_PROXY 拨号时会被自身端口判定误伤。
func mcpSelfProtectCfg() db.SelfProtectConfig {
	cfg := db.LoadSelfProtectConfig()
	cfg.ProxyHops = db.SelfProtectProxyHops("")
	return cfg
}

// mcpGuardConfig 返回 HTTP/SSE MCP 客户端用的三重守卫。
func mcpGuardConfig() mcphttp.Config {
	cfg := mcpSelfProtectCfg()
	validate := func(raw string) error {
		if v := db.CheckSelfTarget(cfg, nil, nil, []string{raw}); v.Blocked {
			return errors.New(v.Reason)
		}
		return nil
	}
	return mcphttp.Config{
		ValidateURL:  validate,
		ValidateArgs: mcpArgValidator(cfg),
		DialControl:  db.SelfProtectDialControl(cfg),
	}
}

// mcpGuardArgValidate 只返回参数校验，供 stdio MCP 注入（它没有 HTTP 连接，
// 拨号守卫装在 Go 侧对子进程也没有意义）。
func mcpGuardArgValidate() func(json.RawMessage) error {
	return mcpArgValidator(mcpSelfProtectCfg())
}

// mcpLookupHost 可注入以便测试；默认有界解析，避免守卫本身被慢 DNS 拖住。
var mcpLookupHost = func(ctx context.Context, host string) ([]net.IP, error) {
	ips, err := (&net.Resolver{}).LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(ips))
	for _, a := range ips {
		out = append(out, a.IP)
	}
	return out, nil
}

// mcpDomainOnOwnPort 补上 stdio MCP 参数守卫缺失的 DNS 判定：域名本身不是
// 本机字面量，但配了平台自身端口且解析到本机/链路本地时，子进程发出去的请求
// 会打中管理 API。CheckSelfTarget 刻意不解析 DNS，所以这里单独补一层。
func mcpDomainOnOwnPort(cfg db.SelfProtectConfig, raw string) bool {
	host, port := mcpHostPort(raw)
	if host == "" || port == 0 {
		return false
	}
	ports := cfg.OwnPorts
	if ports == nil {
		ports = db.LoadSelfProtectConfig().OwnPorts
	}
	if !ports[port] || net.ParseIP(host) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := mcpLookupHost(ctx, host)
	if err != nil {
		return false // 解析失败交回子进程自己处理，不误伤
	}
	for _, ip := range ips {
		if blockedEgressIP(ip) {
			return true
		}
	}
	return false
}

// mcpHostPort 从 URL / host:port / 裸目标里拆出主机名与端口。
func mcpHostPort(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			p, _ := strconv.Atoi(u.Port())
			return u.Hostname(), p
		}
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, _ := strconv.Atoi(p)
		return strings.Trim(h, "[]"), port
	}
	return s, 0
}

// mcpArgValidator 递归遍历参数 JSON，做两层自保护判定：
//   - 任意字符串里带 scheme 的 http(s) URL（原逻辑，覆盖面广）；
//   - 目标字段名（mcpTargetKeys）的裸值——扫描类工具的 targets/host 常是裸
//     IP/域名，mcpURLRe 捞不到，这是 stdio MCP 绕过守卫的真实缺口。
//
// 解析失败时放行：参数格式错误由 MCP server 自己报错，不该变成守卫误判。
func mcpArgValidator(cfg db.SelfProtectConfig) func(json.RawMessage) error {
	// checkRaw 判定一段可能是目标的值：先扫其中所有 http(s) URL，再把整段
	// 当裸目标喂给 CheckSelfTarget（它内部用 targetHostPort 兼容裸 IP/域名、
	// host:port、IPv6、非标准 IPv4 写法）。两条路都拦，堵住 scheme 有无的差集。
	checkRaw := func(raw string) error {
		for _, u := range mcpURLRe.FindAllString(raw, -1) {
			if verdict := db.CheckSelfTarget(cfg, nil, nil, []string{u}); verdict.Blocked {
				return errors.New(verdict.Reason)
			}
			if mcpDomainOnOwnPort(cfg, u) {
				return errors.New("目标域名解析到平台自身服务，自噬防护永不放开")
			}
		}
		// 裸值判定：整段就是一个目标（可能带端口）。CheckSelfTarget 对非目标
		// 形态（命令、路径、版本串）会因 isLocalHost 为 false 而放行。
		if verdict := db.CheckSelfTarget(cfg, nil, nil, []string{raw}); verdict.Blocked {
			return errors.New(verdict.Reason)
		}
		if mcpDomainOnOwnPort(cfg, raw) {
			return errors.New("目标域名解析到平台自身服务，自噬防护永不放开")
		}
		return nil
	}
	// checkTarget 递归判定目标字段的值：字符串直接判，数组逐项判；对象里
	// 再按字段名筛一层（如 targets:[{host:"127.0.0.1"}]）。
	var checkTarget func(any) error
	checkTarget = func(v any) error {
		switch x := v.(type) {
		case string:
			return checkRaw(x)
		case []any:
			for _, item := range x {
				if err := checkTarget(item); err != nil {
					return err
				}
			}
		case map[string]any:
			for k, item := range x {
				if mcpTargetKeys[strings.ToLower(k)] {
					if err := checkTarget(item); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	// walk 处理非目标字段：只扫 URL（原口径），不碰裸值，避免误伤 note/code。
	var walk func(any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case string:
			for _, u := range mcpURLRe.FindAllString(x, -1) {
				if verdict := db.CheckSelfTarget(cfg, nil, nil, []string{u}); verdict.Blocked {
					return errors.New(verdict.Reason)
				}
				// 非目标字段里的 URL 同样可能域名重绑定回平台自身端口，
				// 不能只做静态判定就放行。
				if mcpDomainOnOwnPort(cfg, u) {
					return errors.New("参数中的 URL 域名解析到平台自身服务，自噬防护永不放开")
				}
			}
		case []any:
			for _, item := range x {
				if err := walk(item); err != nil {
					return err
				}
			}
		case map[string]any:
			for k, item := range x {
				if mcpTargetKeys[strings.ToLower(k)] {
					// 目标字段：走裸值判定；其内部嵌套仍按字段名继续筛。
					if err := checkTarget(item); err != nil {
						return err
					}
					continue
				}
				if err := walk(item); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return func(raw json.RawMessage) error {
		if len(raw) == 0 {
			return nil
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil
		}
		return walk(v)
	}
}
