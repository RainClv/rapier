package server

import (
	"net"
	"net/url"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// taskAllowedLocalTargets 从任务级 allow 规则构造本地目标放行集合。
// 只收录"本机形态"的授权目标（环回 / localhost / 链路本地），公网目标本来就
// 不受自保护限制，无需进这个集合。平台自身端口 8091/8099 由 db 层优先拒绝，
// 即便这里收录也无法覆盖自噬防护。
//
// 支持的规则形式：
//   - exact_ip: 127.0.0.1 / ::1 / 169.254.x
//   - exact_url: http://127.0.0.1:13000
//   - fuzzy_ip / fuzzy_url: 本机能匹配到的字面量（保守起见只收字面量本机段）
func taskAllowedLocalTargets(rules []db.AssetInterceptRule) map[string]bool {
	out := map[string]bool{}
	for _, r := range rules {
		if !r.Enabled || r.Action != "allow" {
			continue
		}
		p := strings.TrimSpace(r.Pattern)
		if p == "" {
			continue
		}
		switch r.Kind {
		case "exact_ip", "fuzzy_ip":
			host := p
			if h, port, err := net.SplitHostPort(p); err == nil {
				host = h
				if port != "" {
					out[net.JoinHostPort(host, port)] = true
				}
			}
			if isLocalTargetHost(host) {
				out[host] = true
			}
		case "exact_url", "fuzzy_url":
			u, err := url.Parse(p)
			if err != nil {
				continue
			}
			host := u.Hostname()
			if !isLocalTargetHost(host) {
				continue
			}
			out[host] = true
			if port := u.Port(); port != "" {
				out[net.JoinHostPort(host, port)] = true
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isLocalTargetHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast()
}
