package traffic

import (
	"fmt"
	"net"
	"strings"
)

// ParseHostFilter 把一段「目标主机清单」编译成 host 匹配函数。
//
// 清单用逗号、空格或换行分隔，每一项是：
//
//	example.com        精确匹配该主机（大小写不敏感）
//	*.example.com      匹配 example.com 及其任意层级子域
//	.example.com       同 *.example.com（cookie domain 的写法，一并接受）
//	192.168.1.10       精确匹配该 IP
//	10.0.0.0/8         匹配该网段内的任意 IP
//	*                  匹配一切（与空清单等价）
//
// 空清单编译成「全匹配」——调用方据此实现「未配置过滤 = 全量转发」的默认值，
// 而不是把它当成「什么都不匹配」。
//
// 端口不支持：CONNECT 隧道里的 Host 带 ":443"，而明文 HTTP 的 Host 通常不带，
// 同一个目标在两条路径上的端口表现不一致，按端口过滤会出现「一半流量没被过滤」
// 的静默偏差。宁可让人用 yak 自己的规则去做端口级过滤。
func ParseHostFilter(spec string) (func(host string) bool, error) {
	items := splitFilterItems(spec)
	if len(items) == 0 {
		return func(string) bool { return true }, nil
	}

	type rule struct {
		exact   string
		suffix  string
		ip      net.IP
		network *net.IPNet
	}
	rules := make([]rule, 0, len(items))

	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		// 允许直接粘 URL：去掉 scheme 与路径，剩下的才是主机。
		//
		// 顺序很重要：CIDR（10.0.0.0/8）里的 '/' 是网段分隔符，不是路径分隔符，
		// 所以先判 CIDR 再剥路径——反过来会把 "10.0.0.0/8" 截成 "10.0.0.0"，
		// 网段退化成单个 IP，覆盖范围悄悄缩小。
		if i := strings.Index(item, "://"); i >= 0 {
			item = item[i+3:]
			if j := strings.IndexAny(item, "/?#"); j >= 0 {
				item = item[:j]
			}
		}
		item = strings.TrimSuffix(strings.TrimSpace(item), ".")
		if item == "" {
			continue
		}
		if strings.EqualFold(item, "*") {
			return func(string) bool { return true }, nil
		}
		if _, _, err := net.SplitHostPort(item); err == nil {
			return nil, fmt.Errorf("目标 %q 不支持端口限定（CONNECT 与明文 HTTP 的端口表现不一致）", item)
		}

		switch {
		case strings.HasPrefix(item, "*.") || strings.HasPrefix(item, "."):
			base := strings.TrimPrefix(strings.TrimPrefix(item, "*"), ".")
			base = strings.ToLower(base)
			if base == "" {
				return nil, fmt.Errorf("目标 %q 的通配域名部分为空", raw)
			}
			rules = append(rules, rule{suffix: base})
		case strings.Contains(item, "/"):
			_, network, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("目标 %q 不是合法的网段: %w", item, err)
			}
			rules = append(rules, rule{network: network})
		default:
			lower := strings.ToLower(item)
			if ip := net.ParseIP(lower); ip != nil {
				rules = append(rules, rule{ip: ip})
				continue
			}
			rules = append(rules, rule{exact: lower})
		}
	}

	if len(rules) == 0 {
		return func(string) bool { return true }, nil
	}

	return func(host string) bool {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" {
			return false
		}
		for _, r := range rules {
			switch {
			case r.network != nil:
				if ip := net.ParseIP(h); ip != nil && r.network.Contains(ip) {
					return true
				}
			case r.ip != nil:
				if ip := net.ParseIP(h); ip != nil && ip.Equal(r.ip) {
					return true
				}
			case r.suffix != "":
				if h == r.suffix || strings.HasSuffix(h, "."+r.suffix) {
					return true
				}
			case h == r.exact:
				return true
			}
		}
		return false
	}, nil
}

// splitFilterItems 按逗号/空白/换行切分清单。
func splitFilterItems(spec string) []string {
	return strings.FieldsFunc(spec, func(r rune) bool {
		switch r {
		case ',', ' ', '\t', '\n', '\r', ';', '、':
			return true
		}
		return false
	})
}
