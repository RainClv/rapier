// Package netguard 集中「服务端主动发起 HTTP 请求」共用的地址与重定向策略。
//
// 原先 server/egress.go、notify/http.go、server/customtool.go 各自实现同一套
// 判定，口径已经出现漂移（跳数、跨主机比较方式、IPv4-mapped IPv6 处理）。
// 这里只放策略原语；各调用点保留自己的逃生开关与错误文案，避免把部署语义
// 一并搬走。
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// BlockedTargetIP 报告目标 IP 是否默认禁止访问：环回、链路本地（含云元数据
// 169.254.169.254）、未指定、组播。刻意放行 RFC1918——内网代理与自建服务是
// 渗透测试和通知投递的合法目标。
func BlockedTargetIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// BlockedProxyIP 是代理跳的判定：比目标策略宽松，放行本机代理（clash/v2ray
// 常见监听 127.0.0.1），但仍挡链路本地与云元数据——代理落在那里没有正当理由。
func BlockedProxyIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// CheckRedirect 是所有出网客户端共用的重定向策略：有限跳数 + 禁止跨主机。
// 跨主机比较用完整 Host（含端口），避免凭据从 8091 跳到同机另一端口时被带走。
func CheckRedirect(req *http.Request, via []*http.Request, maxHops int) error {
	if len(via) >= maxHops {
		return errors.New("重定向次数过多")
	}
	if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return fmt.Errorf("拒绝跨主机重定向（%s → %s）", via[0].URL.Host, req.URL.Host)
	}
	return nil
}
