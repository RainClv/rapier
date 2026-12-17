package db

import "strings"

// 公共基础设施/CDN 过滤（P5-5）。
//
// insert_assets 自动入范围（AddAutoScope）时，把「公共 CDN/云平台/代码托管/SaaS 等
// 公共基础设施」从目标范围内剔除——它们是渗透测试里最常见的噪声来源：worker 探测目标
// 时随手抓到的 github/cloudflare/aliyun CDN 等第三方域名，不该混进任务基线、拉低覆盖
// 度分母、诱导后续意图去测这些无关的公共资产。
//
// 口径：只拦「确定是公共基础设施」的根域名（eTLD+1 精确匹配 + 显式公共后缀名单）。
// 宁可漏拦也不误伤——某个公司恰好在 cloudflare 上挂了自建站点，其子域仍可经
// subdomain 维度正常入范围（这里只拦根域名级，见 isPublicInfraRoot）。

// publicInfraRoots 是确定性的公共基础设施根域名（eTLD+1）名单。对齐 Pojun 0.4.71
// 「min.io/github/cloudflare/aliyun CDN 等 35 项」的语义：代码托管、CDN、云存储、
// 云平台、SaaS、公共 DNS/证书服务等，被目标方引用但绝非目标自有资产的第三方。
var publicInfraRoots = map[string]bool{
	// 代码托管 / 开源平台
	"github.com":      true,
	"github.io":       true,
	"gitlab.com":      true,
	"gitee.com":       true,
	"bitbucket.org":   true,
	"sourceforge.net": true,
	// CDN / 静态托管
	"cloudflare.com": true,
	"cloudflare.net": true,
	"jsdelivr.net":   true,
	"unpkg.com":      true,
	"fastly.net":     true,
	"akamai.net":     true,
	"akamaiedge.net": true,
	// 云平台 / 云存储
	"amazonaws.com":          true,
	"awsstatic.com":          true,
	"aliyuncs.com":           true,
	"aliyun.com":             true,
	"qcloud.com":             true,
	"myqcloud.com":           true,
	"azure.com":              true,
	"azureedge.net":          true,
	"googleapis.com":         true,
	"gstatic.com":            true,
	"firebaseapp.com":        true,
	"min.io":                 true,
	"digitaloceanspaces.com": true,
	// SaaS / 公共平台
	"google.com":      true,
	"microsoft.com":   true,
	"apple.com":       true,
	"facebook.com":    true,
	"twitter.com":     true,
	"x.com":           true,
	"linkedin.com":    true,
	"youtube.com":     true,
	"googlevideo.com": true,
	"gravatar.com":    true,
	"wp.com":          true,
	"wordpress.com":   true,
	"blogspot.com":    true,
	// 公共 DNS / 证书 / 邮件安全
	"cloudfront.net":   true,
	"1e100.net":        true,
	"googlehosted.com": true,
}

// isPublicInfraRoot reports whether the given domain is the root (eTLD+1) of a known
// public infrastructure / CDN / cloud platform. Only exact root matches count — a
// company's own subdomain under these platforms is NOT blocked (e.g. example.github.io
// has eTLD+1 = example.github.io, which is not in the list).
func isPublicInfraRoot(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	return publicInfraRoots[d]
}
