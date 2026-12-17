package agent

// WebFetch 自保护守卫的注入适配层。
//
// norma 是通用 SDK，不能反向依赖本项目的 db 包；而 WebFetch 又是唯一一个
// 目标 URL 完全由模型给出、且不经过领域执行器传输层守卫的出网点。这里把
// db 侧既有的 CheckSelfTarget / SelfProtectDialControl 包装成 norma 认识的
// 两个函数钩子，经 agentcore.Options 注入。这样 WebFetch 与 http_request
// 共用同一口径：本机 / 平台自身端口永不作为目标，ProxyHops 只放行代理跳。
//
// 两层都要有：静态层挡字面量（请求还没发出就拒），拨号层挡 DNS 重绑定与
// 重定向到本机（连接建立时拒）。少任何一层都会留下"换个写法就穿"的口子。

import (
	"errors"
	"syscall"

	"github.com/RainClv/rapier/pkg/db"
)

// webFetchGuards 返回 WebFetch 的目标校验与拨号守卫。
// proxy 传实际生效的代理地址；SelfProtectProxyHops 会连同 HTTP(S)_PROXY
// 环境变量一起收集，否则本机 recording 代理这一跳会被自身端口判定误伤。
func webFetchGuards(proxy string) (func(string) error, func(string, string, syscall.RawConn) error) {
	cfg := db.LoadSelfProtectConfig()
	cfg.ProxyHops = db.SelfProtectProxyHops(proxy)
	validate := func(raw string) error {
		if v := db.CheckSelfTarget(cfg, nil, nil, []string{raw}); v.Blocked {
			return errors.New(v.Reason)
		}
		return nil
	}
	return validate, db.SelfProtectDialControl(cfg)
}
