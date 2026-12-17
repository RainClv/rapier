package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// 登录失败限流：挡住对管理员口令的在线暴力破解。
//
// 设计取舍：
//   - 不引入 golang.org/x/time/rate 依赖，用标准库实现固定窗口计数即可。
//   - key 用 IP（用户名是单管理员、固定可猜，按它区分没有意义；但同一 IP 下
//     换用户名也无法绕过，因为只有一个有效用户名）。
//   - 只记失败，成功即清零；窗口过期自动重置。达到阈值后返回 429。
//   - 内存有界：定期清理过期条目，避免长期运行下被发现面探测打满内存。

const (
	loginMaxFailures  = 5                // 窗口内允许的最大失败次数
	loginWindow       = 15 * time.Minute // 失败计数窗口
	loginCleanupEvery = 30 * time.Minute // 过期条目清理周期
)

type loginFailure struct {
	count   int
	firstAt time.Time
}

type loginLimiter struct {
	mu     sync.Mutex
	fails  map[string]loginFailure
	lastGC time.Time
	now    func() time.Time    // 可注入，便于测试
	sleep  func(time.Duration) // 可注入，便于测试
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		fails:  make(map[string]loginFailure),
		lastGC: time.Now(),
		now:    time.Now,
		sleep:  time.Sleep,
	}
}

// clientIP 提取最可信的客户端 IP。X-Forwarded-For / X-Real-IP 可被客户端伪造，
// 仅在已知来自可信反代时才应采信——本项目默认单机部署，直接用 RemoteAddr，
// 不理会可伪造的头，避免攻击者通过更换 XFF 绕过限流。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// check 报告该来源是否已被限流（失败次数已达阈值且窗口未过）。
func (l *loginLimiter) check(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.gcLocked(now)
	f, ok := l.fails[key]
	if !ok {
		return false
	}
	if now.Sub(f.firstAt) >= loginWindow {
		delete(l.fails, key)
		return false
	}
	return f.count >= loginMaxFailures
}

// recordFailure 记一次失败；窗口已过则开启新窗口。
func (l *loginLimiter) recordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.gcLocked(now)
	f, ok := l.fails[key]
	if !ok || now.Sub(f.firstAt) >= loginWindow {
		l.fails[key] = loginFailure{count: 1, firstAt: now}
		return
	}
	f.count++
	l.fails[key] = f
}

// lockedStatus 决定失败响应的状态码：限流窗口内返回 429，否则维持 401。
// 锁定用递增延迟抬高爆破成本，但不拒绝校验——正确口令走 clear 放行，
// 所以撞库流量不能把管理员锁在门外。抽成纯函数供登录路径与单测共用。
func lockedStatus(locked bool) int {
	if locked {
		return http.StatusTooManyRequests
	}
	return http.StatusUnauthorized
}

// backoff 返回锁定后的递增等待时间（1s→2s→4s…上限 32s）。只改变爆破成本，
// 不做账号锁定：正确口令仍会放行并 clear，避免攻击者用撞库把管理员锁在门外。
func (l *loginLimiter) backoff(key string) time.Duration {
	l.mu.Lock()
	f := l.fails[key]
	l.mu.Unlock()
	if f.count <= 0 {
		return 0
	}
	n := f.count - loginMaxFailures
	if n < 0 {
		n = 0
	}
	if n > 5 {
		n = 5
	}
	return time.Duration(1<<uint(n)) * time.Second
}

// applyBackoff 在锁定窗口内为口令校验增加延迟。sleep 可注入以便测试。
func (l *loginLimiter) applyBackoff(key string) {
	if l.sleep == nil {
		return
	}
	if d := l.backoff(key); d > 0 {
		l.sleep(d)
	}
}

// clear 在登录成功后清零该来源的失败计数。
func (l *loginLimiter) clear(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
}

func (l *loginLimiter) gcLocked(now time.Time) {
	if now.Sub(l.lastGC) < loginCleanupEvery {
		return
	}
	for k, f := range l.fails {
		if now.Sub(f.firstAt) >= loginWindow {
			delete(l.fails, k)
		}
	}
	l.lastGC = now
}
