package agent

// 客户端 UA 池。
//
// 领域执行器过去统一写死 "RAPIER/domain-executor"，这在实战里是最直接的指纹：
// 目标侧一眼能把流量归到某个工具，WAF/蜜罐规则可直接封。统一改成「按任务稳定
// 分配一个主流浏览器 UA」——同一任务内永不更换（任务内换 UA 本身就比固定 UA
// 更可疑），跨任务分散。
//
// 只做 UA，不做 TLS 指纹伪装：裸 Chrome UA 配 Go 默认 TLS 是"半吊子伪装"，
// 在很多检测里比诚实 UA 更可疑。这里的目标不是"骗过所有检测"，而是不主动
// 把自己标成扫描器——需要更强伪装时由 task 级 proxy / 外部工具承担。
//
// 可配置：settings 键 web_ua_pool（JSON 字符串数组），空/非法回落默认池。

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// defaultUAPool 是默认 UA 池：两个近版本 Windows Chrome，覆盖绝大多数真实
// 浏览流量；数量少是为了让「任务内稳定」这个纪律真正生效。
func defaultUAPool() []string {
	return []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	}
}

// uaPoolFromSetting 解析 settings 的 JSON 数组；空/非法/全空条目回落默认池。
func uaPoolFromSetting(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return defaultUAPool()
	}
	var pool []string
	if err := json.Unmarshal([]byte(raw), &pool); err != nil {
		return defaultUAPool()
	}
	out := make([]string, 0, len(pool))
	for _, ua := range pool {
		if ua = strings.TrimSpace(ua); ua != "" {
			out = append(out, ua)
		}
	}
	if len(out) == 0 {
		return defaultUAPool()
	}
	return out
}

// pickUA 按任务稳定分配：FNV-1a(taskID) % len(pool)。taskID<=0（chat 等非任务
// 运行）返回池首项——会话内同样保持稳定。
func pickUA(pool []string, taskID int64) string {
	if len(pool) == 0 {
		pool = defaultUAPool()
	}
	if taskID <= 0 {
		return pool[0]
	}
	h := fnv.New64a()
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(taskID))
	_, _ = h.Write(buf[:])
	return pool[h.Sum64()%uint64(len(pool))]
}

// resolveUA 返回本次请求应使用的 UA：显式 header 优先（调用方自己指定就不动），
// 否则按 ctx 里的任务 ID 稳定分配，再否则用池首项。
func resolveUA(ctx context.Context, explicit string, pool []string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	return pickUA(pool, RunInfoFrom(ctx).TaskID)
}

// LoadUAPool 从 DB 读 settings（失败静默回落默认池——UA 是增益不是正确性闸门）。
func LoadUAPool(pg *db.DB) []string {
	if pg == nil {
		return defaultUAPool()
	}
	raw, ok, err := pg.GetSetting("web_ua_pool")
	if err != nil || !ok {
		return defaultUAPool()
	}
	return uaPoolFromSetting(raw)
}
