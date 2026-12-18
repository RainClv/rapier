package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/internal/norma/mcp"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/traffic"
)

// yakForwarder 把 RAPIER 捕获到的流量**再**转发一份给 yak 的 MITM。
//
// 形态是链式代理，不是替换：
//
//	客户端 ──▶ RAPIER MITM ──▶ yak MITM ──▶ 目标
//	             │                 │
//	             └── 照常落 RAPIER    └── 落 yak（risk / web fuzzer / 指纹可用）
//
// RAPIER 自己的捕获与落库完全不受影响，只是出网多了一跳——这正是「流量捕获
// 保留」的要求：RAPIER 仍是流量的第一站，yak 只是多一个观察者。
//
// **按目标过滤**：默认转发全部流量；配置目标清单后，只有清单内的目标走 yak，
// 其余流量仍走原来的出口（全局代理或直连）。过滤点在 RAPIER 这一侧而不是 yak
// 侧——不匹配的请求根本不进 yak，yak 不必重复解密一遍，库里也不会积攒与授权
// 范围无关的流量，日后 query_http_flow 回查时看到的是信号而非噪音。
//
// 为什么必须常驻：yak 的 MITM v2 是 MCP 进程内的后台服务，宿主进程一退出
// 监听端口就消失（实测：start_mitm_v2 后 MCP 进程退出 → 端口随之消失）。
// agent 装配期那些 MCP 连接是短命的（用完即 Close），撑不住一条常驻的
// 抓包链路，所以这里自己持有一条 stdio 连接。
type yakForwarder struct {
	mu       sync.Mutex
	cl       *mcp.Client
	upstream string // 当前占用的上游（"http://127.0.0.1:8089"）
}

const (
	// yakForwardServerName 是流量转发所用 MCP 的名字，与 MCP 页里登记的一致。
	yakForwardServerName = "yakit"
	// defaultYakMitmPort 是 yak MITM v2 的默认监听端口。
	defaultYakMitmPort = 8089
	// yakStartMitmTool 是 MCP 工具的完整名（MCP 工具统一带 mcp__<server>__ 前缀）。
	yakStartMitmTool = "mcp__" + yakForwardServerName + "__start_mitm_v2"
)

// upstreamProxySetter 是转发器对流量代理的最小依赖（*traffic.Traffic 满足）。
// 抽成接口是为了测试时不必拉起真实的 mitmproxy。
//
// 用 SetConditionalUpstream 而不是 SetUpstreamProxy：yak 占用的是**条件槽**，
// 全局代理槽保持独立。两者共用一个槽时，改全局代理会顺手把 yak 的上游顶掉
// （链式代理当场断掉，且 yak 侧仍以为自己在转发），这类互相踩踏的 bug 只有
// 把两个职责拆开才不会再犯。
type upstreamProxySetter interface {
	SetConditionalUpstream(raw string, match func(host string) bool) error
	ClearConditionalUpstream()
}

// yakMCPConfig 是转发所需的最小 MCP 配置视图（不引入 db 层的其他依赖）。
type yakMCPConfig struct {
	command string
	args    []string
	env     map[string]string
}

// lookupYakMCP 从已登记的 MCP 里取 yakit 的 stdio 配置。转发复用 MCP 页里
// 那条登记项——不另设一份「yak 路径」设置，避免两处配置漂移。
func lookupYakMCP(pg *db.DB) (yakMCPConfig, error) {
	all, err := pg.ListMCP()
	if err != nil {
		return yakMCPConfig{}, err
	}
	for _, m := range all {
		if m.Name != yakForwardServerName {
			continue
		}
		if !m.Enabled {
			return yakMCPConfig{}, fmt.Errorf("MCP %q 已被停用，无法用于流量转发", yakForwardServerName)
		}
		if m.Transport != "stdio" {
			return yakMCPConfig{}, fmt.Errorf("MCP %q 的传输方式是 %q，流量转发只支持 stdio", yakForwardServerName, m.Transport)
		}
		if strings.TrimSpace(m.Command) == "" {
			return yakMCPConfig{}, fmt.Errorf("MCP %q 缺少 command", yakForwardServerName)
		}
		return yakMCPConfig{
			command: m.Command,
			args:    decodeStrSlice(m.Args),
			env:     decodeStrMap(m.Env),
		}, nil
	}
	return yakMCPConfig{}, fmt.Errorf("没有名为 %q 的 MCP（先在 MCP 页接入本地 yak）", yakForwardServerName)
}

// start 拉起 yak 的 MITM 并把**匹配目标**的流量上游指向它。
//
// downstream 是可选的二级出口（settings.global_proxy）：yak 的 MITM 支持
// downstreamProxy 继续往外链，于是全局出口代理不会被 yak 转发顶掉——链路变成
// 客户端 → RAPIER MITM → yak MITM → 全局代理 → 目标。
//
// match 决定哪些目标走 yak；nil 表示不过滤（全部目标都转发）。
func (f *yakForwarder) start(ctx context.Context, pg *db.DB, tr upstreamProxySetter, port int, downstream string, match func(host string) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cl != nil {
		return nil // already running
	}
	cfg, err := lookupYakMCP(pg)
	if err != nil {
		return err
	}
	if port <= 0 {
		port = defaultYakMitmPort
	}

	cl, err := mcp.NewStdioClientWithGuard(ctx, yakForwardServerName, cfg.command, cfg.env, mcpGuardArgValidate(), cfg.args...)
	if err != nil {
		return fmt.Errorf("启动 yak MCP 失败: %w", err)
	}
	tools, err := cl.Tools(ctx)
	if err != nil {
		_ = cl.Close()
		return fmt.Errorf("读取 yak 工具列表失败: %w", err)
	}
	var startMitm actool.CoreTool
	for _, t := range tools {
		if t.Name() == yakStartMitmTool {
			startMitm = t
			break
		}
	}
	if startMitm == nil {
		_ = cl.Close()
		return fmt.Errorf("yak MCP 没有 %s（版本不匹配？）", yakStartMitmTool)
	}

	args := map[string]any{"host": "127.0.0.1", "port": port}
	if downstream != "" {
		args["downstreamProxy"] = downstream
	}
	raw, err := json.Marshal(args)
	if err != nil {
		_ = cl.Close()
		return err
	}
	res, err := startMitm.Call(ctx, raw, nil)
	if err != nil {
		_ = cl.Close()
		return fmt.Errorf("启动 yak MITM 失败: %w", err)
	}
	text := resultText(res)
	var parsed struct {
		Status  string `json:"status"`
		Summary struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		_ = cl.Close()
		return fmt.Errorf("解析 yak MITM 启动结果失败: %w (%s)", err, text)
	}
	if parsed.Status != "started" {
		_ = cl.Close()
		return fmt.Errorf("yak MITM 未启动: %s", text)
	}
	host := parsed.Summary.Host
	if host == "" {
		host = "127.0.0.1"
	}
	mitmPort := parsed.Summary.Port
	if mitmPort == 0 {
		mitmPort = port
	}
	upstream := fmt.Sprintf("http://%s:%d", host, mitmPort)
	// 条件上游：只有 match 命中的目标走 yak，其余仍走全局出口。
	if match == nil {
		// 未配置过滤 = 全部目标都转发。用一个恒真匹配器表达，
		// 而不是另开一条「无条件」分支——两条路径的差异只在过滤器。
		match = func(string) bool { return true }
	}
	if err := tr.SetConditionalUpstream(upstream, match); err != nil {
		_ = cl.Close()
		return fmt.Errorf("设置流量上游失败: %w", err)
	}
	f.cl = cl
	f.upstream = upstream
	log.Printf("[yak] 流量转发已开启：RAPIER MITM → %s（yak MITM 常驻连接）", upstream)
	return nil
}

// stop 关掉转发并清除条件上游，让所有流量回到全局出口代理（或直连）。
//
// 这里不再「恢复上游」——条件上游是独立槽位，清掉它就等于恢复。全局上游槽
// 全程由 global_proxy 管理，转发器的开关不该去动它。
func (f *yakForwarder) stop(tr upstreamProxySetter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cl != nil {
		_ = f.cl.Close()
		f.cl = nil
	}
	if f.upstream != "" {
		tr.ClearConditionalUpstream()
		f.upstream = ""
		log.Printf("[yak] 流量转发已关闭，流量回到原有出口")
	}
}

// running 报告转发是否处于开启状态。
func (f *yakForwarder) running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cl != nil
}

// upstreamURL 返回当前占用的上游地址（未开启时为空）。
func (f *yakForwarder) upstreamURL() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.upstream
}

// resultText 取出工具结果里的文本内容。
func resultText(res actool.Result) string {
	var sb strings.Builder
	for _, c := range res.Content {
		sb.WriteString(c.Text)
	}
	return strings.TrimSpace(sb.String())
}

// yakForwardTimeout 是一次 MITM 启动/握手的时间上限。yak 冷启动实测 0.33s，
// 留足余量给磁盘慢的机器。
const yakForwardTimeout = 30 * time.Second

// yakMitmPortFromSettings 读端口设置，非法值回落默认。
func yakMitmPortFromSettings(pg *db.DB) int {
	if v, ok, _ := pg.GetSetting(settingYakMitmPort); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return defaultYakMitmPort
}

// yakTargetsFromSettings 读目标过滤清单并编译成匹配器。
//
// 空清单 → 匹配一切（全量转发），这是默认值：过滤是可选的收紧手段，不该让
// 用户为了「先跑起来」先去配一份清单。
func yakTargetsFromSettings(pg *db.DB) (func(host string) bool, string, error) {
	raw, _, _ := pg.GetSetting(settingYakForwardTargets)
	spec := strings.TrimSpace(raw)
	match, err := traffic.ParseHostFilter(spec)
	if err != nil {
		return nil, spec, err
	}
	return match, spec, nil
}

// SetYakForwardEnabled 开启/关闭 yak 流量转发。转发开启时占用 traffic 的**条件**
// 上游槽，全局出口代理下沉为 yak MITM 的 downstreamProxy；关闭时清除条件上游，
// 流量回到全局出口（全局出口槽本身始终由 global_proxy 管理，转发器不碰它）。
func (m *Manager) SetYakForwardEnabled(on bool, port int) error {
	if err := m.pg.SetBool(settingYakForward, on); err != nil {
		return err
	}
	if port > 0 {
		if err := m.pg.SetSetting(settingYakMitmPort, strconv.Itoa(port)); err != nil {
			return err
		}
	}
	m.mu.Lock()
	tr := m.traffic
	fwd := m.yakFwd
	m.mu.Unlock()
	global := m.effectiveGlobalProxy()
	if tr == nil {
		return errors.New("流量捕获未开启，无法转发（先开启流量捕获）")
	}
	if fwd == nil {
		fwd = &yakForwarder{}
		m.mu.Lock()
		m.yakFwd = fwd
		m.mu.Unlock()
	}
	if on {
		match, _, err := yakTargetsFromSettings(m.pg)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), yakForwardTimeout)
		defer cancel()
		return fwd.start(ctx, m.pg, tr, port, global, match)
	}
	fwd.stop(tr)
	return nil
}

// SetYakForwardTargets 更新目标过滤清单并**即时生效**。
//
// 转发已在跑时只换匹配器，不重启 yak 的 MITM——重启会让 yak 侧的监听端口
// 短暂消失，抓包链路断一下。匹配器是热替换的，下一个连接就用新规则。
// 转发没开时只落库，等下次开启时生效。
func (m *Manager) SetYakForwardTargets(spec string) error {
	spec = strings.TrimSpace(spec)
	// 先编译再落库：非法清单不该被存进去，否则下次启动时会带着一条坏配置。
	if _, err := traffic.ParseHostFilter(spec); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingYakForwardTargets, spec); err != nil {
		return err
	}
	m.mu.Lock()
	tr := m.traffic
	fwd := m.yakFwd
	m.mu.Unlock()
	if tr == nil || fwd == nil || !fwd.running() {
		return nil
	}
	match, err := traffic.ParseHostFilter(spec)
	if err != nil {
		return err
	}
	up := fwd.upstreamURL()
	if up == "" {
		return nil
	}
	if err := tr.SetConditionalUpstream(up, match); err != nil {
		return err
	}
	if spec == "" {
		log.Printf("[yak] 目标过滤已清空，全部目标转发给 yak")
	} else {
		log.Printf("[yak] 目标过滤已更新: %s", spec)
	}
	return nil
}

// YakForwardTargets 返回当前的目标过滤清单（设置页回显）。
func (m *Manager) YakForwardTargets() string {
	raw, _, _ := m.pg.GetSetting(settingYakForwardTargets)
	return strings.TrimSpace(raw)
}

// YakForwardStatus 返回转发状态（是否在跑、当前上游），供设置页回显。
func (m *Manager) YakForwardStatus() (bool, string) {
	m.mu.Lock()
	fwd := m.yakFwd
	m.mu.Unlock()
	if fwd == nil {
		return false, ""
	}
	return fwd.running(), fwd.upstreamURL()
}
