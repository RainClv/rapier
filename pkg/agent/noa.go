package agent

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/RainClv/rapier/internal/norma/agentcore"
	"github.com/RainClv/rapier/internal/norma/noaadapter"
	"github.com/RainClv/rapier/pkg/db"
)

// noaCompressDetail renders the ledger detail for one successful compression.
//
// limit is the window noa actually resolved. It is deliberately omitted when
// unknown instead of written as 0: "0 of 0" reads as a broken compression,
// while a missing denominator reads as what it is. The ratio it buys is the
// only way to weigh reclaimed tokens against what compressing them costs —
// without it "回收了 120 万 token" cannot be judged as good or bad.
func noaCompressDetail(blocks, tokens, limit int) string {
	detail := fmt.Sprintf("noa:blocks=%d,tokens_reclaimed=%d", blocks, tokens)
	if limit > 0 {
		detail += fmt.Sprintf(",limit=%d", limit)
	}
	return detail
}

// noaSessionNameOK reports whether an archive directory name is one the host can
// later claim: `exp<id>-…` (task segments) or `chat-conv-<id>` (a chat session).
//
// Three cleanup paths rest on this naming: task deletion scans the `exp<eid>-`
// prefix, TTL and the retention window parse the same two shapes to decide who
// owns an archive. If a sessionID ever gains a prefix or changes shape, all
// three go quiet at once — archives stop being reclaimed and nothing errors.
// Checking it at the one place noa is wired turns that silent drift into a
// warning.
func noaSessionNameOK(session string) bool {
	if rest, ok := strings.CutPrefix(session, "chat-conv-"); ok {
		return digitsOnly(rest)
	}
	rest, ok := strings.CutPrefix(session, "exp")
	if !ok {
		return false
	}
	id, tail, found := strings.Cut(rest, "-")
	return found && id != "" && tail != "" && digitsOnly(id)
}

func digitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa 是 norma v0.4.0 引入的「模型驱动上下文压缩」机制,作为平台实验功能由用户在
// 系统设置中开关。它与内置 compaction 互斥:noaadapter.Enable 是唯一入口,一次挂上
// 上下文接管器(Compactor)、Compress 工具与三段常驻提示词,不调用 Enable 即为关闭
// (内置 compaction 照常工作)。开关由每个 agent 注入的 noaEnabledFn 解析,每 run 读
// 一次,故切换只影响之后启动的 run,无需重建 agent。

// enableNoa 在解析器报告开启时把 noa 接入 opts。archiveRoot 是压缩原文的持久化基目录
// (取全局 workDir,各 agent 统一落在 <workDir>/noa 下,不随任务/意图目录分散),sessionID
// 命名其下的归档子目录(全局唯一,故同一基目录内不冲突)。
//
// noa 是实验功能:接入失败不得中断真实任务。发生错误时经 onWarn 上报并回退内置压缩。
// 启用成功时清掉 opts.Compaction,避免 agentcore 因「两个上下文管理器同时设置」告警。
//
// windowTokens 必须传用户配置的模型窗口(与内置压缩同源)。不传时 noa 会用自己
// 的 200K 默认值:模型配成 128K 时,压力带和紧急线全落在真实窗口之外,nudge 来
// 得太晚、413 恢复按错误容量计算——这正是「实验功能」最该先堵的静默偏差。
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, windowTokens int, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	warnf := func(format string, args ...any) {
		if onWarn != nil {
			onWarn(fmt.Sprintf(format, args...))
		}
	}
	if !noaSessionNameOK(sessionID) {
		warnf("noa 会话名 %q 不符合 exp<id>-… / chat-conv-<id> 约定:归档将无法被删除跟随、TTL 或保留窗口认领,只会一直增长", sessionID)
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	// 窗口权威值只有 Enable 之后才知道(没配时 noa 会静默回落默认值),而 OnCompress
	// 要到 run 里才触发,所以用原子量接住:闭包读不到施工顺序,只能读到已定值。
	var limit atomic.Int64
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir:    filepath.Join(archiveRoot, "noa"),
		SessionID:         sessionID,
		ModelContextLimit: windowTokens,
		OnWarn:            onWarn,
		// 只对真正建成 block 的压缩记账:失败的 Compress 调用不是结构性压缩事件。
		OnCompress: func(ctx context.Context, blocks, tokens int) {
			reportRunEvent(ctx, runTaskID(ctx), sessionID, db.RunEventCompression,
				noaCompressDetail(blocks, tokens, int(limit.Load())))
		},
	}); err != nil {
		warnf("noa 压缩启用失败,回退内置压缩:%v", err)
		return
	}
	// Compactor 覆盖 Compaction,但两者并存时 agentcore 每次会告警;明确清掉。
	opts.Compaction = nil

	// 窗口一致性自检。noa 的压力带、nudge 触发与 413 恢复线全部按
	// ModelContextLimit 计算;没拿到模型窗口时它会静默退回 200K 默认值,模型实际
	// 128K 时所有阈值都落在真实窗口之外,而且没有任何报错。所以这里不问入参,
	// 只问接管器最后用了多少——不一致就报出来。
	if c, ok := opts.Compactor.(*noaadapter.Compactor); ok {
		got := c.ContextLimit()
		if got > 0 {
			limit.Store(int64(got))
		}
		switch {
		case windowTokens <= 0:
			warnf("noa 未拿到模型窗口配置,按 %d 估算压缩阈值(实际窗口更小时阈值失效)", got)
		case got != windowTokens:
			warnf("noa 窗口不一致:配置 %d,实际 %d", windowTokens, got)
		}
	}
}
