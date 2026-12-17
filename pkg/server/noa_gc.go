package server

import (
	"context"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/norma/noaadapter"
)

// noa 归档的 TTL 清理。
//
// 语义刻意收窄成「清孤儿」，而不是「按时间淘汰」：一个归档只有同时满足
//   - 宿主已经不存在（探索/会话那一行查不到），且
//   - 空闲超过 N 天（取归档里最新文件 mtime）
// 才会被删。
//
// 理由是删除不可逆：归档是回到压缩原文的唯一路径，也是 state.json 里已建分层的
// 底座。删掉一个还活着的任务/会话，下次续跑要重新花 token 把同样的内容再压一遍；
// 时间只能证明「最近没人碰」，证明不了「以后也不会用」。所以这里只让时间去筛
// 没人认领的残骸，不让它去赶走活着的会话。
//
// 宿主判定必须查库：库不可用就整轮跳过（见 noaSessionHostAlive 的错误分支），
// 绝不拿「查不到」当「不存在」。

const (
	// noaGCSweepInterval 是自动清理的节奏。归档增长的单位是「天」，扫得再勤也
	// 只是多几次 stat；6 小时足够让设置改完当天就能看见效果。
	noaGCSweepInterval = 6 * time.Hour
	// noaGCInitialDelay 让启动先跑完装配与首次任务恢复，别在启动关键时刻做 IO。
	noaGCInitialDelay = 2 * time.Minute
	// noaTTLMinDays 是允许的最小保留天数。1 天以内已经接近「删除即生效」，
	// 而 TTL 的意义是留出缓冲，不是改个名字的 rm。
	noaTTLMinDays = 1
	// noaKeepMinDays 同理约束原文档的保留窗口：0 表示永久保留（显式关闭），
	// 其余至少 1 天。
	noaKeepMinDays = 1
	// noaPruneIdleGrace 是「算作空闲」的门槛：归档里最新文件在这么久内动过，就认为
	// 会话可能还在跑，跳过原文回收。归档按天增长，晚一轮不受影响；而并发写同一份
	// state 是真的会丢数据。
	noaPruneIdleGrace = 30 * time.Minute
)

// noaGCSummary 是一轮清理的结果。它是「做了什么」的唯一记录：数量、字节、以及
// 为什么留下的三类（还新鲜 / 宿主还在 / 判定不了）。
type noaGCSummary struct {
	TTLDays  int       `json:"ttl_days"`
	KeepDays int       `json:"keep_days"`
	At       time.Time `json:"at"`
	Removed  int       `json:"removed"`
	Bytes    int64     `json:"bytes"`
	KeptLive int       `json:"kept_live"`
	Fresh    int       `json:"fresh"`
	Failed   int       `json:"failed"`
	// PrunedBlocks/PrunedBytes 是「保留窗口」回收的原文:块与摘要都还在,
	// 只有磁盘上的原始文本被删。与 Removed(整目录删掉)不是一回事,分开计。
	PrunedBlocks int   `json:"pruned_blocks"`
	PrunedBytes  int64 `json:"pruned_bytes"`
	// Busy 是「近期有活动、本轮跳过」的会话数。它们可能正在跑,而运行中的会话
	// 在内存里握着同一份 state,回收器再 load→save 就是并发写同一份账本。
	Busy int `json:"busy"`
}

// noaGCView 是下发到面板的视图：当前设置 + 上次结果（进程内，重启清空）。
type noaGCView struct {
	TTLDays  int           `json:"ttl_days"`
	KeepDays int           `json:"keep_days"`
	Last     *noaGCSummary `json:"last"`
}

// runNoaArchiveGC 是自动清理的后台循环。关闭状态（ttl=0）下它照常醒来、照常
// 什么都不做——比按设置动态启停协程简单，也不会因为改设置而漏掉一轮。
func (s *Server) runNoaArchiveGC(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(noaGCInitialDelay):
	}
	for {
		if summary, ran := s.sweepNoaArchives(); ran {
			log.Printf("[noa-gc] ttl=%dd keep=%dd removed=%d bytes=%d kept_live=%d fresh=%d pruned=%d pruned_bytes=%d busy=%d failed=%d",
				summary.TTLDays, summary.KeepDays, summary.Removed, summary.Bytes,
				summary.KeptLive, summary.Fresh, summary.PrunedBlocks, summary.PrunedBytes,
				summary.Busy, summary.Failed)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(noaGCSweepInterval):
		}
	}
}

// sweepNoaArchives 跑一轮清理。第二个返回值表示「这一轮真的跑了」：TTL 与保留
// 窗口都关掉时才是 false，调用方不能把 false 当成「扫了但没东西可删」。
//
// 两件事在这里合流，但语义不同、互不替代：
//   - TTL 删整目录，只针对宿主已不存在的孤儿；
//   - 保留窗口删原文，针对**活着的**会话里超过窗口的非活跃块——TTL 永远管不到
//     这类，而它们恰是「任务一直不删、归档一直涨」的唯一来源。
func (s *Server) sweepNoaArchives() (noaGCSummary, bool) {
	ttl := s.m.NoaArchiveTTLDays()
	keep := s.m.NoaArchiveKeepDays()
	now := time.Now()
	summary := noaGCSummary{TTLDays: ttl, KeepDays: keep, At: now}
	ttlOn := ttl >= noaTTLMinDays && s.m.PG() != nil
	keepOn := keep >= noaKeepMinDays
	if !ttlOn && !keepOn {
		return summary, false
	}

	if ttlOn {
		s.sweepNoaOrphans(&summary, now, ttl)
	}
	if keepOn {
		s.pruneNoaOriginals(&summary, now, keep)
	}

	s.noaGCMu.Lock()
	s.noaGCLast = &summary
	s.noaGCMu.Unlock()
	return summary, true
}

// sweepNoaOrphans 是 TTL 那一半：宿主查不到且空闲超期的整目录归档。
func (s *Server) sweepNoaOrphans(summary *noaGCSummary, now time.Time, ttl int) {
	cutoff := now.Add(-time.Duration(ttl) * 24 * time.Hour).UnixMilli()
	for name, stat := range s.noaArchiveStats() {
		if stat.MTime > cutoff {
			summary.Fresh++
			continue
		}
		alive, err := s.noaSessionHostAlive(name)
		if err != nil {
			// 查不到 ≠ 不存在。判定失败就当它还活着，下一轮再说。
			log.Printf("[noa-gc] host check %s: %v", name, err)
			summary.Failed++
			continue
		}
		if alive {
			summary.KeptLive++
			continue
		}
		if err := s.removeNoaArchive(name); err != nil {
			log.Printf("[noa-gc] remove %s: %v", name, err)
			summary.Failed++
			continue
		}
		summary.Removed++
		summary.Bytes += stat.Bytes
	}
}

// pruneNoaOriginals 是保留窗口那一半：每个会话里超过窗口、且不在当前视图中的
// 块，只保留摘要、回收原文。判据（active/CreatedAt/幂等）在适配层，
// 这里只负责遍历与记账——把 state 的 schema 留在适配层内，server 不碰 JSON。
//
// 近期有活动的会话整轮跳过：运行中的会话在内存里握着同一份 state（StateStore
// 的 cache），回收器在这里 load→save 会和它的写入交叉，最坏情况是丢掉这期间新增
// 的块。归档增长的单位是天，晚一轮再收完全不影响结论，所以宁可跳过。
func (s *Server) pruneNoaOriginals(summary *noaGCSummary, now time.Time, keep int) {
	cutoff := now.Add(-time.Duration(keep) * 24 * time.Hour)
	base := filepath.Join(s.m.dir, "noa")
	for name, stat := range s.noaArchiveStats() {
		if now.Sub(time.UnixMilli(stat.MTime)) < noaPruneIdleGrace {
			summary.Busy++
			continue
		}
		rep, err := noaadapter.PruneArchives(noaadapter.Options{
			ArchiveBaseDir: base,
			SessionID:      name,
		}, cutoff, now)
		if err != nil {
			log.Printf("[noa-gc] prune %s: %v", name, err)
			summary.Failed++
			continue
		}
		summary.PrunedBlocks += rep.Blocks
		summary.PrunedBytes += rep.Bytes
	}
}

func (s *Server) noaGCView() noaGCView {
	s.noaGCMu.Lock()
	last := s.noaGCLast
	s.noaGCMu.Unlock()
	return noaGCView{TTLDays: s.m.NoaArchiveTTLDays(), KeepDays: s.m.NoaArchiveKeepDays(), Last: last}
}

// noaSessionHostAlive reports whether the session that owns an archive still
// exists. Unrecognised session names count as alive: a future naming scheme must
// be handled explicitly, never swept by the time-based default.
func (s *Server) noaSessionHostAlive(session string) (bool, error) {
	pg := s.m.PG()
	if pg == nil {
		return true, nil
	}
	if id, ok := noaConversationID(session); ok {
		conv, err := pg.GetConversation(id)
		if err != nil {
			return false, err
		}
		return conv != nil, nil
	}
	if id, ok := noaExplorationID(session); ok {
		return pg.ExplorationExists(id)
	}
	return true, nil
}

// removeNoaArchive renames the session directory into the staging area and only
// then deletes it. A half-deleted state dir would be worse than no archive: noa
// loads state.json on start, and a truncated ledger plus surviving originals
// reads as a damaged session instead of a clean one.
func (s *Server) removeNoaArchive(session string) error {
	dir, ok := noaArchiveDir(s.m.dir, session)
	if !ok {
		return nil // 已经被删（并发的一轮或手动清理），不是错误
	}
	stage, err := stageFileTargets(s.m.dir, "gc-"+session+"-", []string{dir})
	if err != nil {
		return err
	}
	return stage.commit()
}

// noaConversationID parses chat-conv-<id>, the archive name a chat session uses.
func noaConversationID(session string) (int64, bool) {
	const prefix = "chat-conv-"
	if !strings.HasPrefix(session, prefix) {
		return 0, false
	}
	rest := strings.TrimPrefix(session, prefix)
	if rest == "" {
		return 0, false
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// noaExplorationID parses exp<id>-... (worker/planner/main and their segments).
// The dash is required: without it "exp123" and "exp12" would be ambiguous in the
// other direction, and a bare "exp12" would be indistinguishable from a prefix of
// a longer run.
func noaExplorationID(session string) (int64, bool) {
	if !strings.HasPrefix(session, "exp") {
		return 0, false
	}
	rest := session[len("exp"):]
	end := strings.Index(rest, "-")
	if end <= 0 {
		return 0, false
	}
	id, err := strconv.ParseInt(rest[:end], 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// POST /api/tokens/noa-compaction/sweep — run one sweep now. The automatic loop
// already does this every few hours; the button exists so a user who just
// deleted a batch of tasks can reclaim the space without waiting for the tick.
func (s *Server) pgNoaArchiveSweep(w http.ResponseWriter, r *http.Request) {
	summary, ran := s.sweepNoaArchives()
	if !ran {
		writeErr(w, 400, "归档清理未生效：孤儿 TTL 与原文档保留窗口都处于关闭状态")
		return
	}
	writeJSON(w, 200, summary)
}
