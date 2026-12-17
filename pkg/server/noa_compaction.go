package server

import (
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// noa 压缩展示层：把 run_events 的结构化上报与工作目录里的归档目录合并成
// 一张按 session 展开的表。事件账本答「压缩了几次、回收多少 token」，归档
// 目录答「原文留了多少」——两件事都由代码数出来，不由模型估算。

type noaArchiveStat struct {
	Bytes int64 `json:"archive_bytes"`
	Files int   `json:"archive_files"`
	MTime int64 `json:"archive_mtime"` // unix millis
}

// noaCompactionRow 一行 = 一个 noa 会话(exp<id>-worker-i<N> 或 chat-conv-<id>)。
// Limit 是该会话解析到的模型窗口(来自事件 detail 的 limit=);0 表示这些事件写作
// 时还没有该字段,或当时拿不到窗口——不是「窗口为 0」,不能拿它当分母。
type noaCompactionRow struct {
	Session         string    `json:"session"`
	Compressions    int       `json:"compressions"`
	Blocks          int64     `json:"blocks"`
	TokensReclaimed int64     `json:"tokens_reclaimed"`
	Limit           int64     `json:"limit"`
	ArchiveBytes    int64     `json:"archive_bytes"`
	ArchiveFiles    int       `json:"archive_files"`
	LastAt          time.Time `json:"last_at"`
}

type noaCompactionTotals struct {
	Sessions        int   `json:"sessions"`
	Compressions    int   `json:"compressions"`
	Blocks          int64 `json:"blocks"`
	TokensReclaimed int64 `json:"tokens_reclaimed"`
	ArchiveBytes    int64 `json:"archive_bytes"`
	ArchiveFiles    int   `json:"archive_files"`
}

// noaArchiveQuotaBytes 是**报告阈值**,不是强制上限:超过只在面板上标出来,不自动
// 删任何东西。归档只增不减,而「删哪个、什么时候删」的语义(原文是回到压缩前的
// 唯一路径)没定之前,自动清理等于替用户做不可逆决定。
const noaArchiveQuotaBytes int64 = 512 << 20

// noaArchiveDirs returns existing <dataDir>/noa/<session> directories whose name
// starts with prefix. Callers pass a dash-terminated prefix ("exp12-") so
// exploration 12 never matches exploration 123 — the same rule the transcript
// staging follows.
//
// An unreadable noa dir yields nil instead of an error: the archive is derived
// data, and a cache directory must never be able to block deleting the task it
// belongs to. The miss is logged so an orphaned tree is still discoverable.
func noaArchiveDirs(dataDir, prefix string) []string {
	base := filepath.Join(dataDir, "noa")
	ents, err := os.ReadDir(base)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[noa] list archive dirs for cleanup: %v", err)
		}
		return nil
	}
	out := make([]string, 0, 1)
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		out = append(out, filepath.Join(base, e.Name()))
	}
	return out
}

// noaArchiveDir returns <dataDir>/noa/<session> when that exact directory
// exists. Exact match is required: chat sessions are named chat-conv-<id>, so a
// prefix match would let deleting conversation 12 also take conversation 123's
// archive with it.
func noaArchiveDir(dataDir, session string) (string, bool) {
	dir := filepath.Join(dataDir, "noa", session)
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir, true
	}
	return "", false
}

// noaArchiveStats sums every file under <workDir>/noa/<session>/. Directory
// entries' own Size() is not recursive, so a WalkDir is required. Symlinks are
// not followed (WalkDir's contract) and unreadable entries are skipped — a
// broken archive must never fail the settings page.
//
// MTime is the newest FILE mtime, not the directory's. A directory's mtime only
// moves when an entry is added directly under it, so writing tier2/*.md leaves
// the session dir's mtime untouched — the panel would then report an active
// session's "最近" as its creation day. Sessions whose ledger row is missing
// (the only row shape that relies on this field) would sort and read as stale.
func (s *Server) noaArchiveStats() map[string]noaArchiveStat {
	out := map[string]noaArchiveStat{}
	base, ok := s.wsResolve("noa")
	if !ok {
		return out
	}
	ents, err := os.ReadDir(base)
	if err != nil {
		return out
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		// Session names are generated internally (expN-worker-iM / chat-UUID),
		// but validate before joining anyway: this value also comes back from
		// the ledger and we never want a path escape on the display path.
		if name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
			continue
		}
		var bytes int64
		var files int
		var mtime int64
		if info, ierr := e.Info(); ierr == nil {
			mtime = info.ModTime().UnixMilli()
		}
		_ = filepath.WalkDir(filepath.Join(base, name), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			bytes += info.Size()
			files++
			if m := info.ModTime().UnixMilli(); m > mtime {
				mtime = m
			}
			return nil
		})
		out[name] = noaArchiveStat{Bytes: bytes, Files: files, MTime: mtime}
	}
	return out
}

// GET /api/tokens/noa-compaction?days=30 — per-session compression ledger.
// days <= 0 means all time. Archives without events still surface: a lost
// counter row or an in-flight run should not hide its on-disk evidence.
//
// A ledger outage degrades to archives-only instead of 500: the panel exists to
// show what happened, and blanking it turns "could not read the counters" into
// "nothing was ever compressed" — the more misleading of the two. The failure
// is reported back in ledger_error so the UI can say which half is missing.
func (s *Server) pgNoaCompaction(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	archives := s.noaArchiveStats()
	bySession := map[string]*noaCompactionRow{}
	ledgerErr := ""
	if pg := s.m.PG(); pg != nil {
		dbRows, err := pg.NoaCompressionSessions(days)
		if err != nil {
			ledgerErr = err.Error()
			log.Printf("[noa] compression ledger unavailable: %v", err)
		} else {
			for _, dr := range dbRows {
				row := &noaCompactionRow{
					Session:         dr.Session,
					Compressions:    dr.Compressions,
					Blocks:          dr.Blocks,
					TokensReclaimed: dr.TokensReclaimed,
					Limit:           dr.Limit,
					LastAt:          dr.LastAt,
				}
				if a, ok := archives[dr.Session]; ok {
					row.ArchiveBytes = a.Bytes
					row.ArchiveFiles = a.Files
				}
				bySession[dr.Session] = row
			}
		}
	}
	for name, a := range archives {
		if _, exists := bySession[name]; exists {
			continue
		}
		bySession[name] = &noaCompactionRow{
			Session:      name,
			ArchiveBytes: a.Bytes,
			ArchiveFiles: a.Files,
			LastAt:       time.UnixMilli(a.MTime),
		}
	}

	list := make([]noaCompactionRow, 0, len(bySession))
	totals := noaCompactionTotals{Sessions: len(bySession)}
	for _, row := range bySession {
		list = append(list, *row)
		totals.Compressions += row.Compressions
		totals.Blocks += row.Blocks
		totals.TokensReclaimed += row.TokensReclaimed
		totals.ArchiveBytes += row.ArchiveBytes
		totals.ArchiveFiles += row.ArchiveFiles
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Compressions != list[j].Compressions {
			return list[i].Compressions > list[j].Compressions
		}
		if list[i].TokensReclaimed != list[j].TokensReclaimed {
			return list[i].TokensReclaimed > list[j].TokensReclaimed
		}
		// 归档-only 行（0 次压缩）全落在这两档之后；用真实活跃时间代替会话名，
		// 免得上周刚写过的归档被字典序埋掉。
		if !list[i].LastAt.Equal(list[j].LastAt) {
			return list[i].LastAt.After(list[j].LastAt)
		}
		return list[i].Session < list[j].Session
	})
	payload := map[string]any{"days": days, "sessions": list, "totals": totals}
	// 配额随数据一起返回,而不是各客户端各写一个常数:阈值只有一份,面板与
	// 后续任何消费方(告警、导出)对「超了没有」的判断才不会分叉。
	payload["quota"] = map[string]any{
		"bytes":    noaArchiveQuotaBytes,
		"exceeded": totals.ArchiveBytes > noaArchiveQuotaBytes,
	}
	// 清理策略与上次结果一起下发：只给体积不给「有没有人在清」等于让人凭体积猜。
	payload["gc"] = s.noaGCView()
	if ledgerErr != "" {
		payload["ledger_error"] = ledgerErr
	}
	writeJSON(w, 200, payload)
}
