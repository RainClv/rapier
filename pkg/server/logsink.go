package server

import (
	"context"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// 结构化汇总行（如 storage-gc 的 "errors=0"）里的计数关键词不参与级别判定。
// 用独立正则而非 strings.Contains，避免把 "errors=0" 误判成 error。
var (
	structuredCountRe   = regexp.MustCompile(`\b[a-z_]*errors?\s*=\s*-?\d+\b`)
	structuredNonZeroRe = regexp.MustCompile(`\b[a-z_]*errors?\s*=\s*([1-9]\d*)\b`)
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu   sync.Mutex
	ring []LogLine
	cap  int
	seq  int64
	subs map[chan LogLine]struct{}
	out  io.Writer // passthrough (stderr)

	dbOnce sync.Once
	dbCh   chan dbWriteReq // buffered async channel; nil until SetDB is called
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// SetDB wires a postgres DB into the sink once (idempotent). It:
//  1. Restores the last 100 log rows from DB into the ring so the /logs page
//     shows history immediately after restart.
//  2. Starts an async goroutine that persists every subsequent log line to DB.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) {
	if pg == nil {
		return
	}
	s.dbOnce.Do(func() {
		ch := make(chan dbWriteReq, 2000)
		s.mu.Lock()
		s.dbCh = ch
		s.mu.Unlock()

		// Restore last 100 rows from DB → prepend to ring as history context.
		if logs, err := pg.RecentLogs(100); err == nil && len(logs) > 0 {
			s.mu.Lock()
			restored := make([]LogLine, 0, len(logs))
			for _, l := range logs {
				s.seq++
				restored = append(restored, LogLine{
					Seq:   s.seq,
					DBID:  l.ID,
					TS:    l.CreatedAt.Format(time.RFC3339),
					Level: l.Level,
					Tag:   l.Tag,
					Text:  l.Text,
				})
			}
			// Prepend history before any in-memory startup logs already in ring.
			s.ring = append(restored, s.ring...)
			if len(s.ring) > s.cap {
				s.ring = s.ring[len(s.ring)-s.cap:]
			}
			s.mu.Unlock()
		}

		// Async writer: picks from channel and inserts into server_logs.
		// Uses os.Stderr directly to report errors and avoids recursive log calls.
		go func() {
			for {
				select {
				case req, ok := <-ch:
					if !ok {
						return
					}
					id, err := pg.InsertLog(req.ll.Level, req.ll.Tag, req.ll.Text)
					if err != nil {
						_, _ = os.Stderr.Write([]byte("[logsink] db write: " + err.Error() + "\n"))
						continue
					}
					// Stamp DBID back into the ring entry so history pagination works.
					s.mu.Lock()
					for i := range s.ring {
						if s.ring[i].Seq == req.seq {
							s.ring[i].DBID = id
							break
						}
					}
					s.mu.Unlock()
				case <-ctx.Done():
					return
				}
			}
		}()
	})
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	n := len(p)
	out := p
	// 写时脱敏：一次覆盖终端 / 内存环 / SSE / 落库。四个出口各改一遍必然漏一个，
	// 而"漏的那个"通常正好是被 docker logs 捞走的那个（见 server/redact.go）。
	if redactNeeded(string(p)) {
		out = []byte(redactSecrets(string(p)))
	}
	_, _ = s.out.Write(out) // keep the terminal output
	line := strings.TrimRight(string(out), "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return n, nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	ch := s.dbCh
	subs := make([]chan LogLine, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()

	// Async DB write (non-blocking; drops if channel is full under extreme load).
	if ch != nil {
		select {
		case ch <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
		}
	}

	for _, sub := range subs {
		select {
		case sub <- l:
		default:
		}
	}
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

// removeByDBID removes ring entries whose DBID is in the set. Entries with
// DBID==0 (not yet persisted) are kept. Returns how many were removed.
func (s *logSinkT) removeByDBID(ids map[int64]bool) int {
	if len(ids) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.ring[:0]
	removed := 0
	for _, l := range s.ring {
		if l.DBID != 0 && ids[l.DBID] {
			removed++
			continue
		}
		kept = append(kept, l)
	}
	s.ring = kept
	return removed
}

// clear removes every entry currently in the ring. Live SSE subscribers stay
// connected and will receive new lines; only history is cleared.
func (s *logSinkT) clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.ring)
	s.ring = nil
	return n
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			// 刻意不 close(ch)：add() 会在锁外把 ch 拷到局部 subs 后再发送，
			// 若此处 close，就会出现 "send on closed channel" panic（即使发送侧
			// 用了 select+default，向已关闭 channel 发送仍然 panic）。
			// 订阅者通过 r.Context().Done() 退出，channel 由 GC 回收。
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	// 结构化汇总行里的 "errors=0"/"errors=N" 是计数字段，不是错误级别声明。
	// 旧实现里 strings.Contains(low,"error") 命中 "errors=0"，把正常的 GC 汇总
	// 每轮都记成 error，污染告警与 error 计数。先把这类键值计数从判定文本里剔除，
	// 再按关键字判级；"errors=3" 这类非零计数仍视为 error。
	scrubbed := structuredCountRe.ReplaceAllString(low, "")
	for _, k := range []string{"fatal", "panic", "error", "err:", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(scrubbed, k) {
			return "error"
		}
	}
	// errors=<非零> 单列：上面的正则已抹掉 errors=0，剩下的是真有错误计数。
	for _, m := range structuredNonZeroRe.FindAllStringSubmatch(low, -1) {
		if len(m) > 1 && m[1] != "0" {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "禁用", "skip", "stopped", "⚠", "重试"} {
		if strings.Contains(scrubbed, k) {
			return "warn"
		}
	}
	return "info"
}
