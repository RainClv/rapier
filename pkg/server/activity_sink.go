package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// activitySink 把活动流写入收敛为单写者：
//
//	emitActivity → 内存队列 buffered channel → 单个 writer goroutine → AppendActivity
//	                                            ↘ 失败：重试后仍失败则追加到本地 WAL
//
// 之前 planner 与每个 worker 的 emitActivity 都直接并发 INSERT 同一条 activity
// 表，偶发冲突后只重试 3 次、最终静默丢弃（仅内存计数 bumpDrop，重启即丢）。
// 改为单写者后并发冲突消失；真正落不下去的行（DB 抖动、父行缺失）先落本地
// JSONL，后台按任务重放，drop 计数持久化到 run_events 供 UI/监控看到。
const (
	activityQueueSize   = 4096
	activityWriteTries  = 3
	activityReplayEvery = 30 * time.Second
)

type activityItem struct {
	taskID  string
	expID   int64
	store   *db.ExplorationStore
	act     db.Activity
	enqueue time.Time
}

type activitySink struct {
	e   *Engine
	dir string // dataDir/activity_wal；空则 WAL 落工作目录

	ch   chan activityItem
	done chan struct{}
	once sync.Once

	mu      sync.Mutex
	pending map[string]int // taskID -> 尚未落库的队列条目数（供 Flush/测试）

	dropped  sync.Map // taskID -> *int64（内存计数）
	walMu    sync.Mutex
	walLines int64

	stopOnce sync.Once
}

func newActivitySink(e *Engine, dir string) *activitySink {
	s := &activitySink{
		e:       e,
		dir:     dir,
		ch:      make(chan activityItem, activityQueueSize),
		done:    make(chan struct{}),
		pending: map[string]int{},
	}
	if dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	go s.writer()
	go s.replayer()
	return s
}

// stop 停止接收并尽量排空队列（不丢已入队的条目）。
func (s *activitySink) stop() {
	s.stopOnce.Do(func() {
		close(s.ch)
		<-s.done
	})
}

// writeOneSync 与 writeOne 相同但把生成的 ID 回填给调用方（同步路径专用）。
func (s *activitySink) writeOneSync(e *Engine, t *Task, r db.Activity) (db.Activity, bool) {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	var id int64
	var err error
	for attempt := 1; attempt <= activityWriteTries; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			break
		}
		if isFKViolation(err) || attempt == activityWriteTries {
			break
		}
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	if err != nil {
		log.Printf("[activity] sync emit failed task=%s kind=%s: %v", t.ID, r.Kind, err)
		return r, false
	}
	r.ID = id
	if e != nil {
		if e.bc != nil {
			e.bc.Publish(t.ID, r)
		}
		e.touch(t.ID)
	}
	return r, true
}

// enqueue 非阻塞入队。队列满时本条直接落 WAL，不阻塞调用方（工具调用线程）。
func (s *activitySink) enqueue(it activityItem) {
	if it.enqueue.IsZero() {
		it.enqueue = time.Now()
	}
	s.mu.Lock()
	s.pending[it.taskID]++
	s.mu.Unlock()
	select {
	case s.ch <- it:
	default:
		s.mu.Lock()
		s.pending[it.taskID]--
		s.mu.Unlock()
		s.walWrite(it)
		s.noteDrop(it.taskID, "queue_full")
	}
}

// flushTo 等待某任务当前已入队的条目处理完毕（用于删除/归档前收口，超时放弃）。
// 注意：只是尽力等待；队列是全局的，不能精确按任务阻塞，这里用轮询 pending 计数。
func (s *activitySink) waitTask(taskID string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := s.pending[taskID]
		s.mu.Unlock()
		if n <= 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *activitySink) writer() {
	defer close(s.done)
	for it := range s.ch {
		s.writeOne(it, true)
		s.mu.Lock()
		if n := s.pending[it.taskID]; n <= 1 {
			delete(s.pending, it.taskID)
		} else {
			s.pending[it.taskID] = n - 1
		}
		s.mu.Unlock()
	}
}

// writeOne 单次落库（重试计入重试次数），成功后广播并 touch；失败落 WAL。
// fromQueue=true 表示条目来自内存队列（写失败要转 WAL）；false 表示重放。
func (s *activitySink) writeOne(it activityItem, fromQueue bool) bool {
	var err error
	var id int64
	expID := it.expID
	if it.store != nil {
		expID = it.store.ID()
	}
	for attempt := 1; attempt <= activityWriteTries; attempt++ {
		store := it.store
		if store == nil && s.e != nil && s.e.m != nil && s.e.m.pg != nil {
			store = s.e.m.pg.Exploration(expID)
		}
		if store == nil {
			err = fmt.Errorf("activity store unavailable")
			break
		}
		if id, err = store.AppendActivity(it.act); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					it.taskID, attempt, it.act.Worker, it.act.Kind, it.act.Tool)
			}
			break
		}
		// 外键缺失/唯一冲突类错误重试没有意义，直接落 WAL。
		if isFKViolation(err) {
			break
		}
		if attempt < activityWriteTries {
			time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
		}
	}
	if err != nil {
		diag := ""
		if isFKViolation(err) && s.e != nil && s.e.m != nil && s.e.m.pg != nil {
			if exists, refs, maxID, dErr := s.e.m.pg.ExplorationDiag(expID); dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败: %v", dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: expID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d", expID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 活动落库失败 worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			it.taskID, it.act.Worker, it.act.Kind, it.act.Tool, it.act.ToolUseID, dropReason(err), preview(it.act.Summary, 80), err, diag)
		if fromQueue {
			s.walWrite(it)
			s.noteDrop(it.taskID, dropReason(err))
		}
		return false
	}
	a := it.act
	a.ID = id
	if a.CreatedAt.IsZero() {
		a.CreatedAt = it.enqueue
	}
	if s.e != nil {
		if s.e.bc != nil {
			s.e.bc.Publish(it.taskID, a)
		}
		s.e.touch(it.taskID)
	}
	return true
}

// noteDrop 记录一次丢弃并落结构化事件；同一任务每累计到 1/10/100 条时记一条
// run_events，避免每丢一条都写库。
func (s *activitySink) noteDrop(taskID, reason string) {
	n := s.bumpDropCount(taskID)
	if n == 1 || n%10 == 0 || n%100 == 0 {
		if s.e != nil {
			s.e.recordRunEvent(taskID, "system", db.RunEventActivityDropped, fmt.Sprintf("dropped=%d reason=%s", n, reason))
		}
	}
}

func (s *activitySink) bumpDropCount(taskID string) int64 {
	v, _ := s.dropped.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// walPath 某任务的 WAL 文件：<dir>/<taskID>.jsonl
func (s *activitySink) walPath(taskID string) string {
	if s.dir == "" {
		return ""
	}
	return filepath.Join(s.dir, taskID+".jsonl")
}

type activityWALRecord struct {
	TaskID  string      `json:"task_id"`
	ExpID   int64       `json:"exp_id"`
	Enqueue time.Time   `json:"enqueue"`
	Act     db.Activity `json:"act"`
}

// walWrite 以 O_APPEND 追加一行 JSON；失败只记日志（WAL 本身是最后兜底）。
func (s *activitySink) walWrite(it activityItem) {
	path := s.walPath(it.taskID)
	if path == "" {
		return
	}
	rec := activityWALRecord{TaskID: it.taskID, ExpID: it.expID, Enqueue: it.enqueue, Act: it.act}
	if it.store != nil {
		rec.ExpID = it.store.ID()
	}
	b, err := json.Marshal(rec)
	if err != nil {
		log.Printf("[activity/wal] marshal failed task=%s: %v", it.taskID, err)
		return
	}
	s.walMu.Lock()
	defer s.walMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("[activity/wal] open failed task=%s: %v", it.taskID, err)
		return
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		log.Printf("[activity/wal] append failed task=%s: %v", it.taskID, err)
		return
	}
	atomic.AddInt64(&s.walLines, 1)
}

// replayer 定期扫描 WAL 目录，逐行重放（失败则保留，成功则截断已重放部分）。
// 同一任务在重放期间如果仍有写失败会继续追加到文件尾部，因此只删除已成功
// 重放的前缀，不整文件清空。
func (s *activitySink) replayer() {
	if s.dir == "" {
		return
	}
	t := time.NewTicker(activityReplayEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.replayOnce()
		}
	}
}

func (s *activitySink) replayOnce() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() || filepath.Ext(ent.Name()) != ".jsonl" {
			continue
		}
		s.replayFile(filepath.Join(s.dir, ent.Name()))
	}
}

func (s *activitySink) replayFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	_ = f.Close()
	if len(lines) == 0 {
		return
	}
	consumed := 0
	for _, ln := range lines {
		var rec activityWALRecord
		if err := json.Unmarshal([]byte(ln), &rec); err != nil {
			log.Printf("[activity/wal] corrupt line in %s: %v", path, err)
			consumed++
			continue
		}
		it := activityItem{taskID: rec.TaskID, expID: rec.ExpID, act: rec.Act, enqueue: rec.Enqueue}
		if rec.ExpID > 0 && s.e != nil && s.e.m != nil && s.e.m.pg != nil {
			it.store = s.e.m.pg.Exploration(rec.ExpID)
		}
		if !s.writeOne(it, false) {
			break // 仍失败：保留这一行及其后所有行
		}
		consumed++
	}
	if consumed == 0 {
		return
	}
	rest := lines[consumed:]
	// 原文件可能同时被 walWrite 追加：以追加内容为新尾部保留。
	if len(rest) == 0 {
		if err := os.Remove(path); err != nil {
			log.Printf("[activity/wal] remove drained file %s: %v", path, err)
		}
		return
	}
	tmp := path + ".rewrite"
	wf, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return
	}
	bw := bufio.NewWriter(wf)
	for _, ln := range rest {
		_, _ = bw.WriteString(ln)
		_ = bw.WriteByte('\n')
	}
	_ = bw.Flush()
	_ = wf.Close()
	if err := os.Rename(tmp, path); err == nil {
		log.Printf("[activity/wal] replayed %d entries, %d remain in %s", consumed, len(rest), path)
	}
}

// emitActivity 把活动条目投递给单写者（非阻塞），返回原值。真正落库是异步的：
// 落库成功后才广播 SSE 并拿到 ID。调用方不依赖返回值里的 ID（除手动 LLM 审计
// 那条走 emitManualTaskLLMSwitch 的同步包装，见 activityEmitSync）。
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	it := activityItem{taskID: t.ID, expID: t.ExpID, store: t.Store, act: r}
	if e.sink == nil {
		// 兜底（单测/未初始化）：同步单次写入，语义与旧实现一致。
		if id, err := t.Store.AppendActivity(r); err == nil {
			r.ID = id
		}
		if r.CreatedAt.IsZero() {
			r.CreatedAt = time.Now()
		}
		if e.bc != nil {
			e.bc.Publish(t.ID, r)
		}
		return r
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	it.act = r
	e.sink.enqueue(it)
	return r
}

// emitActivitySync 同步落库并返回带 ID 的活动。只给调用方马上要用返回 ID
// 的极少数路径（手动切 LLM 审计事件回给前端）使用。
func (e *Engine) emitActivitySync(t *Task, r db.Activity) db.Activity {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	if e.sink != nil {
		if out, ok := e.sink.writeOneSync(e, t, r); ok {
			return out
		}
		// 写失败：交给异步队列落 WAL，不阻塞请求。
		e.sink.enqueue(activityItem{taskID: t.ID, expID: t.ExpID, store: t.Store, act: r, enqueue: r.CreatedAt})
		return r
	}
	if id, err := t.Store.AppendActivity(r); err == nil {
		r.ID = id
	}
	if e.bc != nil {
		e.bc.Publish(t.ID, r)
	}
	return r
}
