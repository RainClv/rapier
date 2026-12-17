package server

import (
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// auditScanProgress 是一轮扫描的进行中状态。内存态供实时高频轮询；每次更新同时
// 节流落到 audit_scans（见 progressWriter），服务重启后从库里恢复——这是"进度持久化"
// 的核心：内存快、库耐用，两者写同一份语义。
type auditScanProgress struct {
	ScanID      int64     `json:"scan_id"`
	TaskID      int64     `json:"task_id"`
	Phase       string    `json:"phase"`        // preparing | scanning | finalizing | done | failed
	Processed   int       `json:"processed"`    // 已处理的源码文件数
	Total       int       `json:"total"`        // 预估源码文件数（0 表示不确定，前端显示流动条）
	CurrentFile string    `json:"current_file"` // 当前正在扫的相对路径
	Findings    int       `json:"findings"`     // 截至当前的命中数
	Percent     int       `json:"percent"`      // 0-100，Total<=0 时为 0
	StartedAt   time.Time `json:"started_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Error       string    `json:"error,omitempty"`
}

func calcPercent(processed, total int) int {
	if total <= 0 {
		return 0
	}
	if processed >= total {
		return 99 // 100 留给终态
	}
	return processed * 100 / total
}

// progressWriter 把进度写库的窄接口。由 server 注入 *db.DB，测试可替换。
type progressWriter interface {
	UpsertScanProgress(scanID int64, p db.ScanProgressInput) error
}

// auditProgressTracker 是 taskID → 当前扫描进度 的线程安全映射。同一任务同时只跑
// 一轮扫描：开新扫描会覆盖旧条目，前端轮询拿到的永远是最新一轮。
type auditProgressTracker struct {
	mu     sync.RWMutex
	byTask map[int64]*auditScanProgress
	writer progressWriter      // 可为 nil（无库场景，仅内存）
	lastDB map[int64]time.Time // 上次写库时间，用于节流
}

var globalAuditProgress = &auditProgressTracker{
	byTask: map[int64]*auditScanProgress{},
	lastDB: map[int64]time.Time{},
}

// SetProgressWriter 注入进度写库实现。在 server 启动时调用一次。
func (t *auditProgressTracker) SetProgressWriter(w progressWriter) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.writer = w
}

func (t *auditProgressTracker) start(taskID, scanID int64, total int) *auditScanProgress {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	p := &auditScanProgress{
		ScanID: scanID, TaskID: taskID, Phase: "preparing",
		Total: total, Percent: 0, StartedAt: now, UpdatedAt: now,
	}
	t.byTask[taskID] = p
	return p
}

// update 只更新指定 scanID 的进度；若 task 已被新一轮扫描覆盖，旧 scanID 的写会被丢弃。
// 写库做节流：至少间隔 400ms 或阶段变化时落一次，避免逐文件写爆 audit_scans。
func (t *auditProgressTracker) update(taskID, scanID int64, mutate func(*auditScanProgress)) {
	t.mu.Lock()
	p := t.byTask[taskID]
	if p == nil || p.ScanID != scanID {
		t.mu.Unlock()
		return
	}
	beforePhase := p.Phase
	mutate(p)
	p.Percent = calcPercent(p.Processed, p.Total)
	p.UpdatedAt = time.Now()

	phaseChanged := beforePhase != p.Phase
	shouldPersist := phaseChanged || time.Since(t.lastDB[taskID]) >= 400*time.Millisecond
	var snapshot db.ScanProgressInput
	writer := t.writer
	if shouldPersist {
		snapshot = db.ScanProgressInput{
			Phase: p.Phase, Processed: p.Processed, Total: p.Total,
			File: p.CurrentFile, Findings: p.Findings,
		}
		t.lastDB[taskID] = time.Now()
	}
	t.mu.Unlock()

	// 写库在锁外做，避免 DB IO 阻塞内存进度的读取。终态由 FinishAuditScan 落，
	// 这里的 failed 落库只是让重启前的中断可见；done 阶段交给 FinishAuditScan 统一收口。
	if shouldPersist && writer != nil && !(phaseChanged && p.Phase == "done") {
		_ = writer.UpsertScanProgress(scanID, snapshot)
	}
}

func (t *auditProgressTracker) finish(taskID, scanID int64, phase, errMsg string) {
	t.update(taskID, scanID, func(p *auditScanProgress) {
		p.Phase = phase
		if phase == "done" {
			p.Percent = 100
			p.Processed = p.Total
		}
		p.Error = errMsg
	})
}

// snapshot 返回某任务当前进度的副本（无则 nil）。
func (t *auditProgressTracker) snapshot(taskID int64) *auditScanProgress {
	t.mu.RLock()
	defer t.mu.RUnlock()
	p := t.byTask[taskID]
	if p == nil {
		return nil
	}
	c := *p
	return &c
}

// hydrate 用库里恢复的进度填充内存态。启动时对"仍是 running 的扫描"调用，
// 让重启后第一次轮询就能拿到中断前的进度，而不是空白。
func (t *auditProgressTracker) hydrate(taskID, scanID int64, p *auditScanProgress) {
	if p == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// 只在内存没有更新进度时填充，避免覆盖启动瞬间新扫描的状态。
	if cur := t.byTask[taskID]; cur == nil || cur.ScanID == scanID {
		t.byTask[taskID] = p
	}
}
