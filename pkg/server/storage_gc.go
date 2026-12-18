package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/traffic"
)

// 存储层保留窗口：把三处「无限增长」收成有界稳态。
//
// 与 server/noa_gc.go 同构（启动延迟 + 间隔 + 每轮重读设置），但语义更
// 简单：这里收的都是**可再生的调试数据**，不是唯一路径的归档。所以不需要
// noa 那套「查不到宿主就当活着」的保守判定——时间本身就是唯一判据。
//
// 三处取舍写在各子函数上，共同点是都被设计成「少收了不影响正确性，
// 下一轮继续」：表可能上百万行，一轮全收完会长时间占住 IO。
const (
	storageGCInterval      = 6 * time.Hour
	storageGCBusyInterval  = time.Hour
	storageGCIdleInterval  = 12 * time.Hour
	storageGCDisabledCheck = 12 * time.Hour
	storageGCInitialDelay  = 3 * time.Minute

	storageGCBatch      = 5000
	storageGCMaxBatches = 40

	storageGCMinDays    = 1
	storageGCBusyRows   = storageGCBatch * 10
	storageGCMaxRetries = 3
)

const settingStorageGCLast = "storage_gc_last"

// storageGCSummary 是一轮清理做了什么。下发到面板，也是排查「为什么体积没降」
// 的唯一线索：三个 *Pruned 为 0 就说明不是清理没跑，是没东西可清。
type storageGCSummary struct {
	At time.Time `json:"at"`
	// 本轮生效的窗口（天）。0 = 该项关闭。
	LLMBodyDays      int `json:"llm_body_days"`
	TrafficIndexDays int `json:"traffic_index_days"`
	ActivityDays     int `json:"activity_days"`

	LLMBodiesPruned    int64 `json:"llm_bodies_pruned"`
	TrafficIndexPruned int64 `json:"traffic_index_pruned"`
	ActivityDeleted    int64 `json:"activity_deleted"`
	Errors             int   `json:"errors"`
}

func (v storageGCSummary) totalPruned() int64 {
	return v.LLMBodiesPruned + v.TrafficIndexPruned + v.ActivityDeleted
}

// nextGCInterval 把上轮结果映射到下一轮间隔。单独成函数，方便测试调度边界。
func nextGCInterval(summary storageGCSummary, ran bool) time.Duration {
	if !ran {
		return storageGCDisabledCheck
	}
	switch {
	case summary.totalPruned() >= storageGCBusyRows || summary.Errors > 0:
		return storageGCBusyInterval
	case summary.totalPruned() == 0:
		return storageGCIdleInterval
	default:
		return storageGCInterval
	}
}

// runStorageGC 是后台循环。三项全关时它照常醒来、照常什么都不做——比按设置
// 动态启停协程简单，也不会因为改设置而漏掉一轮。调度周期按上轮工作量调整：
// 收得多 1 小时后再跑，没有过期数据 12 小时后再看，正常量维持 6 小时。
func (s *Server) runStorageGC(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(storageGCInitialDelay):
	}

	interval := storageGCInterval
	for {
		summary, ran := s.sweepStorage()
		if ran {
			log.Printf("[storage-gc] llm_body=%dd traffic_index=%dd activity=%dd llm_pruned=%d traffic_pruned=%d activity_deleted=%d errors=%d",
				summary.LLMBodyDays, summary.TrafficIndexDays, summary.ActivityDays,
				summary.LLMBodiesPruned, summary.TrafficIndexPruned, summary.ActivityDeleted,
				summary.Errors)
		}
		interval = nextGCInterval(summary, ran)

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// sweepStorage 跑一轮。第二个返回值表示「这一轮真的跑了」：三项全关时才是
// false，调用方不能把 false 当成「扫了但没东西可删」。
func (s *Server) sweepStorage() (storageGCSummary, bool) {
	llmDays := s.m.LLMRecordRetentionDays()
	trafficDays := s.m.TrafficIndexRetentionDays()
	activityDays := s.m.ActivityRetentionDays()
	now := time.Now()
	summary := storageGCSummary{
		At:               now,
		LLMBodyDays:      llmDays,
		TrafficIndexDays: trafficDays,
		ActivityDays:     activityDays,
	}

	// PG 上的两项与 SQLite 上的流量索引彼此独立；各起一个 goroutine，避免
	// 最慢的一张表把另外两项也拖住。Manager 的连接池上限是 32。
	//
	// 三个 job 结构相同：把「取窗口 → 判断开关 → 起 goroutine → 汇总结果」压成
	// 一张任务表，避免三段复制粘贴。每个 goroutine 只写自己的 results[i]，汇总
	// 在 wg.Wait() 后串行发生，因此不需要锁住整个 summary。
	pg := s.m.PG()
	tr := s.m.Traffic()
	type sweepResult struct {
		pruned int64
		errors int
	}
	type sweepJob struct {
		days int
		run  func(time.Time, *sweepResult)
		save func(*storageGCSummary, sweepResult)
	}
	jobs := make([]sweepJob, 0, 3)
	if pg != nil && llmDays >= storageGCMinDays {
		jobs = append(jobs, sweepJob{
			days: llmDays,
			run: func(cutoff time.Time, out *sweepResult) {
				s.sweepLLMBodies(pg, cutoff, &out.pruned, &out.errors)
			},
			save: func(dst *storageGCSummary, res sweepResult) {
				dst.LLMBodiesPruned = res.pruned
			},
		})
	}
	if pg != nil && activityDays >= storageGCMinDays {
		jobs = append(jobs, sweepJob{
			days: activityDays,
			run: func(cutoff time.Time, out *sweepResult) {
				s.sweepActivity(pg, cutoff, &out.pruned, &out.errors)
			},
			save: func(dst *storageGCSummary, res sweepResult) {
				dst.ActivityDeleted = res.pruned
			},
		})
	}
	if tr != nil && trafficDays >= storageGCMinDays {
		jobs = append(jobs, sweepJob{
			days: trafficDays,
			run: func(cutoff time.Time, out *sweepResult) {
				s.sweepTrafficIndex(tr, cutoff, &out.pruned, &out.errors)
			},
			save: func(dst *storageGCSummary, res sweepResult) {
				dst.TrafficIndexPruned = res.pruned
			},
		})
	}

	results := make([]sweepResult, len(jobs))
	var wg sync.WaitGroup
	wg.Add(len(jobs))
	for i, job := range jobs {
		go func(i int, job sweepJob) {
			defer wg.Done()
			job.run(now.AddDate(0, 0, -job.days), &results[i])
		}(i, job)
	}
	wg.Wait()
	for i, job := range jobs {
		job.save(&summary, results[i])
		summary.Errors += results[i].errors
	}
	ran := len(jobs) > 0

	if !ran {
		return summary, false
	}
	s.persistStorageGC(summary)
	s.storageGCMu.Lock()
	s.storageGCLast = &summary
	s.storageGCMu.Unlock()
	return summary, true
}

// sweepLLMBodies 回收超窗口记录的正文，行保留。
//
// 为什么不删行：model/tokens/latency/cache/status 是成本核算与缓存命中率的
// 唯一来源。删掉一行，账单和命中率统计就永久少一笔；清空四列正文只是让详情页
// 看不到原始报文，历史统计一点不受影响。
func (s *Server) sweepLLMBodies(pg *db.DB, cutoff time.Time, total *int64, errors *int) {
	sweepWithAdaptiveBatch(total, errors, func(batch int) (int64, time.Duration, error) {
		return pg.PruneLLMRecordBodies(cutoff, batch)
	})
}

// sweepActivity 删除超窗口的事件流。
//
// 删行是安全的：activity 是纯追加的日志，任务、探索图、节点、边、findings 都在
// 别的表里。删掉只是让活动流不再覆盖那么早的时间，任务详情与资产链仍然完整。
func (s *Server) sweepActivity(pg *db.DB, cutoff time.Time, total *int64, errors *int) {
	sweepWithAdaptiveBatch(total, errors, func(batch int) (int64, time.Duration, error) {
		return pg.DeleteActivityBefore(cutoff, batch)
	})
}

// sweepTrafficIndex 把超窗口流量移出全文索引，正文与元数据全留。
//
// 这是三者里唯一「功能有损」的一项：老流量搜不到了。之所以接受，是因为
// trigram 把索引放大到正文的四倍多，不设边界就会无限涨；按 id 回放、报告截图、
// docx 取图都不走全文索引，一条都不影响。SQLite 库已启用 incremental_vacuum，
// traffic.PruneIndexBefore 会在删索引后触发有预算的 reclaim。
func (s *Server) sweepTrafficIndex(tr *traffic.Traffic, cutoff time.Time, total *int64, errors *int) {
	sweepWithAdaptiveBatch(total, errors, func(batch int) (int64, time.Duration, error) {
		return tr.PruneIndexBefore(cutoff, batch)
	})
}

// sweepOp 清理一批：返回本批处理行数、耗时、错误。
type sweepOp func(batch int) (int64, time.Duration, error)

// sweepWithAdaptiveBatch 把单批耗时压在 50..200ms：太快就加倍，太慢就减半，
// 区间的上下界由 db.StorageGCMinBatch/MaxBatch 决定。一次最多跑 40 批，没清完
// 的下一轮继续；一次失败重试 3 次（100ms、200ms、400ms），还失败只计一个 error。
func sweepWithAdaptiveBatch(total *int64, errors *int, op sweepOp) {
	batch := storageGCBatch
	for i := 0; i < storageGCMaxBatches; i++ {
		n, elapsed, err := retrySweep(batch, op)
		if err != nil {
			log.Printf("[storage-gc] sweep batch %d/%d batch=%d: %v", i+1, storageGCMaxBatches, batch, err)
			*errors++
			return
		}
		*total += n
		if n < int64(batch) {
			return
		}
		batch = adaptiveBatch(elapsed, batch)
	}
}

// adaptiveBatch 根据上一批耗时调整下一批大小。
func adaptiveBatch(elapsed time.Duration, current int) int {
	if elapsed < 50*time.Millisecond {
		return min(current*2, db.StorageGCMaxBatch)
	}
	if elapsed > 200*time.Millisecond {
		return max(current/2, db.StorageGCMinBatch)
	}
	return current
}

// retrySweep 对一批清理做最多 3 次尝试；间隔 100ms、200ms、400ms。
func retrySweep(batch int, op sweepOp) (int64, time.Duration, error) {
	backoff := 100 * time.Millisecond
	var n int64
	var elapsed time.Duration
	var err error
	for i := 0; i < storageGCMaxRetries; i++ {
		n, elapsed, err = op(batch)
		if err == nil {
			return n, elapsed, nil
		}
		if i < storageGCMaxRetries-1 {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	return 0, elapsed, err
}

// persistStorageGC 写最近一轮结果；写库失败只记日志，不打断本轮。
func (s *Server) persistStorageGC(summary storageGCSummary) {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	if raw, err := json.Marshal(summary); err == nil {
		if err := pg.SetSetting(settingStorageGCLast, string(raw)); err != nil {
			log.Printf("[storage-gc] persist last: %v", err)
		}
	}
}

// storageGCView 是下发到面板的视图：当前设置 + 上次结果（进程内缺失时从库里恢复）。
type storageGCView struct {
	LLMBodyDays      int               `json:"llm_body_days"`
	TrafficIndexDays int               `json:"traffic_index_days"`
	ActivityDays     int               `json:"activity_days"`
	Last             *storageGCSummary `json:"last"`
}

func (s *Server) storageGCView() storageGCView {
	s.storageGCMu.Lock()
	last := s.storageGCLast
	s.storageGCMu.Unlock()
	if last == nil {
		last = s.loadStorageGCLast()
	}
	return storageGCView{
		LLMBodyDays:      s.m.LLMRecordRetentionDays(),
		TrafficIndexDays: s.m.TrafficIndexRetentionDays(),
		ActivityDays:     s.m.ActivityRetentionDays(),
		Last:             last,
	}
}

func (s *Server) loadStorageGCLast() *storageGCSummary {
	pg := s.m.PG()
	if pg == nil {
		return nil
	}
	raw, ok, err := pg.GetSetting(settingStorageGCLast)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var v storageGCSummary
	if json.Unmarshal([]byte(raw), &v) != nil {
		return nil
	}
	return &v
}

// GET /api/storage/gc — 当前三项窗口 + 上次清理结果。
// 前端「存储」面板靠它回答「上一次清了多少、为什么没降」，否则只能翻日志。
func (s *Server) pgStorageGCView(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.storageGCView())
}

// POST /api/storage/gc/sweep — 立刻跑一轮。
// 自动循环每 6 小时一次（忙时 1 小时、闲时 12 小时）；这个按钮用于刚删了一大批
// 任务想马上回收，或验证设置改完是否按预期收。三项窗口全关时返回 400。
func (s *Server) pgStorageGCSweep(w http.ResponseWriter, r *http.Request) {
	summary, ran := s.sweepStorage()
	if !ran {
		writeErr(w, 400, "存储清理未生效：三项保留窗口都处于关闭状态（0=永久保留）")
		return
	}
	writeJSON(w, 200, summary)
}
