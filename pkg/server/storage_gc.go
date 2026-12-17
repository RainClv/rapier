package server

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/traffic"
)

// 存储层保留窗口：把三处「无限增长」收成有界稳态。
//
// 与 server/noa_gc.go 同构（启动延迟 + 固定间隔 + 每轮重读设置），但语义更
// 简单：这里收的都是**可再生的调试数据**，不是唯一路径的归档。所以不需要
// noa 那套「查不到宿主就当活着」的保守判定——时间本身就是唯一判据。
//
// 三处的取舍写在各子函数上，共同点是：都被设计成「少收了不影响正确性，
// 下一轮继续」，因为表可能已经有上百万行，一轮全收完会长时间占住 IO。
const (
	// storageGCInterval：这些表按天增长，扫得勤只是多几次空查询。
	storageGCInterval = 6 * time.Hour
	// storageGCInitialDelay：启动先跑完装配与任务恢复，别在启动关键时刻抢 IO。
	storageGCInitialDelay = 3 * time.Minute
	// storageGCBatch 是单条语句的行数上限。批小一点，长事务就不会挡住
	// 前端的记录列表查询。
	storageGCBatch = 5000
	// storageGCMaxBatches 限制单轮单表的批数。首次开启时可能有上百万行待收，
	// 一轮跑满就走，下一轮接着收——体积曲线一样会下来，只是不是断崖式。
	storageGCMaxBatches = 40
	// storageGCMinDays：1 天以内等于「删了立刻生效」，那不是保留窗口。
	storageGCMinDays = 1
)

// storageGCSummary 是一轮清理做了什么。下发到面板，也是排查「为什么体积没降」
// 的唯一线索：三个 *Pruned 为 0 就说明不是清理没跑，是没东西可清。
type storageGCSummary struct {
	At time.Time `json:"at"`
	// 本轮生效的窗口（天）。0 = 该项关闭。
	LLMBodyDays      int `json:"llm_body_days"`
	TrafficIndexDays int `json:"traffic_index_days"`
	ActivityDays     int `json:"activity_days"`

	LLMBodiesPruned    int64 `json:"llm_bodies_pruned"`    // 正文被回收的行数（行本身保留）
	TrafficIndexPruned int64 `json:"traffic_index_pruned"` // 移出全文索引的流量条数（正文与元数据保留）
	ActivityDeleted    int64 `json:"activity_deleted"`     // 删除的事件行数
	Errors             int   `json:"errors"`
}

// runStorageGC 是后台循环。三项全关时它照常醒来、照常什么都不做——比按设置
// 动态启停协程简单，也不会因为改设置而漏掉一轮。
func (s *Server) runStorageGC(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(storageGCInitialDelay):
	}
	for {
		if summary, ran := s.sweepStorage(); ran {
			log.Printf("[storage-gc] llm_body=%dd traffic_index=%dd activity=%dd llm_pruned=%d traffic_pruned=%d activity_deleted=%d errors=%d",
				summary.LLMBodyDays, summary.TrafficIndexDays, summary.ActivityDays,
				summary.LLMBodiesPruned, summary.TrafficIndexPruned, summary.ActivityDeleted,
				summary.Errors)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(storageGCInterval):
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

	// PG 不可用只该停掉依赖它的两项，不该连流量索引一起停：那是另一个库，
	// 一次 PG 连接抖动没有理由让 index.sqlite 继续涨。
	ran := false
	if pg := s.m.PG(); pg != nil {
		if llmDays >= storageGCMinDays {
			ran = true
			s.sweepLLMBodies(pg, now.AddDate(0, 0, -llmDays), &summary)
		}
		if activityDays >= storageGCMinDays {
			ran = true
			s.sweepActivity(pg, now.AddDate(0, 0, -activityDays), &summary)
		}
	}
	if trafficDays >= storageGCMinDays {
		if tr := s.m.Traffic(); tr != nil {
			ran = true
			s.sweepTrafficIndex(tr, now.AddDate(0, 0, -trafficDays), &summary)
		}
	}

	if !ran {
		return summary, false
	}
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
func (s *Server) sweepLLMBodies(pg *db.DB, cutoff time.Time, summary *storageGCSummary) {
	for i := 0; i < storageGCMaxBatches; i++ {
		n, err := pg.PruneLLMRecordBodies(cutoff, storageGCBatch)
		if err != nil {
			log.Printf("[storage-gc] llm bodies: %v", err)
			summary.Errors++
			return
		}
		summary.LLMBodiesPruned += n
		if n < storageGCBatch {
			return
		}
	}
}

// sweepActivity 删除超窗口的事件流。
//
// 删行是安全的：activity 是纯追加的日志，任务、探索图、节点、边、findings 都在
// 别的表里。删掉只是让活动流不再覆盖那么早的时间，任务详情与资产链仍然完整。
func (s *Server) sweepActivity(pg *db.DB, cutoff time.Time, summary *storageGCSummary) {
	for i := 0; i < storageGCMaxBatches; i++ {
		n, err := pg.DeleteActivityBefore(cutoff, storageGCBatch)
		if err != nil {
			log.Printf("[storage-gc] activity: %v", err)
			summary.Errors++
			return
		}
		summary.ActivityDeleted += n
		if n < storageGCBatch {
			return
		}
	}
}

// sweepTrafficIndex 把超窗口流量移出全文索引，正文与元数据全留。
//
// 这是三者里唯一「功能有损」的一项：老流量搜不到了。之所以接受，是因为
// trigram（中文子串匹配唯一的做法）把索引放大到正文的四倍多，不设边界就会
// 无限涨；而按 id 回放、报告截图、docx 取图都不走全文索引，一条都不影响。
func (s *Server) sweepTrafficIndex(tr *traffic.Traffic, cutoff time.Time, summary *storageGCSummary) {
	for i := 0; i < storageGCMaxBatches; i++ {
		n, err := tr.PruneIndexBefore(cutoff, storageGCBatch)
		if err != nil {
			log.Printf("[storage-gc] traffic index: %v", err)
			summary.Errors++
			return
		}
		summary.TrafficIndexPruned += n
		if n < storageGCBatch {
			return
		}
	}
}

// storageGCView 是下发到面板的视图：当前设置 + 上次结果（进程内，重启清空）。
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
	return storageGCView{
		LLMBodyDays:      s.m.LLMRecordRetentionDays(),
		TrafficIndexDays: s.m.TrafficIndexRetentionDays(),
		ActivityDays:     s.m.ActivityRetentionDays(),
		Last:             last,
	}
}

// GET /api/storage/gc — 当前三项窗口 + 上次清理结果。
// 前端「存储」面板靠它回答「上一次清了多少、为什么没降」，否则只能翻日志。
func (s *Server) pgStorageGCView(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.storageGCView())
}

// POST /api/storage/gc/sweep — 立刻跑一轮。
// 自动循环每 6 小时一次；这个按钮是给「刚删了一大批任务、想马上回收」用的，
// 也用来验证设置改完是否按预期收。
func (s *Server) pgStorageGCSweep(w http.ResponseWriter, r *http.Request) {
	summary, ran := s.sweepStorage()
	if !ran {
		writeErr(w, 400, "存储清理未生效：三项保留窗口都处于关闭状态（0=永久保留）")
		return
	}
	writeJSON(w, 200, summary)
}
