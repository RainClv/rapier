package db

import (
	"fmt"
	"time"
)

// 存储层保留窗口的取数口。
//
// 这里只做「按时间收窄」，不做删除判定：什么时候该收、收多少天，由
// server/storage_gc.go 读设置后决定。三处收窄的语义各不相同，写在各自函数上。
//
// 共同的约束：一律用 id 子查询 + LIMIT 分批，不用一条大语句扫全表。表已经
// 上百万行时，单条语句会长时间持锁并撑爆 WAL，分批后每批都是独立短事务，
// 中断也只是少收一批，不会留下半个操作。
//
// 每个清理函数同时返回本批耗时：调度层据此在 500..20000 行之间调整下一批，
// 把单批耗时压在 50..200ms，避免长事务挡前端查询，也避免小表空转。
const (
	StorageGCMinBatch = 500
	StorageGCMaxBatch = 20000
)

func clampGCBatch(batch int) int {
	if batch < StorageGCMinBatch {
		return StorageGCMinBatch
	}
	if batch > StorageGCMaxBatch {
		return StorageGCMaxBatch
	}
	return batch
}

// PruneLLMRecordBodies 清掉 before 之前那些调用的正文，行本身保留。
//
// 只清正文不清行：model/tokens/latency/cache/status 这几列是成本核算与命中率
// 统计的唯一来源，删行等于抹账。清完之后详情页只能看到元数据，这是预期行为。
//
// 一次只清一批，返回实际清理的行数与本批耗时；调用方循环到返回 0 为止。
func (d *DB) PruneLLMRecordBodies(before time.Time, batch int) (int64, time.Duration, error) {
	batch = clampGCBatch(batch)
	start := time.Now()
	res, err := d.Exec(`
UPDATE llm_records
   SET request_body = NULL, response_body = NULL,
       raw_request  = NULL, raw_response  = NULL
 WHERE id IN (
   SELECT id FROM llm_records
    WHERE ts < $1
      AND (request_body IS NOT NULL OR response_body IS NOT NULL
           OR raw_request IS NOT NULL OR raw_response IS NOT NULL)
    ORDER BY id
    LIMIT $2
 )`, before, batch)
	elapsed := time.Since(start)
	if err != nil {
		return 0, elapsed, fmt.Errorf("回收 LLM 记录正文: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, elapsed, nil
}

// DeleteActivityBefore 删掉 before 之前的事件流行。
//
// 与 LLM 记录不同，这里删的是行：activity 是纯追加的事件日志，没有「元数据
// 还有用」这回事——任务、探索图、节点、边、findings 都在别的表里，删事件流
// 不影响任务详情与资产链，只是活动流不再覆盖那么早的时间。
func (d *DB) DeleteActivityBefore(before time.Time, batch int) (int64, time.Duration, error) {
	batch = clampGCBatch(batch)
	start := time.Now()
	res, err := d.Exec(`
DELETE FROM activity
 WHERE id IN (
   SELECT id FROM activity
    WHERE created_at < $1
    ORDER BY id
    LIMIT $2
 )`, before, batch)
	elapsed := time.Since(start)
	if err != nil {
		return 0, elapsed, fmt.Errorf("回收活动事件流: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, elapsed, nil
}
