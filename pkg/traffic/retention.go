package traffic

import (
	"context"
	"fmt"
	"time"
)

// PruneIndexBefore 把 cutoff 之前的流量移出全文索引，正文与元数据全部保留。
//
// 为什么只删 FTS 而不是删流量：这条链路是取证的一部分。已绑定 finding 的证据
// 虽然另有一份快照，但按 id 回放、报告截图、docx 取图仍然直接读
// exchange_bodies；全文检索只是加速层，删掉它只影响「能不能搜到老的」，
// 不影响「能不能看到老的」。老流量依旧可以按 host、时间、状态码翻出来。
//
// 为什么需要它：trigram 分词器（为了中文子串匹配）本身就把索引放大到正文的
// 四倍多——实测 54300 条流量撑出 2.4 GB 索引，而正文只有 578 MB。这个放大
// 是分词的固有成本，改分词会丢掉中文子串匹配，所以只能在时间维度上设边界。
//
// contentless_delete=1 的删除会留下 tombstone，光删不会让文件变小，所以删完
// 触发一次 reclaim()（异步、有预算、失败只损失磁盘不损失正确性）。
//
// 一次只删一批，返回实际删除的行数与本批耗时；调用方循环到返回 0 为止。
func (t *Traffic) PruneIndexBefore(cutoff time.Time, batch int) (int64, time.Duration, error) {
	if batch <= 0 {
		batch = 5000
	}
	start := time.Now()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if !t.fts {
		return 0, time.Since(start), nil
	}

	tx, err := t.db.Begin()
	if err != nil {
		return 0, time.Since(start), fmt.Errorf("回收全文索引: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed

	// ts 以 Unix 秒写入（见 record 的 INSERT），cutoff 必须同口径。
	res, err := tx.Exec(`
DELETE FROM ex_fts
 WHERE rowid IN (
   SELECT rowid FROM exchanges
    WHERE ts < ?
    ORDER BY ts
    LIMIT ?
 )`, cutoff.Unix(), batch)
	elapsed := time.Since(start)
	if err != nil {
		return 0, elapsed, fmt.Errorf("删除过期全文索引: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, elapsed, nil
	}
	if err := tx.Commit(); err != nil {
		return 0, time.Since(start), fmt.Errorf("提交全文索引回收: %w", err)
	}
	// 锁在这里已经放了；reclaim 自己起后台 pass，不会阻塞录制。
	t.reclaim()
	return n, time.Since(start), nil
}

// IndexedBefore 返回 cutoff 之前仍在全文索引里的条数。只给 sweeper 记日志用。
func (t *Traffic) IndexedBefore(cutoff time.Time) (int64, error) {
	if !t.fts {
		return 0, nil
	}
	var n int64
	err := t.db.QueryRowContext(context.Background(), `
SELECT count(*) FROM ex_fts
 WHERE rowid IN (SELECT rowid FROM exchanges WHERE ts < ?)`, cutoff.Unix()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("统计过期全文索引: %w", err)
	}
	return n, nil
}
