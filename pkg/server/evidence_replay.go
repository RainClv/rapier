package server

// P7-2：宿主编排层——把 finding 的流量绑定还原成 agent 可重发的原始请求。
//
// agent 侧只做「重发 + 比对」（见 agent/domain_replay.go），读流量这件事留在服务端：
// 它同时握着 PostgreSQL（finding→traffic_id 绑定）与 SQLite 流量库（原始报文）。
// 这样 agent 包不必依赖 traffic 包，重放逻辑也能用假数据单测。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"

	"github.com/RainClv/rapier/pkg/agent"
	pgdb "github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/evidence"
	"github.com/RainClv/rapier/pkg/traffic"
)

// replayBodyLimit 单条报文最多读的字节数。超过就不给哈希（退化为只比状态码）：
// 拿不完整报文的哈希去比，只会得出「响应体变了」的假结论。
const replayBodyLimit = 64 << 20

type findingReplaySource struct {
	pg *pgdb.DB
	ev *evidence.Store // 证据快照（优先）：流量库会被容量回收，证据体不会
	tr *traffic.Traffic
}

// newFindingReplaySource 构造重放数据源。tr 为 nil（流量捕获关闭）时仍可用：只要
// finding 绑过证据，快照正文就能重放。
func newFindingReplaySource(pg *pgdb.DB, ev *evidence.Store, tr *traffic.Traffic) *findingReplaySource {
	return &findingReplaySource{pg: pg, ev: ev, tr: tr}
}

// ReplayRequests 按 finding 的复现顺序返回绑定的原始请求。
// 没有任何绑定 → (nil, nil)，由工具侧报 unavailable（那是「没证据」，不是错误）。
func (s *findingReplaySource) ReplayRequests(ctx context.Context, findingID int64) ([]agent.ReplayRequest, error) {
	if s == nil || s.pg == nil {
		return nil, nil
	}
	ft, err := s.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if ft == nil || len(ft.Bindings) == 0 {
		return nil, nil
	}
	out := make([]agent.ReplayRequest, 0, len(ft.Bindings))
	for _, b := range ft.Bindings {
		id := b.Snapshot.SourceTrafficID
		if id == "" {
			continue
		}
		// 先走证据快照：它按内容寻址且独立于可回收的流量库，几个月后仍能重放。
		// 快照正文缺失（老归档 / 体过大）才退回流量库。
		req, ok := s.fromEvidence(b.Snapshot)
		if !ok {
			req, ok = s.loadOne(ctx, id)
		}
		if !ok {
			continue
		}
		req.Role = b.Role
		req.Note = b.Note
		out = append(out, req)
	}
	return out, nil
}

// fromEvidence 用证据快照还原请求。状态码、URL、请求头、响应哈希都在快照里，
// 只有请求正文要去证据体目录取（OpenBody 会顺带校验 sha256 与长度）。
func (s *findingReplaySource) fromEvidence(snap pgdb.TrafficEvidenceSnapshot) (agent.ReplayRequest, bool) {
	if s.ev == nil || snap.URL == "" || snap.Method == "" {
		return agent.ReplayRequest{}, false
	}
	req := agent.ReplayRequest{
		TrafficID:  snap.SourceTrafficID,
		Method:     snap.Method,
		URL:        snap.URL,
		ReqHead:    snap.ReqHead,
		Status:     snap.Status,
		RespSHA256: snap.RespHash,
		RespLen:    snap.RespLen,
	}
	if snap.ReqLen <= 0 || snap.ReqHash == "" {
		return req, true // 无请求体（GET 等）：直接可重放
	}
	if snap.ReqLen > replayBodyLimit {
		return agent.ReplayRequest{}, false
	}
	f, _, err := s.ev.OpenBody(snap, "request")
	if err != nil {
		log.Printf("[replay] 证据正文不可用（流量 %s）：%v", snap.SourceTrafficID, err)
		return agent.ReplayRequest{}, false
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, replayBodyLimit))
	if err != nil {
		log.Printf("[replay] 读取证据正文失败（流量 %s）：%v", snap.SourceTrafficID, err)
		return agent.ReplayRequest{}, false
	}
	req.Body = body
	return req, true
}

// loadOne 从流量库读回一条原始请求。报文读不到（被回收、捕获关闭）时返回 false，
// 让上层跳过这条而不是整个复测失败。
func (s *findingReplaySource) loadOne(ctx context.Context, trafficID string) (agent.ReplayRequest, bool) {
	if s.tr == nil {
		return agent.ReplayRequest{}, false
	}
	req := agent.ReplayRequest{TrafficID: trafficID}
	ok := false
	err := s.tr.ReadEvidence(ctx, []string{trafficID}, func(e traffic.EvidenceExchange) error {
		if e.URL == "" || e.Method == "" {
			return nil
		}
		req.Method = e.Method
		req.URL = e.URL
		req.ReqHead = e.ReqHead
		req.Status = e.Status
		req.RespLen = e.RespLen
		if e.Request != nil {
			if body, rerr := io.ReadAll(io.LimitReader(e.Request, replayBodyLimit)); rerr == nil {
				req.Body = body
			}
		}
		if e.Response != nil && e.RespLen <= replayBodyLimit {
			h := sha256.New()
			if _, herr := io.Copy(h, io.LimitReader(e.Response, replayBodyLimit)); herr == nil {
				req.RespSHA256 = hex.EncodeToString(h.Sum(nil))
			}
		}
		ok = true
		return nil
	})
	if err != nil {
		log.Printf("[replay] 读取流量 %s 失败：%v", trafficID, err)
		return agent.ReplayRequest{}, false
	}
	return req, ok
}
