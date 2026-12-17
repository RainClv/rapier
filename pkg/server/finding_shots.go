package server

// 报告导出准备两类证据数据：
//   - TrafficShots：每条绑定的 RAW 请求/响应正文（报告里的「请求（RAW）」代码块靠它），
//     以及操作者人工上传/粘贴的截图 PNG。
//   - ReproductionShots：复现步骤的人工补图。
//
// 服务端不再把 HTTP 报文栅格化成 PNG——截图位只认人工图；报文本身以 RAW 代码块呈现。

import (
	"context"
	"io"
	"os"

	"github.com/RainClv/rapier/pkg/db"
)

const (
	// shotBodyReadBytes is how much of each body we pull off disk. The report
	// shows a bounded RAW packet preview; 32 KB leaves headroom without ever
	// streaming a multi-megabyte response into memory.
	shotBodyReadBytes = 32 << 10
	// shotMaxPerExport bounds the number of prepared shots so a "scope=all"
	// export of a huge database cannot balloon the docx.
	shotMaxPerExport = 60
)

// attachTrafficShots 为每条漏洞准备 RAW 报文正文 + 装载人工截图。
// 读 body 失败 best-effort 留空；无人工图的绑定不带 PNG，渲染层据此不出图位。
func (s *Server) attachTrafficShots(findings []*db.DBFinding) {
	store := s.evidenceStore()
	if store == nil {
		return
	}
	buildTrafficShots(findings, store)
	for _, f := range findings {
		if len(f.TrafficShots) == 0 {
			continue
		}
		saved, err := s.m.pg.ListTrafficShots(context.Background(), f.ID)
		if err != nil {
			continue
		}
		for i := range f.TrafficShots {
			if img, ok := saved[f.TrafficShots[i].BindingID]; ok && len(img.PNG) > 0 {
				f.TrafficShots[i].PNG = img.PNG
			}
		}
	}
}

// attachReproductionShots loads human-filled step screenshots for the docx
// renderer. They are the only step screenshots now — the operator either
// captured the packet pane deliberately or supplied a picture for a step that
// has no traffic at all (TCP / console output).
//
// Best-effort: a failure here must not block the export.
func (s *Server) attachReproductionShots(findings []*db.DBFinding) {
	for _, f := range findings {
		if len(f.ReproductionSteps) == 0 {
			continue
		}
		shots, err := s.m.pg.ListReproductionShots(context.Background(), f.ID)
		if err != nil || len(shots) == 0 {
			continue
		}
		f.ReproductionShots = shots
	}
}

// buildTrafficShots is the store-agnostic core so tests can feed recorded
// packet files without spinning up the whole evidence store. It prepares the
// RAW bodies for the report's packet code blocks; PNG stays empty until a saved
// human screenshot is layered in by attachTrafficShots.
func buildTrafficShots(findings []*db.DBFinding, store evidenceReader) {
	budget := shotMaxPerExport
	for _, f := range findings {
		if budget <= 0 {
			f.TrafficShots = nil
			continue
		}
		shots := make([]db.TrafficShot, 0, len(f.TrafficBindings))
		for _, b := range f.TrafficBindings {
			if budget <= 0 {
				break
			}
			snap := b.Snapshot
			shot := db.TrafficShot{
				BindingID:       b.ID,
				SourceTrafficID: snap.SourceTrafficID,
				Role:            b.Role,
				Note:            b.Note,
				Method:          snap.Method,
				URL:             snap.URL,
				Status:          snap.Status,
				ReqHead:         snap.ReqHead,
				RespHead:        snap.RespHead,
				ReqTotal:        int(snap.ReqLen),
				RespTotal:       int(snap.RespLen),
				ReqBody:         readSnapshotBody(store, snap, "request"),
				RespBody:        readSnapshotBody(store, snap, "response"),
			}
			shots = append(shots, shot)
			budget--
		}
		f.TrafficShots = shots
	}
}

func readSnapshotBody(store evidenceReader, snap db.TrafficEvidenceSnapshot, side string) []byte {
	f, _, err := store.OpenBody(snap, side)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, shotBodyReadBytes))
	if err != nil {
		return nil
	}
	return buf
}

// evidenceReader keeps attachTrafficShots testable without the concrete store.
type evidenceReader interface {
	OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error)
}
