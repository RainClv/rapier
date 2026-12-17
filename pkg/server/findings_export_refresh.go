package server

import (
	"context"
	"log"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
)

// refreshStaleReportsForExport 把「证据已变但正文未刷新」的报告，在导出前用
// 当前证据按最新版模板在内存里重编排一遍：导出的交付物永远是最新最完整的正文。
//
// 关键约束：
//   - 不写库：只改传入的 []*DBFinding（StageFindingsExport 已经把流量绑定/复现
//     步骤/证据版本填进这些对象），不动 findings 表里的原报告。
//   - 无报告的保持原样：渲染层有结构化回退版式，不需要在这里造正文。
//   - 未过期的保持原样：尊重已有的模型撰写报告。
//   - 重编排失败 best-effort 回退原正文，不阻断导出。
func (s *Server) refreshStaleReportsForExport(ctx context.Context, fs []*db.DBFinding) {
	if s == nil || s.m == nil || s.m.pg == nil || len(fs) == 0 {
		return
	}
	assets := s.resolveFindingAssets(fs)
	for _, f := range fs {
		if f == nil || strings.TrimSpace(f.Report) == "" {
			continue
		}
		if f.ReportEvidenceVersion == f.EvidenceVersion {
			continue
		}
		md, err := s.buildTemplateReport(ctx, s.m.pg, f, assets)
		if err != nil {
			log.Printf("[export] finding #%d 过期报告重编排失败，回退原正文: %v", f.ID, err)
			continue
		}
		f.Report = md
		f.ReportSource = "template"
		// 内存态标为最新：下游 provenance / stale 提示据此认为正文已同步当前证据。
		f.ReportEvidenceVersion = f.EvidenceVersion
	}
}
