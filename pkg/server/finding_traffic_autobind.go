package server

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/internal/auditctx"
	"github.com/RainClv/rapier/pkg/traffic"
)

// evidenceTrafficIDRe 匹配 evidence 里写明的流量编号（traffic id 1796610738-0010）。
var evidenceTrafficIDRe = regexp.MustCompile(`(?i)traffic[_\s-]*id\s*[:：]?\s*([0-9]{9,}-[0-9]{2,})`)

// autoBindFindingTraffic 在关联流量面板点「自动关联」时调用。全程代码层：
// 从 finding 的 evidence + 任务/意图关联号找出真实存在的流量，校验其请求头关联号
// 与当前 finding 一致（防跨任务乱绑），去重后绑定。零 token、不调模型。
//
// 证据等级：evidence 里明确引用的流量标 proof；仅按关联号兜底找到的标 supporting
// （旁证，不升 verification）——升格始终由真实工件派生，不是文字自述。
func (s *Server) autoBindFindingTraffic(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		evidenceError(w, err)
		return
	}
	if s.m.traffic == nil {
		writeErr(w, 422, "流量录制存储不可用")
		return
	}

	existing, err := s.m.pg.GetFindingTraffic(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	already := map[string]bool{}
	for _, b := range existing.Bindings {
		already[b.Snapshot.SourceTrafficID] = true
	}

	// 当前 finding 的关联号：task:<task_id>/intent:<node_id>。
	corr := ""
	if f.TaskID != nil && f.NodeID != nil && *f.TaskID > 0 && *f.NodeID > 0 {
		corr = auditctx.ForIntent(strconv.FormatInt(*f.TaskID, 10), *f.NodeID)
	}

	// 候选来源：evidence 里明确引用的 id（proof）+ 按关联号查到的（supporting）。
	// evidenceExplicit 标记「来自上报者明确引用」——这类流量只要真实存在就绑，
	// 不再强制 correlation 头（早期 Bash/curl 抓的流量没有该头，但被写进复现链
	// 本身就是核实过的证据）。只有关联号兜底找到的才要求 correlation 匹配，防跨任务。
	candidateRole := map[string]string{}
	candidateNote := map[string]string{}
	candidateExplicit := map[string]bool{}
	var ids []string
	add := func(tid, role, note string, explicit bool) {
		if tid == "" || already[tid] {
			return
		}
		if _, exists := candidateRole[tid]; exists {
			// evidence 明确引用优先于关联号兜底：proof 覆盖 supporting。
			if role == "proof" {
				candidateRole[tid] = "proof"
				candidateNote[tid] = note
				candidateExplicit[tid] = true
			}
			return
		}
		ids = append(ids, tid)
		candidateRole[tid] = role
		candidateNote[tid] = note
		candidateExplicit[tid] = explicit
	}
	for _, m := range evidenceTrafficIDRe.FindAllStringSubmatch(f.Evidence, -1) {
		add(strings.TrimSpace(m[1]), "proof", "evidence 中引用的流量（自动关联，代码层校验）", true)
	}
	if corr != "" {
		found, cerr := s.m.traffic.CorrelationTrafficIDs(corr, 20)
		if cerr == nil {
			for _, tid := range found {
				add(tid, "supporting", "按意图关联号自动关联的请求（代码层）", false)
			}
		}
	}
	if len(ids) == 0 {
		writeJSON(w, 200, trafficSummary(existing))
		return
	}

	// 校验每条候选真实存在，且请求头关联号与当前 finding 一致（防跨任务乱绑）。
	var refs []db.TrafficRef
	err = s.m.traffic.ReadEvidence(r.Context(), ids, func(e traffic.EvidenceExchange) error {
		// 关联号匹配是「可升 proof」的硬条件：防跨任务乱绑、防文字自述直接升格。
		matched := corr != "" && headHasCorrelation(e.ReqHead, corr)
		if !candidateExplicit[e.ID] && !matched {
			return nil // 关联号兜底找到的但 corr 不匹配：丢弃
		}
		role := candidateRole[e.ID]
		// evidence 明确引用但没有匹配关联头（早期 Bash/curl 流量）：只标 supporting，
		// 作为证据锚点附上，不升 verification——升格仍需 proof 工件或独立复测。
		if candidateExplicit[e.ID] && !matched {
			role = "supporting"
		}
		refs = append(refs, db.TrafficRef{TrafficID: e.ID, Role: role, Note: candidateNote[e.ID]})
		return nil
	})
	if err != nil {
		evidenceError(w, err)
		return
	}
	if len(refs) == 0 {
		writeJSON(w, 200, trafficSummary(existing))
		return
	}
	out, err := s.evidenceStore().Bind(r.Context(), id, refs)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, trafficSummary(out))
}

// headHasCorrelation 判断原始请求头块里 X-Rapier-Correlation 是否等于 want。
func headHasCorrelation(head, want string) bool {
	for _, line := range strings.Split(head, "\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:i]), "X-Rapier-Correlation") &&
			strings.TrimSpace(line[i+1:]) == want {
			return true
		}
	}
	return false
}
