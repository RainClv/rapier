package server

// 内置离线知识库的规模/查询/增量情报接口。
//
// embedded 段：A 轨四张 embed 库（懒加载，首次 kb_search 才解压）。
// big 段：B 轨外部 SQLite（CVE×CPE 310 万 / CVE 参考 136 万 / OSV 172 万），
// 可选增强——启动时后台发现，找不到文件就 state=3 降级，不影响 A 轨。
// state：0=未尝试 / 1=加载中 / 2=可用 / 3=不可用。
//
// intel 段：叠加在只读底座上的增量情报层（kb/intel.go），可写、可手动更新。
// 详情查询把底座 corpus + 增量层按 CVE 合并；写入端点运维手动增删条目。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/kb"
)

// kbStats 汇报内置知识库与外部大库、增量层的规模与加载状态。
func (s *Server) kbStats(w http.ResponseWriter, r *http.Request) {
	counts := kb.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"embedded": counts,
		"loaded":   kb.IsLoaded(),
		"summary":  kb.Summary(),
		"note":     "A 轨离线 embed，首次 kb_search 才解压建索引；B 轨大库可选，启动时后台发现。",
		"big": map[string]any{
			"state":  kb.BigState(),
			"status": kb.BigStatusText(),
			"stats":  kb.BigStatsSnapshot(),
		},
		"intel": kb.IntelStatsSnapshot(),
	})
}

// kbQuery 是 B 轨大库的查询端点（前端情报页用）。
//
// kind=cve_product：q=产品名 → 受影响 CVE（聚合：影响面摘要 + 产品清单）
// kind=cve_detail ：cve=编号 → CPE 影响面 + 参考链接 + 合并详情（底座 corpus ⊕ 增量层）
// kind=osv        ：q=包名 或 cve=编号（可加 ecosystem=go/npm/…）→ OSV（details 去重）
// kind=intel      ：增量情报层列表，q=子串过滤（可空）
//
// 与 agent 的 kb_search 共用同一套 kb 聚合函数，输出口径一致；大库未加载时
// 明确返回 state，不编造。走默认 JWT 鉴权。
func (s *Server) kbQuery(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	q := r.URL.Query().Get("q")
	cve := r.URL.Query().Get("cve")
	eco := r.URL.Query().Get("ecosystem")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}

	// kind=intel 走增量层，不依赖底座。
	if kind == "intel" {
		items, err := kb.IntelList(q, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": "intel", "total": len(items), "entries": items,
			"stats": kb.IntelStatsSnapshot(),
		})
		return
	}

	// 参数校验先于大库状态判断：无论大库在不在，坏参数都该 400。
	switch kind {
	case "cve_product":
		if q == "" {
			writeErr(w, http.StatusBadRequest, "q 必填（产品名）")
			return
		}
	case "cve_detail":
		if cve == "" {
			writeErr(w, http.StatusBadRequest, "cve 必填")
			return
		}
	case "osv":
		if q == "" && cve == "" && eco == "" {
			writeErr(w, http.StatusBadRequest, "q / cve / ecosystem 至少填一个")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "kind 必须是 cve_product / cve_detail / osv / intel")
		return
	}

	if !kb.BigLoaded() {
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": kind, "total": 0, "state": kb.BigState(),
			"hint": "大库未加载（" + kb.BigStatusText() + "）。",
		})
		return
	}

	switch kind {
	case "cve_product":
		out, err := kb.BigByProduct(q, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": kind, "q": q, "total": len(out),
			"impact": kb.AggregateImpact(out, 0, false),
		})
	case "cve_detail":
		cpe, err := kb.BigByCVE(cve)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		refs, _ := kb.BigRefs(cve)
		base, _ := kb.BigCorpusByID(cve)
		// 底座无详情但增量层有 → 详情仍可见（影响面可能为空，情报仍在）。
		merged, merr := kb.MergeCVEDetail(cve, base, refs)
		if merr != nil {
			writeErr(w, http.StatusInternalServerError, merr.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": kind, "cve": cve,
			"impact": kb.AggregateImpact(cpe, 0, false),
			"refs":   kb.CompactRefs(refs, false), "ref_total": len(refs),
			"detail": merged,
			"total":  len(cpe),
		})
	case "osv":
		var out []kb.OsvVuln
		var err error
		mode := "package"
		switch {
		case cve != "":
			mode = "cve"
			out, err = kb.BigOsvByCVE(cve)
		case eco != "":
			mode = "ecosystem"
			out, err = kb.BigOsvByEcosystem(eco, limit)
		default:
			out, err = kb.BigOsvByPackage(q, limit)
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		entries := make([]map[string]any, 0, len(out))
		for _, v := range out {
			entries = append(entries, kb.CompactOsv(v))
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind": kind, "mode": mode, "total": len(out), "entries": entries,
		})
	}
}

// kbIntelUpsert 手动新增/更新一条情报（整行替换）。POST /api/kb/intel。
func (s *Server) kbIntelUpsert(w http.ResponseWriter, r *http.Request) {
	if !kb.IntelEnabled() {
		writeErr(w, http.StatusServiceUnavailable, "增量情报层未启用（检查 "+
			"data/kb/big 目录写权限或 RAPIER_KB_INTEL_DB）")
		return
	}
	var it kb.IntelItem
	if err := json.NewDecoder(r.Body).Decode(&it); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(it.CVE) == "" {
		writeErr(w, http.StatusBadRequest, "cve 必填")
		return
	}
	if err := kb.IntelUpsert(it); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cve": strings.ToUpper(strings.TrimSpace(it.CVE))})
}

// kbIntelDelete 删除一条情报。POST /api/kb/intel/delete。
func (s *Server) kbIntelDelete(w http.ResponseWriter, r *http.Request) {
	if !kb.IntelEnabled() {
		writeErr(w, http.StatusServiceUnavailable, "增量情报层未启用")
		return
	}
	var body struct {
		CVE string `json:"cve"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(body.CVE) == "" {
		writeErr(w, http.StatusBadRequest, "cve 必填")
		return
	}
	if err := kb.IntelDelete(body.CVE); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": strings.ToUpper(strings.TrimSpace(body.CVE))})
}

// kbIntelSync 批量导入/更新情报并写入 last_sync 标记。POST /api/kb/intel/sync。
// 供同步脚本或前端"拉取最新"调用：items 为完整情报数组，source 缺省 manual。
func (s *Server) kbIntelSync(w http.ResponseWriter, r *http.Request) {
	if !kb.IntelEnabled() {
		writeErr(w, http.StatusServiceUnavailable, "增量情报层未启用")
		return
	}
	var body struct {
		Items []kb.IntelItem `json:"items"`
		Sync  string         `json:"sync"` // 可选：外部记录的同步时间；空=服务器当前时间
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON: "+err.Error())
		return
	}
	if len(body.Items) == 0 {
		writeErr(w, http.StatusBadRequest, "items 不能为空")
		return
	}
	n, err := kb.IntelUpsertBatch(body.Items)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	stamp := strings.TrimSpace(body.Sync)
	if stamp == "" {
		stamp = time.Now().UTC().Format(time.RFC3339)
	}
	if err := kb.IntelSetMeta("last_sync", stamp); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "upserted": n, "last_sync": stamp})
}
