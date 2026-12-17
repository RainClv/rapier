package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/codeaudit"
	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// CodeAuditConfigProvider 由 host 注入。agent 包只读配置，不依赖 server/settings。
type CodeAuditConfigProvider interface {
	CodeAuditConfig() codeaudit.Config
}

// SetCodeAuditConfig 装配白盒审计能力（全局兜底配置）。
func (t *ToolSet) SetCodeAuditConfig(p CodeAuditConfigProvider) { t.codeAuditConfig = p }

// SetCodeAuditScope 注入本次会话的审计范围。代码审计工作台里每个会话都绑定一个
// 审计任务，任务自带源码路径——该路径就是本次扫描的唯一范围，无需再登记全局白名单。
// 传 nil 表示本次 run 没有任务范围，工具按未启用处理。
func (t *ToolSet) SetCodeAuditScope(cfg *codeaudit.Config) { t.codeAuditScope = cfg }

const codeAuditDisabledMsg = "本次会话未绑定审计任务：请先在「审计任务」里创建任务并填写源码路径，再从该任务进入审计。"

func (t *ToolSet) codeAuditCfg() (codeaudit.Config, bool) {
	if t == nil {
		return codeaudit.Config{}, false
	}
	// 任务范围优先：这是代码审计工作台的正常路径。
	if t.codeAuditScope != nil {
		cfg := t.codeAuditScope.Normalize()
		if !cfg.Enabled || len(cfg.Roots) == 0 {
			return cfg, false
		}
		return cfg, true
	}
	// 兜底：任务编排/planner 侧仍可走全局配置。
	if t.codeAuditConfig == nil {
		return codeaudit.Config{}, false
	}
	cfg := t.codeAuditConfig.CodeAuditConfig()
	if !cfg.Enabled || len(cfg.Roots) == 0 {
		return cfg, false
	}
	return cfg.Normalize(), true
}

// scanSourceTree 扫描白名单目录，产出带文件/行号的结构化候选清单。
// 原文不进模型判定；命中只是候选，须人工核对并经 proof 流量或独立复测才能升格。
func (t *ToolSet) scanSourceTree() actool.CoreTool {
	return readTool("scan_source_tree",
		"白盒源码审计：扫描已登记的白名单源码目录，返回带文件路径与行号的结构化候选清单（内置规则或容器化 Semgrep）。命中仅为静态候选，不能直接当漏洞结论：请人工核对上下文，确认后用 report_finding 上报；要升格 verified 仍需 proof 流量绑定或独立复测。路径不在白名单内一律拒绝。",
		obj(map[string]any{
			"path":  str("源码目录（必须落在管理员登记的白名单根目录内）"),
			"limit": intp("最多返回条数（默认 100，上限 500）"),
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Path  string `json:"path"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			cfg, ok := t.codeAuditCfg()
			if !ok {
				return actool.Errorf(codeAuditDisabledMsg), nil
			}
			limit := req.Limit
			if limit <= 0 {
				limit = 100
			}
			if limit > 500 {
				limit = 500
			}
			var res codeaudit.Result
			var err error
			if cfg.Backend == "semgrep" {
				res, err = codeaudit.RunSemgrep(ctx, cfg, req.Path, limit)
			} else {
				res, err = codeaudit.ScanTreeExcluding(req.Path, cfg.Roots, cfg.Exclude, limit)
			}
			if err != nil {
				return actool.Errorf("源码审计失败：" + err.Error()), nil
			}
			return jsonResult(res)
		})
}

// auditDiff 扫描 unified diff 的新增行，行号按新文件坐标还原。
// 不涉及路径读取，但仍受同一总开关约束，避免能力绕过配置。
func (t *ToolSet) auditDiff() actool.CoreTool {
	return readTool("audit_diff",
		"白盒 diff 审计：给 unified diff 文本，只扫新增行（+ 行），返回带新文件行号的结构化候选清单。命中仅为静态候选，不能直接当漏洞结论；确认后用 report_finding 上报，绑定同一意图/漏洞类/名称/资产可与黑盒发现去重。",
		obj(map[string]any{
			"diff":  str("unified diff 文本（--- a/... / +++ b/... / @@ -a,b +c,d @@）"),
			"limit": intp("最多返回条数（默认 100，上限 500）"),
		}, "diff"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Diff  string `json:"diff"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if _, ok := t.codeAuditCfg(); !ok {
				return actool.Errorf(codeAuditDisabledMsg), nil
			}
			if strings.TrimSpace(req.Diff) == "" {
				return actool.Errorf("diff 不能为空"), nil
			}
			limit := req.Limit
			if limit <= 0 {
				limit = 100
			}
			if limit > 500 {
				limit = 500
			}
			return jsonResult(codeaudit.ScanDiff(req.Diff, limit))
		})
}

// CodeAuditTools 是 planner / main / 专用 codeaudit agent 可用的白盒工具集。
// 刻意不给普通 worker：白盒审计走专用通道，避免与黑盒执行工具混用。
func (t *ToolSet) CodeAuditTools() []actool.CoreTool {
	return []actool.CoreTool{t.scanSourceTree(), t.auditDiff()}
}

// CodeAuditChatTools 是 codeaudit agent 在对话页的完整工具集。
//
// 刻意不给 report_finding / list_findings：那两个工具挂在渗透任务的探索图上
// （task_id → tasks、node_id → exploration_nodes、intent/asset 锚点），审计
// 任务没有探索图，硬用只会得到"需要任务上下文"的错误——这正是审计会话里
// 一次漏洞都登记不上的原因。审计的产出是候选清单，处置走 audit_candidates。
func (t *ToolSet) CodeAuditChatTools(auditTaskID int64) []actool.CoreTool {
	return append(t.CodeAuditTools(), t.auditReviewTools(auditTaskID)...)
}

// auditReviewStore 是审计候选读写的窄接口，由 server 注入（避免 agent 包
// 直接依赖 db 的审计表实现细节，也让 handler 可测）。
type auditReviewStore interface {
	ListAuditCandidates(taskID int64, severity, status, query string, limit int) ([]db.AuditCandidate, error)
	SetAuditCandidateStatus(taskID, id int64, status, note string) (*db.AuditCandidate, error)
	AuditCandidateStats(taskID int64) (db.AuditCandidateSummary, error)
}

// SetAuditReviewStore 注入候选读写实现。nil = 审计工具退化为"仅扫描"。
func (t *ToolSet) SetAuditReviewStore(s auditReviewStore) { t.auditStore = s }

// auditReviewTools 是审计会话里对候选做复核/处置的两个工具。
func (t *ToolSet) auditReviewTools(auditTaskID int64) []actool.CoreTool {
	if t.auditStore == nil || auditTaskID <= 0 {
		return nil
	}
	return []actool.CoreTool{t.listAuditCandidates(auditTaskID), t.triageAuditCandidate(auditTaskID)}
}

func (t *ToolSet) listAuditCandidates(taskID int64) actool.CoreTool {
	return readTool("list_audit_candidates",
		"列本次审计任务已落库的静态候选（带文件/行号/规则/CWE/处置状态）。扫描结果已在库里，不需要重新扫；这里用于复核。stale=true 表示最近一轮扫描没有再命中它（可能已被修复或规则不适用）。",
		obj(map[string]any{
			"severity": str("可选：critical|high|medium|low|info"),
			"status":   str("可选：open|confirmed|false_positive|ignored|fixed"),
			"q":        str("可选：按文件/规则/标题/CWE/片段关键词过滤"),
			"limit":    intp("最多返回条数（默认 200，上限 2000）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Severity string `json:"severity"`
				Status   string `json:"status"`
				Q        string `json:"q"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 200
			}
			list, err := t.auditStore.ListAuditCandidates(taskID, a.Severity, a.Status, a.Q, limit)
			if err != nil {
				return actool.Errorf("读取审计候选失败：" + err.Error()), nil
			}
			stats, err := t.auditStore.AuditCandidateStats(taskID)
			if err != nil {
				return actool.Errorf("读取审计候选统计失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{"candidates": list, "stats": stats})
		})
}

func (t *ToolSet) triageAuditCandidate(taskID int64) actool.CoreTool {
	return writeTool("triage_audit_candidate",
		"给一条静态候选下处置结论：confirmed 确认（须在 note 写清为什么真实可利用——数据流/可控输入/触发路径）、false_positive 误报（写清为什么不可达或已有防护）、ignored 暂不处理、fixed 已修复。命中只是候选，判 confirmed 之前必须人工核对过上下文；本工具不改变漏洞等级，也不产生渗透侧的 finding。",
		obj(map[string]any{
			"candidate_id": idp("候选 id（list_audit_candidates 返回的 id）"),
			"status":       str("confirmed|false_positive|ignored|fixed|open"),
			"note":         str("判定依据：数据流是否可达、有无净化/参数化、为什么可利用或不可利用。confirmed 时必填。"),
		}, "candidate_id", "status"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				CandidateID int64  `json:"candidate_id"`
				Status      string `json:"status"`
				Note        string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if a.CandidateID <= 0 {
				return actool.Errorf("candidate_id 必须是 list_audit_candidates 返回的有效 id"), nil
			}
			status := strings.TrimSpace(a.Status)
			note := strings.TrimSpace(a.Note)
			if status == "confirmed" && note == "" {
				return actool.Errorf("判 confirmed 必须在 note 写清依据（数据流是否可达、有无净化），否则这条结论不可复核"), nil
			}
			c, err := t.auditStore.SetAuditCandidateStatus(taskID, a.CandidateID, status, note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if c == nil {
				return actool.Errorf("候选不存在或不属于本任务"), nil
			}
			return jsonResult(c)
		})
}
