package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/RainClv/rapier/pkg/db"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// AuditTaskCreator 是「对话建审计任务」的窄接口，由 server 注入。
// agent 包不依赖 server/settings，避免包循环；server 实现里复用建任务 + 建会话 +
// 绑定 + 启动扫描的逻辑，与 HTTP 创建入口保持同一语义。
type AuditTaskCreator interface {
	// CreateAndStartAuditTask 建任务、建审计会话并绑定、启动首轮扫描。
	// sourcePath 必须是服务器上的真实绝对路径。返回任务与扫描 id。
	CreateAndStartAuditTask(name, description, sourcePath, backend, excludeDirs string) (*db.AuditTask, int64, error)
}

// SetAuditTaskCreator 注入建任务能力。nil = start_audit_task 工具报告不可用。
func (t *ToolSet) SetAuditTaskCreator(c AuditTaskCreator) { t.auditTaskCreator = c }

// startAuditTask 让用户在对话里说"审计 /srv/repo"就创建审计任务并自动开扫。
// 这是代码审计工作台对话页的入口工具——此前任务只能从前端表单创建，对话页无法建。
func (t *ToolSet) startAuditTask() actool.CoreTool {
	return writeTool("start_audit_task",
		"从对话创建代码审计任务并开始首轮扫描。当用户要求审计某个源码文件夹/目录、给出可访问的路径、或说'审一下 X 目录'时调用。source_path 必须是运行 RAPIER 服务器上的真实绝对路径（不是你本地路径）；不确定时先向用户确认路径。后端 builtin 是内置正则规则（快、零依赖），semgrep 是容器化 AST 规则（需镜像）。返回 task_id，用户可在「审计任务」页看进度与候选。",
		obj(map[string]any{
			"source_path":  str("要审计的源码目录，服务器上的绝对路径，例如 /srv/repos/order-service"),
			"name":         str("任务名称，简短说明审什么，例如「订单服务 越权与注入审计」"),
			"description":  str("审计说明/关注点，作为复核上下文"),
			"backend":      str("可选：builtin（默认）或 semgrep"),
			"exclude_dirs": str("可选：逗号分隔的排除目录（相对源码根），如 data, testdata, third_party"),
		}, "source_path", "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.auditTaskCreator == nil {
				return actool.Errorf("当前会话未装配建任务能力：请到「审计任务」页用表单新建任务。"), nil
			}
			var a struct {
				SourcePath  string `json:"source_path"`
				Name        string `json:"name"`
				Description string `json:"description"`
				Backend     string `json:"backend"`
				ExcludeDirs string `json:"exclude_dirs"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			a.SourcePath = strings.TrimSpace(a.SourcePath)
			a.Name = strings.TrimSpace(a.Name)
			if a.SourcePath == "" {
				return actool.Errorf("source_path 必填：请告诉我要审计的服务器绝对路径。"), nil
			}
			if !strings.HasPrefix(a.SourcePath, "/") && !isWindowsAbs(a.SourcePath) {
				return actool.Errorf("source_path 必须是绝对路径（以 / 开头，或 Windows 盘符），收到：" + a.SourcePath + "。注意要的是服务器上的路径。"), nil
			}
			if a.Name == "" {
				a.Name = "代码审计 " + a.SourcePath
			}
			backend := strings.TrimSpace(a.Backend)
			if backend != "semgrep" {
				backend = "builtin"
			}
			task, scanID, err := t.auditTaskCreator.CreateAndStartAuditTask(
				a.Name, strings.TrimSpace(a.Description), a.SourcePath, backend, strings.TrimSpace(a.ExcludeDirs),
			)
			if err != nil {
				return actool.Errorf("创建审计任务失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"task_id": task.ID, "task_name": task.Name, "scan_id": scanID,
				"source_path": task.SourcePath, "backend": task.Backend,
				"message": "审计任务已创建并启动首轮扫描。请到「审计任务」页打开该任务查看扫描进度、候选与报告；或在对话里继续让我复核候选。",
			})
		})
}

func isWindowsAbs(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// CodeAuditChatTools 在会话里额外挂上建任务工具。自由审计会话（尚未绑定任务）也能
// 通过对话建任务；已绑定任务的会话调用会新建另一个任务，语义清晰。
func (t *ToolSet) CodeAuditChatToolsWithCreate(auditTaskID int64) []actool.CoreTool {
	tools := t.CodeAuditChatTools(auditTaskID)
	return append([]actool.CoreTool{t.startAuditTask()}, tools...)
}
