package server

import (
	"errors"

	"github.com/RainClv/rapier/pkg/db"
)

// CreateAndStartAuditTask 实现 agent.AuditTaskCreator：建任务 + 建审计会话 + 双向绑定
// + 启动首轮扫描。与 HTTP createAuditTask + runAuditScan 复用同一套底层逻辑，
// 保证对话建出来的任务和表单建出来的任务在库里形态一致。
func (s *Server) CreateAndStartAuditTask(name, description, sourcePath, backend, excludeDirs string) (*db.AuditTask, int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, 0, errors.New("数据库不可用")
	}
	pg := s.m.pg
	if err := validateAuditPath(sourcePath); err != nil {
		return nil, 0, err
	}
	task, err := pg.CreateAuditTaskWithExclude(name, description, sourcePath, backend, excludeDirs)
	if err != nil {
		return nil, 0, err
	}
	conv, err := pg.CreateConversation("codeaudit", task.Name, nil)
	if err != nil {
		return nil, 0, err
	}
	bound, err := pg.SetAuditTaskConversation(task.ID, conv.ID)
	if err != nil {
		return nil, 0, err
	}
	scanID, _, err := s.launchAuditScan(pg, bound)
	if err != nil {
		// 扫描启动失败不该让已建好的任务消失——任务已落库，用户仍可在页面手动重试扫描。
		return bound, 0, nil
	}
	return bound, scanID, nil
}
