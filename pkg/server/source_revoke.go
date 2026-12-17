package server

import (
	"errors"
	"net/http"

	"github.com/RainClv/rapier/pkg/db"
)

// P1-2 全局图按来源撤销的运维入口。
//
// 撤销单位是「来源任务」：置位后，所有按 task_relations 展开的继承读取
// （fact / hint / finding / 执行轨迹 / 源意图资产）立即跳过它。关系行保留，
// 恢复即重新可见；已写入下游的内容不回滚。
//
// GET 同时返回两个方向：sources（本任务从谁继承）用于解释上下文为何消失，
// dependents（谁继承本任务）用于撤销前确认影响面。

// knowledgeRevoked 是访问控制侧的只读判断：来源被撤销即视为不可读。
// 查询失败按「未撤销」处理，避免把数据库抖动放大成拒绝服务。
func (s *Server) knowledgeRevoked(taskID int64) bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	revoked, err := s.m.pg.KnowledgeRevoked(taskID)
	return err == nil && revoked
}

func (s *Server) taskKnowledge(w http.ResponseWriter, r *http.Request) {
	taskID := int64(atoiDefault(r.PathValue("id"), 0))
	if taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	status, err := s.m.pg.TaskKnowledgeStatus(taskID)
	if err != nil {
		if errors.Is(err, db.ErrTaskNotFound) {
			writeErr(w, 404, "任务不存在或已删除")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, status)
}

func (s *Server) revokeTaskKnowledge(w http.ResponseWriter, r *http.Request) {
	taskID := int64(atoiDefault(r.PathValue("id"), 0))
	if taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decode(r, &body); err != nil {
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
	}
	if err := s.m.pg.RevokeTaskKnowledge(taskID, body.Reason); err != nil {
		if errors.Is(err, db.ErrTaskNotFound) {
			writeErr(w, 404, "任务不存在或已删除")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	status, err := s.m.pg.TaskKnowledgeStatus(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, status)
}

func (s *Server) restoreTaskKnowledge(w http.ResponseWriter, r *http.Request) {
	taskID := int64(atoiDefault(r.PathValue("id"), 0))
	if taskID <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	if err := s.m.pg.RestoreTaskKnowledge(taskID); err != nil {
		if errors.Is(err, db.ErrTaskNotFound) {
			writeErr(w, 404, "任务不存在或已删除")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	status, err := s.m.pg.TaskKnowledgeStatus(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, status)
}
