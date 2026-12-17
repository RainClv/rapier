package server

// 绑定级流量截图的读取端。PUT 存档在 finding_traffic.go，导出侧在
// attachTrafficShots 里消费；这里补 GET，供详情页「关联流量」面板把截图
// 直接显示在对应报文下面——截图入口不再依赖「复现步骤」面板。

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/RainClv/rapier/pkg/db"
)

// getFindingTrafficShot 返回某条绑定存档的 PNG。未存档返回 404，前端据此
// 回退到「未存档截图」占位并留空；用户可自行截图存档，导出时嵌入该存档图。
func (s *Server) getFindingTrafficShot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	shots, err := s.m.pg.ListTrafficShots(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrFindingNotFound) {
			writeErr(w, 404, "漏洞不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	shot, found := shots[bid]
	if !found || len(shot.PNG) == 0 {
		writeErr(w, 404, "截图未存档")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(shot.PNG)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(shot.PNG)
}
