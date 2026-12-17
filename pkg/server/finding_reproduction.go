package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"net/http"
	"strconv"

	"github.com/RainClv/rapier/pkg/db"
)

// P8-1 handlers for structured reproduction steps. Access control reuses the
// same findingTrafficAccess gate as traffic evidence (including inherited-finding
// read-only rules), so a step chain cannot be edited through a context where the
// finding itself is read-only.

func (s *Server) getFindingReproduction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	steps, err := s.m.pg.ListReproductionSteps(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if steps == nil {
		steps = []db.ReproductionStep{}
	}
	writeJSON(w, 200, map[string]any{"steps": steps})
}

// maxReproductionShotBytes caps a step screenshot. Same 4 MiB ceiling as the
// binding-level archive: a packet pane PNG is tens of KB, and anything bigger is
// a photo pasted by accident.
const maxReproductionShotBytes = 4 << 20

// reproductionShots is the slot metadata the detail page renders: which steps
// already carry a picture, their size, and whether the step was rewritten after
// the picture was taken (stale ⇒ the picture no longer depicts this request).
func (s *Server) getFindingReproductionShots(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	steps, err := s.m.pg.ListReproductionSteps(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	shots, err := s.m.pg.ListReproductionShots(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type shotDTO struct {
		StepIndex  int    `json:"step_index"`
		Width      int    `json:"width"`
		Height     int    `json:"height"`
		CapturedAt string `json:"captured_at"`
		Stale      bool   `json:"stale"`
	}
	out := make([]shotDTO, 0, len(shots))
	for _, st := range steps {
		shot, ok := shots[st.StepIndex]
		if !ok {
			continue
		}
		out = append(out, shotDTO{
			StepIndex:  shot.StepIndex,
			Width:      shot.Width,
			Height:     shot.Height,
			CapturedAt: shot.CapturedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
			// 空指纹是老数据/未记录，不判过期，避免把能用的图误标成脏图。
			Stale: shot.RequestSHA != "" && shot.RequestSHA != db.ReproductionStepSHA(st.Request),
		})
	}
	writeJSON(w, 200, map[string]any{"shots": out})
}

// getFindingReproductionShot serves the step picture itself. Cookie auth makes
// this directly usable as an <img src>.
func (s *Server) getFindingReproductionShot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	step, ok := reproductionStepParam(w, r)
	if !ok {
		return
	}
	shot, err := s.m.pg.GetReproductionShot(r.Context(), id, step)
	if err != nil {
		if errors.Is(err, db.ErrReproductionShotNotFound) {
			writeErr(w, 404, "该步骤还没有截图")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(shot.PNG)))
	// 步骤改写后旧图会被替换/删除，别让浏览器拿缓存顶替新图。
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(shot.PNG)
}

// putFindingReproductionShot accepts a raw PNG body for one step. The step must
// exist: a picture attached to a step that no longer exists would silently
// disappear from the report. Width/height come from the PNG header, never from
// the client.
func (s *Server) putFindingReproductionShot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	step, ok := reproductionStepParam(w, r)
	if !ok {
		return
	}
	steps, err := s.m.pg.ListReproductionSteps(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var request string
	found := false
	for _, st := range steps {
		if st.StepIndex == step {
			request, found = st.Request, true
			break
		}
	}
	if !found {
		writeErr(w, 404, "复现步骤不存在，请刷新后重试")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxReproductionShotBytes+1))
	if err != nil {
		writeErr(w, 400, "读取截图失败")
		return
	}
	if len(data) > maxReproductionShotBytes {
		writeErr(w, 413, "截图过大")
		return
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		writeErr(w, 400, "无效的 PNG 截图")
		return
	}
	if err := s.m.pg.PutReproductionShot(r.Context(), id, step, db.ReproductionStepSHA(request), data, cfg.Width, cfg.Height); err != nil {
		if errors.Is(err, db.ErrReproductionShotNotFound) {
			writeErr(w, 404, "复现步骤不存在，请刷新后重试")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"step_index": step, "width": cfg.Width, "height": cfg.Height})
}

func (s *Server) deleteFindingReproductionShot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	step, ok := reproductionStepParam(w, r)
	if !ok {
		return
	}
	if err := s.m.pg.DeleteReproductionShot(r.Context(), id, step); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"step_index": step, "deleted": true})
}

func reproductionStepParam(w http.ResponseWriter, r *http.Request) (int, bool) {
	step, err := strconv.Atoi(r.PathValue("step"))
	if err != nil || step <= 0 {
		writeErr(w, 400, "invalid step index")
		return 0, false
	}
	return step, true
}

func (s *Server) putFindingReproduction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Steps []db.ReproductionStep `json:"steps"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if err := s.m.pg.ReplaceReproductionSteps(r.Context(), id, body.Steps); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	steps, err := s.m.pg.ListReproductionSteps(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if steps == nil {
		steps = []db.ReproductionStep{}
	}
	writeJSON(w, 200, map[string]any{"steps": steps})
}
