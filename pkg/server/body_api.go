package server

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 回显正文读取的统一上限：超过这个大小只回前 maxBodyRead 字节并标注 truncated。
// 选 256KB 是因为终端里看得懂的命令输出极少超过它，而更大的正文（如整库 dump）
// 本来也不该在浏览器里翻——需要全文的走 body_file 下载。
const maxBodyRead = 256 << 10

// c2ResultBody GET /api/c2/results/{id}/body —— 返回一条 C2 回传结果的正文。
//
// 列表接口只回 output_sha256 与 has_body，正文按需单独取：
// 一次心跳可能带回几十条结果，把正文塞进列表会让响应体膨胀到几 MB，
// 而用户通常只看最新那一条。
func (s *Server) c2ResultBody(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "result id 无效")
		return
	}
	res, err := s.m.pg.GetC2Result(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "结果不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	body, truncated, err := s.readBodyFile(res.BodyFile)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":             res.ID,
		"c2_task_id":     res.C2TaskID,
		"beacon_id":      res.BeaconID,
		"exit_code":      res.ExitCode,
		"output_sha256":  res.OutputSHA256,
		"output_size":    res.OutputSize,
		"hash_verified":  res.HashVerified,
		"body":           body,
		"truncated":      truncated,
		"body_file":      res.BodyFile,
	})
}

// postexArtifactBody GET /api/tasks/{id}/postex/artifacts/{artifactID}/body
// —— 返回一条后渗透工件的正文（命令回显等）。
func (s *Server) postexArtifactBody(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.postexEnabled() {
		writeErr(w, 403, "后渗透能力未启用")
		return
	}
	artID, err := strconv.ParseInt(r.PathValue("artifactID"), 10, 64)
	if err != nil || artID <= 0 {
		writeErr(w, 400, "artifact id 无效")
		return
	}
	art, err := s.m.pg.GetPostexArtifact(postexTaskID(t), artID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "工件不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	body, truncated, err := s.readBodyFile(art.BodyFile)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":            art.ID,
		"kind":          art.Kind,
		"command_sha256": art.CommandSHA256,
		"output_sha256": art.OutputSHA256,
		"body":          body,
		"truncated":     truncated,
		"body_file":     art.BodyFile,
	})
}

// readBodyFile 读取落盘正文，统一做三件事：
//  1. 只允许读 dataDir 之内的文件——body_file 来自 DB，但 DB 内容不该成为任意读的跳板；
//  2. 超过 maxBodyRead 只读前缀并标 truncated，不把整文件读进内存；
//  3. 路径为空时明确报「无正文」，而不是返回空字符串让人以为命令没输出。
func (s *Server) readBodyFile(path string) (string, bool, error) {
	if strings.TrimSpace(path) == "" {
		return "", false, errors.New("该结果没有落盘正文")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false, errors.New("正文路径无效")
	}
	if s.dataDir != "" {
		root, rerr := filepath.Abs(s.dataDir)
		if rerr == nil && !strings.HasPrefix(abs, root+string(filepath.Separator)) && abs != root {
			// 明确拒绝越界读取，而不是静默失败——越界本身是异常信号。
			return "", false, errors.New("正文路径越界（不在工作区内）")
		}
	}
	f, err := os.Open(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, errors.New("正文文件已不存在")
		}
		return "", false, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxBodyRead+1))
	if err != nil {
		return "", false, err
	}
	truncated := len(buf) > maxBodyRead
	if truncated {
		buf = buf[:maxBodyRead]
	}
	return string(buf), truncated, nil
}
