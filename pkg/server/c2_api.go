package server

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// C2 管理 API（走平台 JWT，与 /c2/* beacon 端点分开）。
// 创建 listener 时返回 master key + pair code（仅一次），并给出 implant 构建命令。

func (s *Server) registerC2Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/c2/listeners", s.c2ListListeners)
	mux.HandleFunc("POST /api/c2/listeners", s.c2CreateListener)
	mux.HandleFunc("DELETE /api/c2/listeners/{id}", s.c2DeleteListener)
	mux.HandleFunc("GET /api/c2/beacons", s.c2ListBeacons)
	mux.HandleFunc("GET /api/c2/tasks", s.c2ListTasks)
	mux.HandleFunc("POST /api/c2/tasks", s.c2EnqueueTask)
	mux.HandleFunc("GET /api/c2/results", s.c2ListResults)
	mux.HandleFunc("POST /api/c2/beacons/{id}/kill", s.c2KillBeacon)
	// 会话审批：注册即 pending，人工批准才上线；拒绝是终态。
	mux.HandleFunc("POST /api/c2/beacons/{id}/approve", s.c2ApproveBeacon)
	mux.HandleFunc("POST /api/c2/beacons/{id}/reject", s.c2RejectBeacon)
	mux.HandleFunc("POST /api/c2/implant-build", s.c2ImplantBuild)
	mux.HandleFunc("GET /api/c2/command-log", s.c2ListCommandLog)
	mux.HandleFunc("GET /api/c2/command-log/verify", s.c2VerifyCommandLog)
	mux.HandleFunc("GET /api/c2/command-log/by-hash", s.c2ListCommandLogByHash)
	// 回显正文：列表只回哈希，正文按需按 result id 单独取（大输出不塞进列表）。
	mux.HandleFunc("GET /api/c2/results/{id}/body", s.c2ResultBody)
	// 载荷目录与渲染：固定模板 + 校验过的 ip/port，不接受自由片段拼装。
	mux.HandleFunc("GET /api/c2/payloads", s.c2PayloadCatalogue)
	mux.HandleFunc("POST /api/c2/payloads/render", s.c2RenderPayload)
}

func (s *Server) c2ListListeners(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.ListC2Listeners()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, l := range rows {
		items = append(items, map[string]any{
			"id": l.ID, "task_id": nullIntJSON(l.TaskID), "name": l.Name, "bind_addr": l.BindAddr,
			"profile": l.Profile, "enabled": l.Enabled, "created_at": l.CreatedAt.Format(timeFmt),
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) c2CreateListener(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID   int64  `json:"task_id"`
		Name     string `json:"name"`
		BindAddr string `json:"bind_addr"`
		Profile  string `json:"profile"` // JSON: {"sleep_ms":5000,"jitter_min_ms":1000,"jitter_max_ms":3000}
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.BindAddr) == "" {
		writeErr(w, 400, "name 和 bind_addr 必填")
		return
	}
	var nt sql.NullInt64
	if req.TaskID > 0 {
		nt = sql.NullInt64{Int64: req.TaskID, Valid: true}
	}
	l, master, err := s.m.pg.CreateC2Listener(nt, req.Name, req.BindAddr, req.Profile)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// pair code：生成后持久化到 DB（bugfix：重启后 listener 仍可 checkin）。
	pair := randomPair()
	_ = s.m.pg.SetC2ListenerPairCode(l.ID, pair)
	s.c2.SetPairCode(l.ID, pair) // 保留内存快路径；DB 为准
	writeJSON(w, 200, map[string]any{
		"id": l.ID, "name": l.Name, "bind_addr": l.BindAddr,
		"master_key": master, // 仅创建时返回一次
		"pair_code":  pair,   // 仅创建时返回一次
		"note":       "保存 master_key 与 pair_code：它们只显示一次，用于构建 implant",
	})
}

func (s *Server) c2ListBeacons(w http.ResponseWriter, r *http.Request) {
	var nt sql.NullInt64
	if raw := r.URL.Query().Get("task_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
			nt = sql.NullInt64{Int64: v, Valid: true}
		}
	}
	rows, err := s.m.pg.ListC2Beacons(nt)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, b := range rows {
		items = append(items, map[string]any{
			"beacon_id": b.BeaconID, "hostname": b.Hostname, "username": b.Username,
			"privilege": b.Privilege, "os": b.OS, "arch": b.Arch, "state": b.State,
			"approved_by": b.ApprovedBy, "approved_at": nullTimeJSON(b.ApprovedAt),
			"reject_reason": b.RejectReason,
			"last_checkin":  nullTimeJSON(b.LastCheckin), "postex_session_id": nullIntJSON(b.PostexSessionID),
			"tags": b.Tags,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) c2ListTasks(w http.ResponseWriter, r *http.Request) {
	beaconID := r.URL.Query().Get("beacon_id")
	rows, err := s.m.pg.ListC2Tasks(beaconID, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		items = append(items, map[string]any{
			"id": t.ID, "beacon_id": t.BeaconID, "cmd": t.Cmd, "state": t.State,
			"issued_at": nullTimeJSON(t.IssuedAt), "created_at": t.CreatedAt.Format(timeFmt),
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) c2EnqueueTask(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BeaconID string `json:"beacon_id"`
		Cmd      string `json:"cmd"`
		Shell    string `json:"shell"`
		Timeout  int    `json:"timeout"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.BeaconID) == "" || strings.TrimSpace(req.Cmd) == "" {
		writeErr(w, 400, "beacon_id 和 cmd 必填")
		return
	}

	// C2 命令下发是独立于 agent 工具链的 HTTP 通道，过去绕过 steerHooks.PreToolUse
	// 的几道闸门（授权时间窗 / 执行档位 / 阶段门 / 自保护 shell 判定）。
	// 这里按 beacon→task 解析出任务配置，复用同源判定后再入队；拒绝时不写队列、
	// 不写命令日志，并回 403 说明是任务边界而非技术故障。
	allowed, reason := s.c2CommandGate(req.BeaconID, req.Cmd)
	if !allowed {
		writeErr(w, 403, reason)
		return
	}

	t, err := s.m.pg.EnqueueC2Task(req.BeaconID, sql.NullInt64{}, req.Cmd, req.Shell, req.Timeout, sql.NullInt64{})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 审计：记录谁下发了这条命令。写入失败不中断下发主流程。
	if err := s.m.pg.AppendC2CommandLog(&db.C2CommandLogEvent{
		BeaconID: req.BeaconID, Kind: db.C2LogDispatch, Operator: c2Operator(r, s),
		C2TaskID: t.ID, Cmd: req.Cmd,
	}); err != nil {
		log.Printf("[c2cmdlog] append dispatch failed: %v", err)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "state": t.State, "beacon_id": t.BeaconID})
}

// c2CommandToolName 是 C2 命令在闸门判定里借用的工具身份。选 postex_cmd_record
// 是因为它已同时登记在 execExploitTools（执行档位）与 postexExecTools（阶段门）
// 里，能让只读/扫描档与 recon/report 阶段正确拦下主动执行；命令文本另走
// shell 自保护与纪律判定，口径与 steerHooks.PreToolUse 完全一致。
const c2CommandToolName = "postex_cmd_record"

// c2CommandGate 是 C2 命令下发的统一闸门，返回是否放行与拒绝原因。
// 判定顺序与 steerHooks.PreToolUse 对齐：授权时间窗 → 执行档位
// → 阶段门 → 自保护/纪律。beacon 未审批或无归属任务时 fail-closed。
func (s *Server) c2CommandGate(beaconID, cmd string) (bool, string) {
	beacon, err := s.m.pg.GetC2Beacon(beaconID)
	if err != nil {
		return false, "【C2 闸门】查询 beacon 失败：" + err.Error()
	}
	if beacon == nil {
		return false, "【C2 闸门】beacon 不存在"
	}
	// 未审批的 beacon 一律不许下发命令；approved_at 为空即视为未审批。
	if !beacon.ApprovedAt.Valid {
		return false, "【C2 闸门】beacon 尚未审批，不能下发命令"
	}
	// 无归属任务的 beacon 拿不到档位/阶段/授权窗配置，fail-closed。
	if !beacon.TaskID.Valid {
		return false, "【C2 闸门】beacon 未绑定任务，无法确定执行边界"
	}
	task, err := s.m.pg.GetTask(beacon.TaskID.Int64)
	if err != nil || task == nil {
		return false, "【C2 闸门】读取 beacon 所属任务失败"
	}
	return c2VerdictForTask(task.ExecMode, task.WorkflowPhase, task.AuthzWindowStart, task.AuthzWindowEnd, cmd)
}

// c2VerdictForTask 是 C2 命令四道闸门判定的纯函数，与 c2CommandGate 的 DB 关联
// 部分解耦，便于无 PG 环境下单测。判定顺序与 steerHooks.PreToolUse 对齐：
// 授权时间窗 → 执行档位 → 阶段门 → 自保护/纪律。
func c2VerdictForTask(mode db.ExecMode, phase db.WorkflowPhase, winStart, winEnd *time.Time, cmd string) (bool, string) {
	input, _ := json.Marshal(map[string]string{"command": cmd})

	var startSec, endSec int64
	if winStart != nil {
		startSec = winStart.Unix()
	}
	if winEnd != nil {
		endSec = winEnd.Unix()
	}
	if ok, reason := authzWindowAllows(startSec, endSec, c2CommandToolName, time.Now().Unix()); !ok {
		return false, authzWindowBlockPrompt(reason)
	}
	if ok, reason := execModeAllowsInput(mode, c2CommandToolName, input); !ok {
		return false, reason
	}
	if ok, reason := phaseToolAllows(phase, c2CommandToolName); !ok {
		return false, reason
	}
	// 自保护 + 纪律：C2 命令本质是 shell，直接对命令文本判定，不依赖工具名登记。
	if v := shellSelfTargetVerdict(cmd); v.Blocked {
		return false, "【自保护】" + v.Reason +
			"（本次命令未执行。平台自身管理 API 与流量代理永远不是测试目标。）"
	}
	if v := shellHygieneVerdict(cmd); v.Blocked {
		return false, "【工具纪律】" + v.Reason + "（本次命令未执行。换受控通道重做即可。）"
	}
	return true, ""
}

// c2Operator 从 JWT 里取下发者用户名；解析失败回退到固定管理员名。
// 本 handler 在 requireAuth 之后，token 一定有效，这里只为拿到 Subject 写进审计链。
func c2Operator(r *http.Request, s *Server) string {
	claims, ok := s.verifyJWT(extractToken(r), s.currentJWTKey())
	if ok && strings.TrimSpace(claims.Subject) != "" {
		return claims.Subject
	}
	return DefaultUsername
}

// c2ListCommandLog 返回 C2 命令审计链（可按 beacon_id 过滤）。
func (s *Server) c2ListCommandLog(w http.ResponseWriter, r *http.Request) {
	beaconID := r.URL.Query().Get("beacon_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.m.pg.ListC2CommandLog(beaconID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": events})
}

// c2ListCommandLogByHash 按命令原文指纹检索下发事件（去重/溯源）。
// 前端传 cmd 原文，这里统一算 sha256，避免调用方算错口径。
func (s *Server) c2ListCommandLogByHash(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	hash := r.URL.Query().Get("command_sha256")
	if hash == "" && cmd != "" {
		hash = db.CommandSHA256For(cmd)
	}
	if hash == "" {
		writeErr(w, 400, "cmd 或 command_sha256 必填")
		return
	}
	beaconID := r.URL.Query().Get("beacon_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.m.pg.ListC2CommandLogByCmdHash(hash, beaconID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]db.C2CommandLogEvent, 0, len(rows))
	items = append(items, rows...)
	writeJSON(w, 200, map[string]any{"command_sha256": hash, "count": len(items), "items": items})
}

// c2VerifyCommandLog 重算哈希链并验签，分别返回哈希断裂点与签名无效点。
func (s *Server) c2VerifyCommandLog(w http.ResponseWriter, r *http.Request) {
	beaconID := r.URL.Query().Get("beacon_id")
	brokenAt, badSigAt, signed, err := s.m.pg.VerifyC2CommandLogDetailed(beaconID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"broken_at":        brokenAt,
		"bad_signature_at": badSigAt,
		"signed":           signed,
		"ok":               brokenAt == 0 && badSigAt == 0,
	})
}

func (s *Server) c2ListResults(w http.ResponseWriter, r *http.Request) {
	beaconID := r.URL.Query().Get("beacon_id")
	rows, err := s.m.pg.ListC2Results(beaconID, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		items = append(items, map[string]any{
			"id": r.ID, "c2_task_id": r.C2TaskID, "exit_code": r.ExitCode,
			"output_sha256": r.OutputSHA256, "output_size": r.OutputSize,
			// has_body 只说明「有正文可取」，正文本身走 /api/c2/results/{id}/body。
			"has_body":      r.BodyFile != "",
			"hash_verified": r.HashVerified, "postex_artifact_id": nullIntJSON(r.PostexArtifactID),
			"created_at": r.CreatedAt.Format(timeFmt),
		})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) c2KillBeacon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.m.pg.SetC2BeaconState(id, "killed"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"beacon_id": id, "state": "killed"})
}

// c2DeleteListener DELETE /api/c2/listeners/{id} —— 删除监听器。
//
// 级联删除其下所有 beacon / task / result，并清掉 settings 里的主密钥与内存
// 快路径配对码。回显一并删除的会话数，让操作者知道影响面。
func (s *Server) c2DeleteListener(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "listener id 无效")
		return
	}
	beacons, err := s.m.pg.DeleteC2Listener(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.c2.ForgetListener(id)
	writeJSON(w, 200, map[string]any{
		"id": id, "deleted": true, "beacons_deleted": beacons,
		"note": "监听器及其会话/任务/结果已删除，主密钥已清除",
	})
}

// c2ApproveBeacon POST /api/c2/beacons/{id}/approve —— 批准待审批会话上线。
//
// 审批是人工决策点：批准之后该会话才能领取任务。用 CAS 更新，重复批准返回 409。
func (s *Server) c2ApproveBeacon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.m.pg.ApproveC2Beacon(id, c2Operator(r, s)); err != nil {
		if errors.Is(err, db.ErrC2BeaconNotPending) {
			writeErr(w, 409, "该会话不在待审批状态（可能已批准或已拒绝）")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"beacon_id": id, "state": "active"})
}

// c2RejectBeacon POST /api/c2/beacons/{id}/reject —— 拒绝会话（终态）。
//
// 拒绝会同时把 token_hash 换成哨兵值，所以被拒绝的载荷即使继续心跳也过不了
// 鉴权——拒绝必须是真的拒绝，而不只是 UI 上灰一行。
func (s *Server) c2RejectBeacon(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // 空 body 合法：原因可省略
	if err := s.m.pg.RejectC2Beacon(id, c2Operator(r, s), req.Reason); err != nil {
		if errors.Is(err, db.ErrC2BeaconNotPending) {
			writeErr(w, 409, "该会话不在待审批状态（可能已批准或已拒绝）")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"beacon_id": id, "state": "rejected"})
}

// c2ImplantBuild 给出 implant 交叉编译命令（不直接执行构建，避免服务端起子进程）。
func (s *Server) c2ImplantBuild(w http.ResponseWriter, r *http.Request) {
	// master_key / pair_code 是 C2 凭据。过去走 GET query，会进反向代理访问日志、
	// 浏览器历史与 Referer；改为 POST body 传输。
	var body struct {
		Endpoint  string `json:"endpoint"`
		MasterKey string `json:"master_key"`
		PairCode  string `json:"pair_code"`
		Listener  string `json:"listener"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "请求体解析失败")
		return
	}
	endpoint := body.Endpoint
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8443"
	}
	key := body.MasterKey
	pair := body.PairCode
	lID := body.Listener
	if key == "" || pair == "" {
		writeErr(w, 400, "master_key 和 pair_code 必填（创建 listener 时返回）")
		return
	}
	// 这些值来自查询参数，会被拼进给操作者的 go build 命令；只接受各自合法字符集，
	// 杜绝在 -ldflags 或 shell 双引号里注入引号/命令替换。
	if !implantEndpointRe.MatchString(endpoint) {
		writeErr(w, 400, "endpoint 需为 http(s) URL，且只含主机名/地址/端口/路径安全字符")
		return
	}
	if !isHexToken(key) || !isHexToken(pair) {
		writeErr(w, 400, "master_key 与 pair_code 需为十六进制串")
		return
	}
	if lID != "" && !isDigits(lID) {
		writeErr(w, 400, "listener 需为数字 id")
		return
	}
	ldflags := fmt.Sprintf("-X 'main.endpoint=%s' -X 'main.keyHex=%s' -X 'main.pairCode=%s' -X 'main.listenerID=%s'",
		endpoint, key, pair, lID)
	targets := []map[string]string{}
	for _, t := range []struct{ goos, goarch, ext string }{
		{"linux", "amd64", ""}, {"linux", "arm64", ""},
		{"darwin", "amd64", ""}, {"darwin", "arm64", ""},
		{"windows", "amd64", ".exe"},
	} {
		targets = append(targets, map[string]string{
			"goos": t.goos, "goarch": t.goarch,
			"cmd": fmt.Sprintf("GOOS=%s GOARCH=%s CGO_ENABLED=0 go build -ldflags \"%s\" -o implant-%s-%s%s ./cmd/implant",
				t.goos, t.goarch, ldflags, t.goos, t.goarch, t.ext),
		})
	}
	writeJSON(w, 200, map[string]any{"ldflags": ldflags, "targets": targets})
}

// --- helpers ---

const timeFmt = "2006-01-02T15:04:05Z07:00"

func nullIntJSON(v sql.NullInt64) any {
	if !v.Valid {
		return nil
	}
	return v.Int64
}
func nullTimeJSON(v sql.NullTime) any {
	if !v.Valid {
		return nil
	}
	return v.Time.Format(timeFmt)
}

// implantEndpointRe 限定 implant 构建命令里的 endpoint 形态：http(s) URL，
// 字符集排除引号、$、反引号、分号、空格等一切 shell 元字符。
var implantEndpointRe = regexp.MustCompile(`^https?://[A-Za-z0-9.:\[\]_/-]{1,253}(\?[A-Za-z0-9=&_.%/-]*)?$`)

func isHexToken(s string) bool {
	if len(s) == 0 || len(s) > 128 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func randomPair() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
