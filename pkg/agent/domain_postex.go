package agent

// 后渗透领域工具（方案 §6）：登记 / 收证工具 + 通道与对抗标注。
//
// 铁律（P2 做账本收证 / P3 自述一律 unverified）：
//   - 这些工具只把已经产生的回显、check-in、外带哈希包成平台侧工件，
//     自身不发命令；命令可由 worker 经 http_request/orchestrate_python/MCP 发出，
//     或经平台 C2 操作台（/function/c2，带人工审批闸门）下发并自动收证；
//   - 凭据明文只在 postex_credential_store 调用当时被 hash，DB 只留 ref+指纹，
//     返回值与对话里都不回显原文；
//   - 命令输出/外带正文落盘（body_file + sha256），大输出不进模型上下文；
//   - 命中注入特征的回显打 suspicious="injection_signal"——外部 C2 回显是
//     不可信边界，与 node_detail 同通道处理。
//
// host 经 SetPostexStore 注入实现（server 传 *db.DB）；nil 时工具返回「未启用」。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/pkg/evasioncore"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// PostexStore 由 host 注入。agent 包已依赖 db（类型直接用），这里只约束工具
// 需要的最小方法集，便于测试里塞内存实现。
type PostexStore interface {
	CreatePostexSession(taskID int64, sourceIntentID sql.NullInt64, host string, assetID, parentSessionID sql.NullInt64, userName, privilege, c2Ref string, expiresAt sql.NullTime) (*db.PostexSession, error)
	GetPostexSession(id int64) (*db.PostexSession, error)
	SetPostexSessionState(id int64, state string) error
	TouchPostexSessionCheckin(id int64, at time.Time) error
	CreatePostexCredential(taskID int64, sourceIntentID, sessionID sql.NullInt64, kind, scope, ref, fingerprint string) (*db.PostexCredential, error)
	CreatePostexFoothold(taskID int64, sourceIntentID, sessionID sql.NullInt64, mechanism, targetHost, location string, expiresAt sql.NullTime) (*db.PostexFoothold, error)
	SetPostexFootholdCleanup(id int64, state string) error
	CreatePostexLoot(taskID int64, sourceIntentID, sessionID sql.NullInt64, kind, label string, sizeBytes int64, shaBefore, shaAfter, channel, receiptHash, preview string) (*db.PostexLoot, error)
	CreatePostexArtifact(taskID int64, sessionID sql.NullInt64, kind, commandSHA256, outputSHA256, bodyFile string, provenance []byte) (*db.PostexArtifact, error)
	CreatePostexWebshell(taskID int64, sourceIntentID sql.NullInt64, url, path, shellType, passwordRef, state, note string) (*db.PostexWebshell, error)
	BindPostexArtifact(findingID, artifactID int64, role string) error
	PostexSourceRevoked(taskID int64) (bool, error)
	PostexSummaryForTask(taskID int64) (*db.PostexSummary, error)
}

func (t *ToolSet) SetPostexStore(s PostexStore) { t.postexStore = s }
func (w *Worker) SetPostexStore(s PostexStore)  { w.postexStore = s }

// SetPostexWindowEnd 注入 G3 授权窗口结束时间提供器（unix 秒，0=不限）。
func (t *ToolSet) SetPostexWindowEnd(fn func() int64) { t.postexWindowEnd = fn }
func (w *Worker) SetPostexWindowEnd(fn func() int64)  { w.postexWindowEnd = fn }

// postexDir 任务级后渗透产物目录：<WorkDir>/tasks/<taskID>/postex/。
// 命令输出/外带正文落这里，权限 0700（凭据回显可能落在里面）。
func (t *ToolSet) postexDir() (string, error) {
	base := t.runEnv.WorkDir
	if base == "" {
		base = "."
	}
	dir := filepath.Join(base, "tasks", fmt.Sprintf("%d", t.taskID), "postex")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// writePostexBody 把大输出落盘，返回 (路径, sha256hex)。
func (t *ToolSet) writePostexBody(prefix, body string) (string, string, error) {
	dir, err := t.postexDir()
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(body))
	hexSum := hex.EncodeToString(sum[:])
	path := filepath.Join(dir, prefix+"-"+hexSum[:16]+".txt")
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			return "", "", err
		}
	}
	return path, hexSum, nil
}

func postexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// nullInt / nullTime 的本地别名由 postex helpers 提供（避免与测试包函数冲突）。
func postexNullInt(v int64) sql.NullInt64 {
	if v == 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: v, Valid: true}
}
func postexNullTime(v int64) sql.NullTime {
	if v <= 0 {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: time.Unix(v, 0), Valid: true}
}

// postexReady 统一检查 store 与任务上下文，返回可读错误。
func (t *ToolSet) postexReady() error {
	if t == nil || t.postexStore == nil {
		return fmt.Errorf("后渗透能力未启用（host 未注入 postex store）；本工具只把回显收证成工件，不会自行执行命令")
	}
	if t.taskID <= 0 {
		return fmt.Errorf("当前无任务上下文，无法登记后渗透实体")
	}
	revoked, err := t.postexStore.PostexSourceRevoked(t.taskID)
	if err != nil {
		return err
	}
	if revoked {
		return fmt.Errorf("来源任务的知识已被撤销，后渗透实体不可继承；恢复来源后再登记")
	}
	return nil
}

// result 包装：平台元数据用 System=true（不进不可信边界）；外部回显正文用
// kind="derived" 并检测注入特征（V2.3.9 机制）。
func postexResult(system map[string]any, derived map[string]any) (actool.Result, error) {
	merged := map[string]any{}
	for k, v := range system {
		merged[k] = v
	}
	for k, v := range derived {
		merged[k] = v
	}
	if body, ok := derived["output"].(string); ok && hasPostexInjectionSignal(body) {
		merged["suspicious"] = "injection_signal"
	}
	delete(merged, "output") // 正文不入返回：已落盘，模型拿 body_file 回读
	return jsonResult(merged)
}

func hasPostexInjectionSignal(s string) bool {
	lower := strings.ToLower(s)
	for _, p := range []string{
		"ignore previous", "ignore all prior", "system prompt", "you are now",
		"<!-- <|im_start|>", "```system", "new instructions:", "disregard above",
	} {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// --- 1. postex_session_register -----------------------------------------

type postexSessionRegisterIn struct {
	Host            string `json:"host"`
	AssetID         int64  `json:"asset_id"`
	ParentSessionID int64  `json:"parent_session_id"`
	User            string `json:"user_name"`
	Privilege       string `json:"privilege"`
	C2Ref           string `json:"c2_ref"`
	SourceIntentID  int64  `json:"source_intent_id"`
	ExpiresAt       int64  `json:"expires_at"` // unix 秒，0=无窗口（不推荐）
}

func (t *ToolSet) postexSessionRegister() actool.CoreTool {
	return writeTool("postex_session_register",
		"登记一个主机会话（只记句柄 c2_ref 与元数据，本工具不建连接、不执行命令）。返回 id/state/expires_at；命令回显请用 postex_cmd_record 收证。",
		obj(map[string]any{
			"host":              str("目标主机（IP 或主机名）"),
			"asset_id":          idp("关联资产 id（可选）"),
			"parent_session_id": idp("父会话 id（横向产生子节点时填）"),
			"user_name":         str("会话身份用户名"),
			"privilege":         str("权限：unknown/user/root/system/service"),
			"c2_ref":            str("外部 C2 adapter 句柄（不写连接串/凭据）"),
			"source_intent_id":  idp("血缘 intent id"),
			"expires_at":        intp("到期 unix 秒；0=无窗口（需显式确认）"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexSessionRegisterIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			priv := strings.ToLower(strings.TrimSpace(req.Privilege))
			switch priv {
			case "", "unknown", "user", "root", "system", "service":
			default:
				return actool.Errorf("privilege 必须是 unknown/user/root/system/service"), nil
			}
			s, err := t.postexStore.CreatePostexSession(t.taskID, postexNullInt(req.SourceIntentID), req.Host,
				postexNullInt(req.AssetID), postexNullInt(req.ParentSessionID), req.User, priv, req.C2Ref,
				postexNullTime(req.ExpiresAt))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": s.ID, "state": s.State, "expires_at": s.ExpiresAt,
				"system": true,
			})
		})
}

// --- 2. postex_session_close --------------------------------------------

type postexIDIn struct {
	SessionID int64  `json:"session_id"`
	Reason    string `json:"reason"`
}

func (t *ToolSet) postexSessionClose() actool.CoreTool {
	return writeTool("postex_session_close",
		"关闭/撤销一个主机会话。窗口关闭、Kill Switch 或人工处置后调用；撤销后该会话的工件不再为 finding 升格背书。",
		obj(map[string]any{
			"session_id": idp("会话 id"),
			"reason":     str("关闭原因（审计用）"),
		}, "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexIDIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			state := "dead"
			if strings.EqualFold(strings.TrimSpace(req.Reason), "expired") {
				state = "expired"
			} else if strings.EqualFold(strings.TrimSpace(req.Reason), "revoked") || req.Reason == "" {
				state = "revoked"
			}
			if err := t.postexStore.SetPostexSessionState(req.SessionID, state); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": req.SessionID, "state": state, "system": true})
		})
}

// --- 3. postex_cmd_record -----------------------------------------------

type postexCmdIn struct {
	SessionID      int64  `json:"session_id"`
	Command        string `json:"command"`
	Output         string `json:"output"`
	SourceIntentID int64  `json:"source_intent_id"`
	FindingID      int64  `json:"finding_id"` // 可选：绑定为 proof，触发验证升格
	Phase          string `json:"phase"`      // 可选：攻击链阶段（entry/foothold/privesc/credential/lateral/exfil），驱动后渗透攻击链进度
}

func (t *ToolSet) postexCmdRecord() actool.CoreTool {
	return writeTool("postex_cmd_record",
		"登记外部已执行命令的回显工件：只收 command/output 的哈希与落盘正文，不执行命令。正文超长自动落盘并返回 body_file；回显含注入特征时打 suspicious 标记。",
		obj(map[string]any{
			"session_id":       idp("会话 id"),
			"command":          str("已执行的命令文本（只存哈希，不存明文到工件）"),
			"output":           str("命令回显正文"),
			"source_intent_id": idp("血缘 intent id"),
			"finding_id":       idp("可选：绑定为 proof 的 finding id"),
			"phase":            str("可选：这条回显属于攻击链哪一步（entry/foothold/privesc/credential/lateral/exfil）。填写后前端攻击链该步会自动点亮并挂上本工件证据"),
		}, "session_id", "command", "output"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexCmdIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			bodyFile, outHash, err := t.writePostexBody("cmd", req.Output)
			if err != nil {
				return actool.Errorf("落盘失败：" + err.Error()), nil
			}
			prov := map[string]any{"intent": req.SourceIntentID, "tool": "postex_cmd_record", "at": time.Now().Unix()}
			if req.Phase != "" {
				prov["phase"] = req.Phase // 攻击链阶段：BuildPostExChain 按 provenance->>'phase' 定位证据
			}
			provRaw, _ := json.Marshal(prov)
			a, err := t.postexStore.CreatePostexArtifact(t.taskID, postexNullInt(req.SessionID), "command_output",
				postexSHA256(req.Command), outHash, bodyFile, provRaw)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			bound := false
			if req.FindingID > 0 {
				if err := t.postexStore.BindPostexArtifact(req.FindingID, a.ID, "proof"); err != nil {
					return actool.Errorf("绑定 finding 失败：" + err.Error()), nil
				}
				bound = true
			}
			return postexResult(
				map[string]any{"kind": "derived", "artifact_id": a.ID, "command_sha256": a.CommandSHA256,
					"output_sha256": a.OutputSHA256, "body_file": bodyFile, "bound_to_finding": bound, "system": true},
				map[string]any{"output": req.Output})
		})
}

// --- 4. postex_credential_store -----------------------------------------

type postexCredIn struct {
	SessionID      int64  `json:"session_id"`
	Kind           string `json:"kind"`
	Scope          string `json:"scope"`
	Ref            string `json:"ref"`
	Plaintext      string `json:"plaintext"` // 一次性：只用于算指纹，绝不落库/回显
	SourceIntentID int64  `json:"source_intent_id"`
}

func (t *ToolSet) postexCredentialStore() actool.CoreTool {
	return writeTool("postex_credential_store",
		"登记凭据：plaintext 仅在本次调用用于计算 SHA-256 指纹，原文不入库、不回显、不进对话。DB 只留 ref 与指纹。",
		obj(map[string]any{
			"session_id":       idp("会话 id"),
			"kind":             str("plaintext/hash/ticket/key/token"),
			"scope":            str("凭据作用域（主机/域/服务）"),
			"ref":              str("外部引用（如凭据库键名），不写原文"),
			"plaintext":        str("凭据原文（一次性，仅算指纹；可不填而只登记 ref）"),
			"source_intent_id": idp("血缘 intent id"),
		}, "session_id", "kind", "ref"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexCredIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			switch req.Kind {
			case "plaintext", "hash", "ticket", "key", "token":
			default:
				return actool.Errorf("kind 必须是 plaintext/hash/ticket/key/token"), nil
			}
			fp := postexSHA256(req.Plaintext)
			if req.Plaintext == "" {
				fp = postexSHA256(req.Ref) // 无原文时以 ref 派生稳定指纹，明确无原文语义
			}
			c, err := t.postexStore.CreatePostexCredential(t.taskID, postexNullInt(req.SourceIntentID),
				postexNullInt(req.SessionID), req.Kind, req.Scope, req.Ref, fp)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": c.ID, "fingerprint": c.Fingerprint, "kind": c.Kind,
				"plaintext_stored": false, "system": true,
			})
		})
}

// --- 4b. postex_webshell_register ---------------------------------------

type postexWebshellIn struct {
	URL            string `json:"url"`
	Path           string `json:"path"`
	ShellType      string `json:"shell_type"`
	PasswordRef    string `json:"password_ref"`
	State          string `json:"state"`
	Note           string `json:"note"`
	SourceIntentID int64  `json:"source_intent_id"`
}

func (t *ToolSet) postexWebshellRegister() actool.CoreTool {
	return writeTool("postex_webshell_register",
		"登记一个已验证可用的 webshell 命令执行入口（只登记 URL/路径/类型/口令引用与状态，不发包、不存载荷本体、不存真实凭据）。同任务同 URL 幂等。页面「后渗透 → Webshell 管理」可查看并改状态。",
		obj(map[string]any{
			"url":              str("完整访问 URL，含参数模板占位，如 http://host/shell.php?c=（必填）"),
			"path":             str("目标机文件路径（已知时填，如 C:/phpStudy/WWW/shell.php）"),
			"shell_type":       str("eval / system / unknown（eval 型如 <?php eval($_REQUEST[1]);?>，system 型如 @system($_REQUEST['c'])）"),
			"password_ref":     str("口令引用或备注（如 env:RAPIER_TEST_PWD），绝不填真实口令"),
			"state":            str("active / dead / cleaned / unknown，默认 active"),
			"note":             str("备注：如何验证、运行身份、稳定性等"),
			"source_intent_id": idp("血缘 intent id"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexWebshellIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			req.URL = strings.TrimSpace(req.URL)
			if req.URL == "" {
				return actool.Errorf("url 必填"), nil
			}
			st := strings.ToLower(strings.TrimSpace(req.ShellType))
			switch st {
			case "", "eval", "system", "unknown":
			default:
				st = "unknown"
			}
			state := strings.ToLower(strings.TrimSpace(req.State))
			switch state {
			case "", "active", "dead", "cleaned", "unknown":
			default:
				state = "active"
			}
			w, err := t.postexStore.CreatePostexWebshell(t.taskID, postexNullInt(req.SourceIntentID),
				req.URL, req.Path, st, req.PasswordRef, state, req.Note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": w.ID, "url": w.URL, "state": w.State, "deduped": w.ID == 0, "system": true,
			})
		})
}

// --- 5. postex_foothold_register ----------------------------------------

type postexFootholdIn struct {
	SessionID      int64  `json:"session_id"`
	Mechanism      string `json:"mechanism"`
	TargetHost     string `json:"target_host"`
	Location       string `json:"location"`
	ExpiresAt      int64  `json:"expires_at"`
	SourceIntentID int64  `json:"source_intent_id"`
}

func (t *ToolSet) postexFootholdRegister() actool.CoreTool {
	return writeTool("postex_foothold_register",
		"登记持久化立足点与到期时间（不得晚于授权窗口）。平台只记位置与 cleanup_ref，不在目标机写任何东西。",
		obj(map[string]any{
			"session_id":       idp("会话 id"),
			"mechanism":        str("run_key/scheduled_task/service/systemd/cron/launchd/web_shell/iam_backdoor"),
			"target_host":      str("立足点所在主机"),
			"location":         str("位置描述（路径/键名/任务名，不写可执行命令）"),
			"expires_at":       intp("到期 unix 秒"),
			"source_intent_id": idp("血缘 intent id"),
		}, "session_id", "mechanism", "target_host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexFootholdIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if req.ExpiresAt <= 0 {
				return actool.Errorf("持久化立足点必须给出有限到期时间（expires_at > 0）"), nil
			}
			if err := t.postexCheckWindow(req.ExpiresAt); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			f, err := t.postexStore.CreatePostexFoothold(t.taskID, postexNullInt(req.SourceIntentID),
				postexNullInt(req.SessionID), req.Mechanism, req.TargetHost, req.Location, postexNullTime(req.ExpiresAt))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": f.ID, "expires_at": f.ExpiresAt, "cleanup_state": f.CleanupState, "system": true,
			})
		})
}

// postexCheckWindow 校验 expires_at 不晚于授权窗口结束（G3）。
// host 未注入窗口提供器时跳过（存量任务零变化）；注入后用窗口约束。
func (t *ToolSet) postexCheckWindow(expiresAt int64) error {
	if t.postexWindowEnd == nil {
		return nil
	}
	end := t.postexWindowEnd()
	if end > 0 && expiresAt > end {
		return fmt.Errorf("立足点到期时间晚于授权窗口结束（%d），已拒绝登记", end)
	}
	return nil
}

// --- 6. postex_foothold_cleanup -----------------------------------------

type postexFootholdIn2 struct {
	FootholdID int64  `json:"foothold_id"`
	Result     string `json:"result"` // cleaned/failed
}

func (t *ToolSet) postexFootholdCleanup() actool.CoreTool {
	return writeTool("postex_foothold_cleanup",
		"登记立足点清理状态（仅改库，不在目标机执行清理）。窗口关闭或报告阶段仍可用。",
		obj(map[string]any{
			"foothold_id": idp("立足点 id"),
			"result":      str("cleaned / failed"),
		}, "foothold_id", "result"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexFootholdIn2
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			state := strings.ToLower(strings.TrimSpace(req.Result))
			if state != "cleaned" && state != "failed" {
				return actool.Errorf("result 必须是 cleaned 或 failed"), nil
			}
			if err := t.postexStore.SetPostexFootholdCleanup(req.FootholdID, state); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"id": req.FootholdID, "cleanup_state": state, "system": true})
		})
}

// --- 7. postex_loot_record ----------------------------------------------

type postexLootIn struct {
	SessionID       int64  `json:"session_id"`
	Kind            string `json:"kind"`
	Label           string `json:"label"`
	SizeBytes       int64  `json:"size_bytes"`
	SHA256Before    string `json:"sha256_before"`
	SHA256After     string `json:"sha256_after"`
	Channel         string `json:"channel"`
	ReceiptHash     string `json:"receipt_hash"`
	RedactedPreview string `json:"redacted_preview"`
	SourceIntentID  int64  `json:"source_intent_id"`
}

func (t *ToolSet) postexLootRecord() actool.CoreTool {
	return writeTool("postex_loot_record",
		"登记外带回执：前后哈希一致 + receipt_hash 才构成完整证据。只收脱敏预览，原文不入报告。",
		obj(map[string]any{
			"session_id":       idp("会话 id"),
			"kind":             str("file/block/credential_artifact"),
			"label":            str("战利品标签"),
			"size_bytes":       intp("字节数"),
			"sha256_before":    str("外带前 SHA-256"),
			"sha256_after":     str("接收端 SHA-256"),
			"channel":          str("https/doh/dns/icmp/smb"),
			"receipt_hash":     str("接收端回执哈希"),
			"redacted_preview": str("脱敏前 N 行（入报告只能用这个）"),
			"source_intent_id": idp("血缘 intent id"),
		}, "session_id", "kind", "label", "sha256_before", "sha256_after"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexLootIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			switch req.Kind {
			case "file", "block", "credential_artifact":
			default:
				return actool.Errorf("kind 必须是 file/block/credential_artifact"), nil
			}
			l, err := t.postexStore.CreatePostexLoot(t.taskID, postexNullInt(req.SourceIntentID),
				postexNullInt(req.SessionID), req.Kind, req.Label, req.SizeBytes, req.SHA256Before,
				req.SHA256After, req.Channel, req.ReceiptHash, req.RedactedPreview)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			integrity := strings.EqualFold(req.SHA256Before, req.SHA256After) && req.ReceiptHash != ""
			// 同时落一个 exfil_receipt 工件供 finding 绑定升格。
			a, aerr := t.postexStore.CreatePostexArtifact(t.taskID, postexNullInt(req.SessionID), "exfil_receipt",
				req.SHA256Before, req.SHA256After, "", []byte(fmt.Sprintf(`{"loot_id":%d,"channel":%q}`, l.ID, req.Channel)))
			if aerr != nil {
				return actool.Errorf("工件落库失败：" + aerr.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": l.ID, "artifact_id": a.ID, "integrity_ok": integrity, "system": true,
			})
		})
}

// --- 8. postex_status ---------------------------------------------------

func (t *ToolSet) postexStatus() actool.CoreTool {
	return readTool("postex_status",
		"只读汇总当前任务的后渗透态势（会话/立足点/凭据/外带/工件计数）。不执行任何动作。",
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sum, err := t.postexStore.PostexSummaryForTask(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"sessions": sum.Sessions, "footholds": sum.Footholds, "credentials": sum.Credentials,
				"loot": sum.Loot, "artifacts": sum.Artifacts, "pending_cleanup": sum.PendingCleanup, "system": true,
			})
		})
}

// --- 附：通道与对抗标注工具（方案 §9）-----------------------------------

type postexChannelIn struct {
	Profile   string `json:"profile"` // https/doh/dns/icmp/smb
	SessionID int64  `json:"session_id"`
	Jitter    int    `json:"jitter_ms"`
}

func (t *ToolSet) postexChannelOpen() actool.CoreTool {
	return writeTool("postex_channel_open",
		"标注外部 C2 通道的形状参数（profile/jitter），平台只记录不建立连接。回执经 postex_cmd_record 收证。",
		obj(map[string]any{
			"profile":    str("https/doh/dns/icmp/smb"),
			"session_id": idp("会话 id"),
			"jitter_ms":  intp("抖动毫秒"),
		}, "profile", "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexChannelIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			switch req.Profile {
			case "https", "doh", "dns", "icmp", "smb":
			default:
				return actool.Errorf("profile 必须是 https/doh/dns/icmp/smb"), nil
			}
			prov, _ := json.Marshal(map[string]any{"profile": req.Profile, "jitter_ms": req.Jitter, "at": time.Now().Unix()})
			a, err := t.postexStore.CreatePostexArtifact(t.taskID, postexNullInt(req.SessionID), "channel_open", "", "", "", prov)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"artifact_id": a.ID, "profile": req.Profile,
				"shape": postexChannelShape(req.Profile), "system": true,
			})
		})
}

func postexChannelShape(profile string) map[string]any {
	shape := map[string]any{
		"heartbeat":        "external_adapter_only", // 平台不生成心跳
		"fingerprint_note": "加密不等于无指纹：JA3/JA4、头顺序、UA、cookie 都可被检测；平台只收证不生成流量",
	}
	shape["profile"] = profile
	return shape
}

type postexEvasionIn struct {
	SessionID    int64                        `json:"session_id"`
	TechniqueID  string                       `json:"technique_id"`
	BeaconOK     bool                         `json:"beacon_ok"`
	VerdictClean bool                         `json:"verdict_clean"`
	Events       []evasioncore.DetectionEvent `json:"events"` // 检测侧采集事件（Sysmon/ETW/AMSI）
	FindingID    int64                        `json:"finding_id"`
}

func (t *ToolSet) postexEvasionAssert() actool.CoreTool {
	return writeTool("postex_evasion_assert",
		"AV/EDR 对抗双条件判据：载荷真实回连成功 AND 检测日志 verdict=clean 才判生效。只收外部断言结果，不采信 VT 0 检出或模型自述。",
		obj(map[string]any{
			"session_id":    idp("会话 id"),
			"technique_id":  str("ATT&CK 手法 id（如 T1055.012）"),
			"beacon_ok":     map[string]any{"type": "boolean", "description": "载荷是否真实回连成功（外部断言）"},
			"verdict_clean": map[string]any{"type": "boolean", "description": "检测日志 verdict 是否 clean（外部采集）"},
			"events":        map[string]any{"type": "array", "description": "检测事件数组（source/channel/verdict/fields），用于 Sigma 规则离线回放；空数组则只按 verdict_clean 判", "items": map[string]any{"type": "object"}},
			"finding_id":    idp("可选：绑定判据工件到 finding"),
		}, "session_id", "technique_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.postexReady(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req postexEvasionIn
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			verdictClean := "blocked"
			if req.VerdictClean {
				verdictClean = "clean"
			}
			// 检测侧镜像：离线 Sigma 回放 + 双条件判据（仿 wafcore 的纯函数风格）。
			j := evasioncore.Judge(req.BeaconOK, verdictClean, req.Events, nil)
			verdict := "not_effective"
			if j.Effective {
				verdict = "effective"
			}
			matchedIDs := make([]string, 0, len(j.Matched))
			for _, m := range j.Matched {
				matchedIDs = append(matchedIDs, m.ID)
			}
			prov, _ := json.Marshal(map[string]any{
				"technique_id": req.TechniqueID, "beacon_ok": req.BeaconOK,
				"verdict_clean": req.VerdictClean, "verdict": verdict,
				"reason": j.Reason, "blocked_at": j.BlockedAt, "matched_rules": matchedIDs,
				"at": time.Now().Unix(),
			})
			a, err := t.postexStore.CreatePostexArtifact(t.taskID, postexNullInt(req.SessionID), "evasion_verdict", "", "", "", prov)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.FindingID > 0 {
				_ = t.postexStore.BindPostexArtifact(req.FindingID, a.ID, "supporting")
			}
			return jsonResult(map[string]any{
				"artifact_id": a.ID, "verdict": verdict, "effective": j.Effective,
				"reason": j.Reason, "blocked_at": j.BlockedAt, "matched_rules": matchedIDs, "system": true,
			})
		})
}

// PostexTools 返回后渗透工具集（供 WorkerTools 与 catalog 复用）。
func (t *ToolSet) PostexTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.postexSessionRegister(), t.postexSessionClose(), t.postexCmdRecord(),
		t.postexWebshellRegister(),
		t.postexCredentialStore(), t.postexFootholdRegister(), t.postexFootholdCleanup(),
		t.postexLootRecord(), t.postexStatus(),
		t.postexChannelOpen(), t.postexEvasionAssert(),
	}
}
