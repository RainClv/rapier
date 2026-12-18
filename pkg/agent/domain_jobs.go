package agent

// P5-1d：后台作业通道（job_start / job_status / job_output / job_stop）。
//
// 背景：RAPIER 的长扫描/爆破要么赌 SDK bash 的墙钟上限（600s）、要么被意图墙钟
// 丢弃后重做——没有一个「跨意图存活的后台作业」通道。Pojun 的 job_* 把长任务落到
// 任务级 jobs 目录，run 结束后进程继续跑，后续任意意图或 planner 都能取结果。
// 本文件落地同一机制：命令在独立 goroutine 里用 shell 跑，输出落盘到
// <taskDir>/jobs/<jobID>/，状态存包级 registry，与 agent run 的生命周期解耦。
//
// 安全边界：
//   - 命令经 /bin/sh -c 执行，子进程 HTTP 走 proxyEnv（同 Bash），自动留痕。
//   - job 生命周期挂在「进程级 registry」而非单个 ToolSet：worker run 结束不回收，
//     后续任何意图都能按 job_id 查询/取输出/停止。
//   - 输出落盘有上限（避免磁盘被日志刷爆），超限截断。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/internal/execsandbox"
	actool "github.com/RainClv/rapier/internal/norma/tool"
	"github.com/RainClv/rapier/pkg/db"
)

// jobOutputMax 单个 job 输出落盘上限（字节），超限截断（保留头部 + 尾部标记）。
const jobOutputMax = 8 << 20 // 8 MiB

// jobRetainAfterDone 是终态作业在注册表里的保留时长。够后续意图回查输出，
// 又不让 jobRegistry 随运行时长无界增长（此前只有 Store、没有 Delete）。
const jobRetainAfterDone = 30 * time.Minute

// jobState 是一条后台作业的运行时状态。
type jobState struct {
	ID       string    `json:"id"`
	TaskID   int64     `json:"task_id"`
	Cmd      string    `json:"cmd"`
	Dir      string    `json:"dir"`    // <taskDir>/jobs/<id>/
	Status   string    `json:"status"` // running / done / error / stopped
	ExitCode int       `json:"exit_code"`
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended,omitempty"`
	// LastLine 用导出字段：终态原因（超时/手动停止/退出错误/重启终止）需随 meta
	// 落盘，重启后 job_status 才能回显原因。此前是小写 lastLine，json 序列化会
	// 丢弃它，重启后状态虽恢复但原因变空。
	LastLine string `json:"last_line,omitempty"`

	mu     sync.Mutex
	cancel context.CancelFunc
}

// jobRegistry 是进程级后台作业注册表（跨 ToolSet / 跨 intent 存活）。
var jobRegistry sync.Map // key: jobID -> *jobState

func newJobID() string {
	return fmt.Sprintf("job_%d", time.Now().UnixNano())
}

// validJobID 约束 job_id 只含 [A-Za-z0-9_-]：job_id 会拼进文件路径做磁盘恢复，
// 含 "../" 或绝对路径时可越出工作目录读取任意 meta.json / stdout.log。
func validJobID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// jobMetaFile 是作业的落盘元数据文件名。与 stdout.log/stderr.log 同目录，
// 让 job_id 在进程重启后仍可从磁盘恢复——此前注册表是纯内存 sync.Map，
// 服务一重启 job_id 全部失效，而 job_status/job_output 高频失败正源于此。
const jobMetaFile = "meta.json"

// persistJobMeta 把作业状态写到 <dir>/meta.json。只序列化导出字段（cancel/mu
// 是小写，json 自动忽略），写入在调用方持 st.mu 或作业刚创建时执行。
// 写失败只记日志、不影响作业本身——元数据是取回便利，不是作业正确性的前提。
func persistJobMeta(st *jobState) {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(st.Dir, jobMetaFile), b, 0o600)
}

// restoreJob 从磁盘恢复一条作业的运行时状态。jobID 全局唯一（job_<纳秒>），
// 但不知道它属于哪个任务，所以在 WorkDir 下按固定布局定位候选目录：
//   - <WorkDir>/jobs/<id>/                 （无 taskID 的作业）
//   - <WorkDir>/tasks/*/jobs/<id>/         （任务内作业）
//
// 命中后回填内存注册表，后续查询直接命中内存， Glob 只付一次。
//
// 重启后仍标记 running 的作业，其原始进程/context 已随旧进程消失（cancel 句柄
// 无法跨进程恢复），因此归一成 stopped 并注明；输出日志仍在磁盘，job_output
// 照常可读。这消除「查到 running 却永远等不到结束」的僵尸状态。
func restoreJob(id, workDir string) *jobState {
	if !validJobID(id) {
		return nil
	}
	if workDir == "" {
		workDir = "."
	}
	var candidates []string
	candidates = append(candidates, filepath.Join(workDir, "jobs", id, jobMetaFile))
	if matches, err := filepath.Glob(filepath.Join(workDir, "tasks", "*", "jobs", id, jobMetaFile)); err == nil {
		candidates = append(candidates, matches...)
	}
	for _, metaPath := range candidates {
		b, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var st jobState
		if err := json.Unmarshal(b, &st); err != nil || st.ID == "" {
			continue
		}
		// 终态作业超过保留期就不再恢复：此前内存注册表会在 jobRetainAfterDone
		// 后 Delete，重启不应把本该过期的作业从磁盘 resurrect 回来。
		// 运行中作业（Ended 为零）没有可信时钟，照常恢复并归一成 stopped。
		if !st.Ended.IsZero() && time.Since(st.Ended) > jobRetainAfterDone {
			continue
		}
		st.Dir = filepath.Dir(metaPath)
		st.mu = sync.Mutex{}
		st.cancel = nil
		if st.Status == "running" {
			st.Status = "stopped"
			st.Ended = time.Now()
			st.LastLine = "服务重启，原作业进程已终止（输出仍可从磁盘读取）"
		}
		jobRegistry.Store(id, &st)
		return &st
	}
	return nil
}

// lookupJob 先查内存注册表，未命中再从磁盘恢复。所有按 job_id 取作业的工具
// 与扫描器共用它，保证「重启后仍能查到历史 job_id」这一口径一致。
func lookupJob(id, workDir string) *jobState {
	if v, ok := jobRegistry.Load(id); ok {
		return v.(*jobState)
	}
	return restoreJob(id, workDir)
}

// jobDir 返回任务的 jobs 根目录：<WorkDir>/tasks/<taskID>/jobs/。
func (t *ToolSet) jobDir() string {
	base := t.runEnv.WorkDir
	if base == "" {
		base = "."
	}
	if t.taskID > 0 {
		return filepath.Join(base, "tasks", fmt.Sprintf("%d", t.taskID), "jobs")
	}
	return filepath.Join(base, "jobs")
}

func (t *ToolSet) jobStart() actool.CoreTool {
	return readTool("job_start",
		"启动一个后台作业（长扫描/爆破/监听等）：命令在独立进程里跑，输出落盘到任务 jobs 目录，不受当前意图的墙钟限制，run 结束后继续运行。返回 job_id，后续用 job_status/job_output/job_stop 管理。适合 nuclei 长扫描、dirsearch 爆破、长时间端口扫描等会超时或需跨意图存活的任务。",
		obj(map[string]any{
			"command": str("要后台执行的 shell 命令"),
			"name":    str("作业名称（可选，便于识别）"),
			"timeout": intp("可选超时秒数，超时自动停止，0=不限"),
		}, "command"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Command string `json:"command"`
				Name    string `json:"name"`
				Timeout int    `json:"timeout"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if strings.TrimSpace(req.Command) == "" {
				return actool.Errorf("command 必填"), nil
			}
			if t.runEnv.WorkDir == "" {
				return actool.Errorf("后台作业仅在 worker 任务内可用（未配置运行环境）"), nil
			}

			// 目录名必须就是返回的 job_id：模型常按 output_dir 直接 Read，
			// 之前这里另生成一次 ID，导致 job_id 与 output_dir 指向不同目录。
			id := newJobID()
			dir := filepath.Join(t.jobDir(), id)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return actool.Errorf("创建作业目录失败：" + err.Error()), nil
			}

			id, err := startJob(id, req.Command, dir, t.taskID, req.Timeout, t.runEnv.Proxy, t.runEnv.CACert)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			return jsonResult(map[string]any{
				"job_id":     id,
				"name":       req.Name,
				"status":     "running",
				"output_dir": filepath.Join("jobs", id),
				"note":       "作业已在后台启动，用 job_status(" + id + ") 查状态、job_output(" + id + ") 取输出",
			})
		})
}

// startJob 启动一个后台作业（公共实现，job_start 与 scan_with_nuclei 共用）。
// 命令在 /bin/sh -c 下跑，输出落盘 dir/stdout.log、dir/stderr.log，状态进 jobRegistry。
// id 由调用方生成，必须与 dir 的末段一致；timeout<=0 表示不限时。返回同一个 id。
func startJob(id, command, dir string, taskID int64, timeoutSec int, proxy, caCert string) (string, error) {
	// 自保护的 shell 侧唯一收口（体检报告 P1-2）：job_start 是独立工具名，server
	// 侧 PreToolUse 钩子过去只判 name=="Bash" 而漏掉它。在这里按命令文本加闸，
	// 覆盖 job_start 与 scan_with_nuclei 两条调用路径，且比钩子枚举工具名更难漏。
	if v := db.CheckShellSelfTarget(command); v.Blocked {
		return "", fmt.Errorf("【自保护】%s", v.Reason)
	}
	// 行为纪律同口径：job_start 自己就是后台通道，再套 nohup/setsid 会变成"后台的
	// 后台"、更难收口；curl -k 则让这次作业的流量绕开记录代理。
	if v := db.CheckShellHygiene(command); v.Blocked {
		return "", fmt.Errorf("【工具纪律】%s", v.Reason)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if timeoutSec > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	}

	taskEnv := proxyEnv(proxy, caCert)
	shell, args := execsandbox.ShellCommand(command, dir, taskEnv)
	cmd := exec.CommandContext(ctx, shell, args...)
	// 容器模式下工作目录已挂到 /work，代理变量通过 -e 注入；宿主环境不进容器，
	// 避免把平台自身的密钥/配置带进被测环境。
	if !execsandbox.Enabled() {
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), taskEnv...)
	}

	outFile, err := os.Create(filepath.Join(dir, "stdout.log"))
	if err != nil {
		cancel()
		return "", fmt.Errorf("创建输出文件失败：%v", err)
	}
	errFile, err := os.Create(filepath.Join(dir, "stderr.log"))
	if err != nil {
		cancel()
		outFile.Close()
		return "", fmt.Errorf("创建错误文件失败：%v", err)
	}

	cmd.Stdout = &cappedWriter{f: outFile, max: jobOutputMax}
	cmd.Stderr = &cappedWriter{f: errFile, max: jobOutputMax}

	st := &jobState{
		ID:      id,
		TaskID:  taskID,
		Cmd:     command,
		Dir:     dir,
		Status:  "running",
		Started: time.Now(),
		cancel:  cancel,
	}
	jobRegistry.Store(id, st)
	persistJobMeta(st) // 落盘初始状态，进程重启后可按 job_id 恢复

	go func() {
		// 释放 ctx 占用的定时器/资源；job_stop 已取消时重复调用无副作用。
		defer cancel()
		runErr := cmd.Run()
		outFile.Close()
		errFile.Close()
		st.mu.Lock()
		st.Ended = time.Now()
		if ctx.Err() == context.DeadlineExceeded {
			st.Status = "error"
			st.ExitCode = -1
			st.LastLine = "作业超时被终止"
		} else if ctx.Err() == context.Canceled {
			st.Status = "stopped"
			st.LastLine = "作业被手动停止"
		} else if runErr != nil {
			st.Status = "error"
			if ee, ok := runErr.(*exec.ExitError); ok {
				st.ExitCode = ee.ExitCode()
			} else {
				st.ExitCode = -1
			}
			st.LastLine = runErr.Error()
		} else {
			st.Status = "done"
			st.ExitCode = 0
		}
		persistJobMeta(st) // 终态也落盘，重启后不再显示僵尸 running
		st.mu.Unlock()
		// 终态作业保留一段时间供后续意图回查 job_status/job_output，之后移出
		// 注册表防内存无界增长。落盘输出不在此清理（归任务级 GC）。
		time.AfterFunc(jobRetainAfterDone, func() { jobRegistry.Delete(id) })
	}()

	return id, nil
}

func (t *ToolSet) jobStatus() actool.CoreTool {
	return readTool("job_status",
		"查询后台作业状态（running/done/error/stopped）与退出码。",
		obj(map[string]any{"job_id": str("作业 ID")}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.JobID == "" {
				return actool.Errorf("job_id 必填"), nil
			}
			st := lookupJob(req.JobID, t.runEnv.WorkDir)
			if st == nil {
				return actool.Errorf(fmt.Sprintf("作业 %q 不存在（已过期或从未创建）", req.JobID)), nil
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			return jsonResult(map[string]any{
				"job_id":    st.ID,
				"status":    st.Status,
				"exit_code": st.ExitCode,
				"started":   st.Started.Format(time.RFC3339),
				"ended": func() string {
					if st.Ended.IsZero() {
						return ""
					}
					return st.Ended.Format(time.RFC3339)
				}(),
				"last_line": st.LastLine,
			})
		})
}

func (t *ToolSet) jobOutput() actool.CoreTool {
	return readTool("job_output",
		"读取后台作业的输出（stdout.log / stderr.log 末尾 N 行）。",
		obj(map[string]any{
			"job_id": str("作业 ID"),
			"lines":  intp("返回末尾行数，默认 100"),
		}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				JobID string `json:"job_id"`
				Lines int    `json:"lines"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.JobID == "" {
				return actool.Errorf("job_id 必填"), nil
			}
			if req.Lines <= 0 {
				req.Lines = 100
			}
			st := lookupJob(req.JobID, t.runEnv.WorkDir)
			if st == nil {
				return actool.Errorf(fmt.Sprintf("作业 %q 不存在", req.JobID)), nil
			}
			stdout, _ := tailFile(filepath.Join(st.Dir, "stdout.log"), req.Lines)
			stderr, _ := tailFile(filepath.Join(st.Dir, "stderr.log"), req.Lines)
			return jsonResult(map[string]any{
				"job_id": st.ID,
				"stdout": stdout,
				"stderr": stderr,
			})
		})
}

func (t *ToolSet) jobStop() actool.CoreTool {
	return readTool("job_stop",
		"停止后台作业（终止其进程）。",
		obj(map[string]any{"job_id": str("作业 ID")}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil || req.JobID == "" {
				return actool.Errorf("job_id 必填"), nil
			}
			st := lookupJob(req.JobID, t.runEnv.WorkDir)
			if st == nil {
				return actool.Errorf(fmt.Sprintf("作业 %q 不存在", req.JobID)), nil
			}
			st.mu.Lock()
			running := st.Status == "running"
			st.mu.Unlock()
			if running {
				if st.cancel != nil {
					st.cancel()
				} else {
					running = false // 从磁盘恢复的作业无 cancel 句柄（原进程已不在）
				}
			}
			return jsonResult(map[string]any{"job_id": req.JobID, "stopped": running})
		})
}

// cappedWriter 限制写入字节数，超限后丢弃（防日志刷爆磁盘）。
type cappedWriter struct {
	f     *os.File
	max   int64
	total int64
	mu    sync.Mutex
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.total >= w.max {
		return len(p), nil // 丢弃但报告已写（避免命令因写失败而中止）
	}
	remain := w.max - w.total
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := w.f.Write(p)
	w.total += int64(n)
	return n, err
}

// tailFile 返回文件末尾 n 行（n<=0 返回全文件）。
func tailFile(path string, n int) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	text := string(data)
	if n <= 0 {
		return text, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n"), nil
}
