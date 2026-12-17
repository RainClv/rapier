package agent

// R14 补能力：spill 输出按行窗口回读。
//
// 背景：SDK 的大工具输出会落盘到 cmd-output/，模型只拿到 head + 指针。此前想看
// 后半段只能即兴用 Bash cat，再把整篇塞回上下文——token 双损耗，且路径由模型
// 自己拼，越界读到别的任务文件无人拦。Pojun 0.4.92 的 read_output 把这个动作
// 收敛成工具；这里落地同一形态，但路径夹逼到本任务 cmd-output，不信任入参路径。

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	readoutDefaultLines = 200
	readoutMaxLines     = 2000
	readoutMaxLineBytes = 1 << 20   // 单行超过 1 MiB 截断，避免一条日志吃满上下文
	readoutMaxFileBytes = 128 << 20 // 单文件上限，超出拒绝（正常 spill 远小于此）
)

// resolveSpillPath 只接受"文件名"或"spill 指针"，且最终路径必须落回本任务的
// cmd-output 目录。绝对路径里的目录部分仅用来提取 run 名做优先匹配，绝不直接打开。
func (t *ToolSet) resolveSpillPath(input string) (string, error) {
	base := strings.TrimSpace(t.runEnv.WorkDir)
	if base == "" {
		return "", fmt.Errorf("read_output 未启用：宿主未配置工作目录")
	}
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("path 必填")
	}
	if strings.Contains(input, "..") {
		return "", fmt.Errorf("path 不合法：不允许 .. 路径段")
	}
	root := base
	if t.taskID > 0 {
		root = filepath.Join(base, "tasks", strconv.FormatInt(t.taskID, 10))
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("工作目录解析失败：%v", err)
	}
	// macOS 的 /var 是 /private/var 的软链：root 与候选文件必须走同一套
	// EvalSymlinks 归一化，否则 Rel 会把合法文件误判成"逃逸"。（复用坑）
	if normalized, nerr := filepath.EvalSymlinks(rootAbs); nerr == nil {
		rootAbs = normalized
	}
	name := filepath.Base(filepath.Clean(input))
	if name == "." || name == string(filepath.Separator) || name == "" {
		return "", fmt.Errorf("path 不合法：取不到文件名")
	}
	runName := filepath.Base(filepath.Dir(filepath.Clean(input)))

	candidates := make([]string, 0, 4)
	if strings.HasPrefix(runName, "i") && runName != "." {
		candidates = append(candidates, filepath.Join(rootAbs, runName, "cmd-output", name))
	}
	candidates = append(candidates, filepath.Join(rootAbs, "cmd-output", name))
	globbed, _ := filepath.Glob(filepath.Join(rootAbs, "*", "cmd-output", name))
	candidates = append(candidates, globbed...)

	for _, c := range candidates {
		resolved, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue // 不存在或符号链接断裂 → 试下一个候选
		}
		rel, err := filepath.Rel(rootAbs, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue // 符号链接逃逸到任务目录之外
		}
		return resolved, nil
	}
	return "", fmt.Errorf("找不到 spill 文件 %q（只在本任务 cmd-output 目录内查找）", name)
}

func (t *ToolSet) readOutput() actool.CoreTool {
	return readTool("read_output",
		"按行窗口回读 SDK 大输出 spill 文件：工具返回 head + 指针后，用 path 传指针里的文件名（或完整路径），offset 从第几行起、lines 取多少行。返回 total_lines / has_more / next_offset，翻页不必把整文件搬回上下文。路径被夹逼到本任务 cmd-output 目录，拒绝越界。",
		obj(map[string]any{
			"path":   str("spill 指针里的文件路径或文件名"),
			"offset": intp("起始行（0-based），默认 0"),
			"lines":  intp("返回行数，默认 200，上限 2000"),
		}, "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Path   string `json:"path"`
				Offset int    `json:"offset"`
				Lines  int    `json:"lines"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if req.Offset < 0 {
				return actool.Errorf("offset 不能为负"), nil
			}
			if req.Lines <= 0 {
				req.Lines = readoutDefaultLines
			}
			if req.Lines > readoutMaxLines {
				req.Lines = readoutMaxLines
			}
			path, err := t.resolveSpillPath(req.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			fi, err := os.Stat(path)
			if err != nil {
				return actool.Errorf("读取 spill 文件失败：" + err.Error()), nil
			}
			if fi.Size() > readoutMaxFileBytes {
				return actool.Errorf(fmt.Sprintf("spill 文件 %.1f MiB 超过 %.0f MiB 上限", float64(fi.Size())/(1<<20), float64(readoutMaxFileBytes)/(1<<20))), nil
			}
			f, err := os.Open(path)
			if err != nil {
				return actool.Errorf("打开 spill 文件失败：" + err.Error()), nil
			}
			defer f.Close()

			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 64*1024), readoutMaxLineBytes)
			total := 0
			page := make([]string, 0, req.Lines)
			for sc.Scan() {
				if total >= req.Offset && len(page) < req.Lines {
					line := sc.Text()
					if len(line) > readoutMaxLineBytes/4 { // 超长行只留前 1/4，避免单条吃满上下文
						line = line[:readoutMaxLineBytes/4] + "…[line truncated]"
					}
					page = append(page, line)
				}
				total++
			}
			if err := sc.Err(); err != nil {
				return actool.Errorf("扫描 spill 文件失败：" + err.Error()), nil
			}
			next := req.Offset + len(page)
			return jsonResult(map[string]any{
				"file":        filepath.Base(path),
				"offset":      req.Offset,
				"total_lines": total,
				"lines":       page,
				"has_more":    next < total,
				"next_offset": next,
			})
		})
}
