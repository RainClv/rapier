package agent

// cleanup_artifacts：受控清理本任务自己的中间产物目录。
//
// 设计目标（对应平台管控诉求）：允许清理测试过程中产生的垃圾，同时在结构上
// 保证「碰不到正式系统里的任何数据」。安全不依赖模型判断、不依赖提示词，也不
// 依赖任何字符串正则，而是靠三条结构约束：
//
//  1. 接口不收路径、不收 ID。模型只能传 scope(task|intent) 和 mode(list|execute)。
//     攻击面里根本没有「路径」这个参数——提示注入也塞不进 /etc 或 ../data。
//  2. 删除根目录由代码拼：filepath.Join(workDir, "tasks", <权威taskID>[, i<intentID>])。
//     taskID/intentID 取自 ToolSet（host 通过 WithRunInfo/SetTaskID 权威注入），
//     模型不参与；workDir 来自运行环境的 DomainRunEnv.WorkDir。
//  3. 双重边界校验 + 逐子项符号链接校验：根目录 lexical 与 realpath 都必须落在
//     workDir 内；每个待删子项 realpath 也必须落在根目录内，符号链接只删链接本身
//     绝不跟随。任一不满足 → 整个操作拒绝，不做部分删除。
//
// 永远不会删除根目录本身，只清空其内容，因此后续写入不会因目录消失而失败。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	cleanupScopeTask   = "task"
	cleanupScopeIntent = "intent"
	cleanupModeList    = "list"
	cleanupModeExecute = "execute"
)

// cleanupEntry 是一个通过校验、可安全删除的子项。
type cleanupEntry struct {
	Name    string `json:"name"`
	Path    string `json:"-"`
	Symlink bool   `json:"symlink"`
	Dir     bool   `json:"dir"`
}

// cleanupRoot 由代码拼出并校验本次允许触及的唯一根目录。
//
// 返回 (absRoot, error)。absRoot 是 lexical 绝对路径；调用方在删除每个子项前
// 还会做 realpath 校验（见 safeCleanupChildren）。任何一步不满足都返回错误，
// 且绝不返回「看起来能用」的路径——失败即整体拒绝。
func cleanupRoot(workDir string, taskID, intentID int64, scope string) (string, error) {
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return "", errors.New("工作目录未配置，无法清理")
	}
	if taskID <= 0 {
		return "", errors.New("任务 ID 无效（0 表示非任务运行），拒绝清理")
	}
	switch scope {
	case cleanupScopeTask:
	case cleanupScopeIntent:
		if intentID <= 0 {
			return "", errors.New("意图 ID 无效，拒绝清理 intent 产物")
		}
	default:
		return "", fmt.Errorf("scope 只能是 task 或 intent，收到 %q", scope)
	}

	base, err := filepath.Abs(workDir)
	if err != nil {
		return "", fmt.Errorf("解析工作目录失败: %w", err)
	}
	base = filepath.Clean(base)
	baseReal, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", fmt.Errorf("工作目录不存在或不可解析: %w", err)
	}

	rel := filepath.Join("tasks", strconv.FormatInt(taskID, 10))
	if scope == cleanupScopeIntent {
		rel = filepath.Join(rel, "i"+strconv.FormatInt(intentID, 10))
	}
	root := filepath.Join(base, rel)

	// 锁1：lexical 越界检查。root 必须是 base 的子路径且不能等于 base。
	if root == base || !strings.HasPrefix(root, base+string(os.PathSeparator)) {
		return "", errors.New("目标目录越出工作区，拒绝清理")
	}

	// 锁2：realpath 越界检查。若 tasks/<taskID> 本身是指向工作区外的符号链接，
	// 这里会被拦下——否则后续删的就是符号链接指向的正式数据。
	rootReal, err := cleanupEvalNearestExisting(root)
	if err != nil {
		return "", fmt.Errorf("目标目录不可解析: %w", err)
	}
	if rootReal != baseReal && !strings.HasPrefix(rootReal, baseReal+string(os.PathSeparator)) {
		return "", errors.New("目标目录经符号链接越出工作区，拒绝清理")
	}
	return root, nil
}

// cleanupEvalNearestExisting 解析路径上「最深的已存在祖先」的符号链接。
// 用于目标目录尚不存在时（list 模式常见）仍能校验其父链是否被软链劫持。
func cleanupEvalNearestExisting(p string) (string, error) {
	cur := filepath.Clean(p)
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return resolved, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		cur = parent
	}
}

// safeCleanupChildren 列出 root 下所有子项，并逐个做 realpath 边界校验。
//
// 关键：用 Lstat 而非 Stat，符号链接不跟随。软链只删除链接本身；若某个真实子项
// 的 realpath 越出 rootReal（例如目录内嵌了指向外部的软链目标），整体拒绝，
// 不做部分删除——这样调用方可以放心「要么全清，要么什么都不动」。
func safeCleanupChildren(root string) ([]cleanupEntry, error) {
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		// 目录不存在 = 没有可清理的东西，返回空列表而非错误。
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取目标目录失败: %w", err)
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("读取目标目录失败: %w", err)
	}
	sep := string(os.PathSeparator)
	out := make([]cleanupEntry, 0, len(ents))
	for _, e := range ents {
		p := filepath.Join(root, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("检查子项 %s 失败: %w", e.Name(), err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			// 软链：只登记，删除时只 os.Remove 链接，绝不跟随到目标。
			out = append(out, cleanupEntry{Name: e.Name(), Path: p, Symlink: true, Dir: false})
			continue
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil, fmt.Errorf("解析子项 %s 失败: %w", e.Name(), err)
		}
		if resolved != rootReal && !strings.HasPrefix(resolved, rootReal+sep) {
			return nil, fmt.Errorf("子项 %s 越出目标目录，拒绝清理", e.Name())
		}
		out = append(out, cleanupEntry{Name: e.Name(), Path: p, Dir: fi.IsDir()})
	}
	return out, nil
}

// cleanupArtifacts 返回受控清理工具。只接受 scope/mode 两个枚举参数，
// 工作目录 + taskID + intentID 全部由 host 注入的 ToolSet 提供，模型无法伪造。
func (t *ToolSet) cleanupArtifacts() actool.CoreTool {
	return writeTool(
		"cleanup_artifacts",
		"清理本任务测试产物目录中的中间垃圾（脚本/payload/响应体/扫描输出等），安全边界由平台保证：只能删除本任务 <workDir>/tasks/<taskID>/ 之内的内容，无法触及目标系统或正式数据，也无法通过路径参数越界。默认 mode=list 只列出将删除的清单；确认无误后用 mode=execute 真正删除。scope=task 清理整个任务目录内容，scope=intent 只清理当前意图目录内容。不接受任何路径参数。",
		obj(map[string]any{
			"scope": str("清理范围：task=本任务目录，intent=当前意图目录。默认 task。"),
			"mode":  str("list=只预览将删除的清单（默认，安全）；execute=实际删除。建议先 list 再 execute。"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Scope string `json:"scope"`
				Mode  string `json:"mode"`
			}
			_ = json.Unmarshal(in, &req)
			scope := strings.TrimSpace(req.Scope)
			if scope == "" {
				scope = cleanupScopeTask
			}
			mode := strings.TrimSpace(req.Mode)
			if mode == "" {
				mode = cleanupModeList
			}
			if mode != cleanupModeList && mode != cleanupModeExecute {
				return actool.Errorf("mode 只能是 list 或 execute，收到 " + mode), nil
			}

			root, err := cleanupRoot(t.runEnv.WorkDir, t.taskID, t.currentIntentID, scope)
			if err != nil {
				return actool.Errorf("清理被拒绝：" + err.Error()), nil
			}
			entries, err := safeCleanupChildren(root)
			if err != nil {
				return actool.Errorf("清理被拒绝：" + err.Error()), nil
			}

			if mode == cleanupModeList {
				return jsonResult(map[string]any{
					"mode":    cleanupModeList,
					"scope":   scope,
					"root":    root,
					"preview": true,
					"count":   len(entries),
					"entries": describeCleanupEntries(entries),
					"hint":    "以上为将删除的清单，未执行删除。确认后用 mode=execute 真正清理。",
				})
			}

			deleted, err := executeCleanup(entries)
			if err != nil {
				return actool.Errorf("清理失败：" + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"mode":     cleanupModeExecute,
				"scope":    scope,
				"root":     root,
				"deleted":  deleted,
				"count":    len(deleted),
				"hint":     "仅删除了本任务产物目录内的内容；根目录保留。",
			})
		},
	)
}

func describeCleanupEntries(entries []cleanupEntry) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		kind := "file"
		if e.Dir {
			kind = "dir"
		}
		if e.Symlink {
			kind = "symlink"
		}
		out = append(out, map[string]any{"name": e.Name, "kind": kind})
	}
	return out
}

// executeCleanup 删除通过校验的子项。软链用 os.Remove（只删链接），其余用
// os.RemoveAll。删除前再校验一次 realpath，防止 list 与 execute 之间目录被改动。
func executeCleanup(entries []cleanupEntry) ([]string, error) {
	deleted := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.Symlink {
			resolved, err := filepath.EvalSymlinks(e.Path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return deleted, fmt.Errorf("复查子项 %s 失败: %w", e.Name, err)
			}
			rootReal, err := filepath.EvalSymlinks(filepath.Dir(e.Path))
			if err != nil {
				return deleted, fmt.Errorf("复查根目录失败: %w", err)
			}
			if resolved != rootReal && !strings.HasPrefix(resolved, rootReal+string(os.PathSeparator)) {
				return deleted, fmt.Errorf("子项 %s 在删除前发生越界变化，中止清理", e.Name)
			}
			if err := os.RemoveAll(e.Path); err != nil {
				return deleted, fmt.Errorf("删除 %s 失败: %w", e.Name, err)
			}
		} else if err := os.Remove(e.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, fmt.Errorf("删除符号链接 %s 失败: %w", e.Name, err)
		}
		deleted = append(deleted, e.Name)
	}
	return deleted, nil
}
