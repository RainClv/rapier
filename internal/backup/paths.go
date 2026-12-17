package backup

// 有状态文件白名单：只备份这些，不做整目录递归拷贝。任何新纳入项都要在
// 这里显式登记并说明用途——静默多备一份密钥比少备一份更危险。

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// runKeys 是与二进制同目录的密钥/配置。rapier.env 含 DSN（可能有密码），
// 它是 start-bg 生成的运行态配置，必须随机器迁移一起带走，否则换机后连不上库。
var runKeys = []string{
	"jwt.key",
	"initial_password",
	"rapier_secret.key",
	"rapier.env",
}

// dataRoots 是 dataDir 下需要整体带走的目录。名字固定、层级浅，避免把临时
// 大文件缓存（.delete-staging）打进备份。
var dataRoots = []string{
	"evidence",
	"sessions",
	"tasks",
	"traffic",
	"transcripts",
	"drafts",
	"noa",
	"archives",
	"memory",
}

// extraRoots 是仓库根 data/ 与运行目录 data/ 双目录并存时，需要额外并入的
// 子集。scripts/sync-evidence 已经在两边同步 evidence/blobs，这里只补这一处。
var extraRoots = []string{
	filepath.Join("evidence", "blobs"),
}

// collectFiles 枚举所有要进包的文件。返回 Item 的 Root/Path 用 '/' 分隔，
// 与平台无关；绝对路径只留在 Manifest.Source 供人核对。
func collectFiles(runDir, dataDir, extraDir string) ([]Item, error) {
	var items []Item
	items, err := appendDir(items, RootRun, runDir, runKeys)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Root != items[j].Root {
			return items[i].Root < items[j].Root
		}
		return items[i].Path < items[j].Path
	})
	return items, nil
}

// collectDirs 把 dataDir / extraDir 的目录集合追加进清单。
func collectDirs(items []Item, dataDir, extraDir string) ([]Item, error) {
	var out []Item
	if dataDir != "" {
		var err error
		out, err = appendDirRoots(out, RootData, dataDir, dataRoots)
		if err != nil {
			return nil, err
		}
	}
	if extraDir != "" {
		absData, _ := filepath.Abs(dataDir)
		absExtra, _ := filepath.Abs(extraDir)
		if absData != absExtra {
			var err error
			out, err = appendDirRoots(out, RootExtra, extraDir, extraRoots)
			if err != nil {
				return nil, err
			}
		}
	}
	return append(items, out...), nil
}

func appendDir(items []Item, root, dir string, names []string) ([]Item, error) {
	for _, name := range names {
		p := filepath.Join(dir, name)
		fi, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("检查 %s 失败：%w", p, err)
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("%s 是目录，备份只收文件", p)
		}
		it, err := itemFromFile(root, name, p, fi)
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, nil
}

func appendDirRoots(items []Item, root, dir string, roots []string) ([]Item, error) {
	for _, name := range roots {
		base := filepath.Join(dir, name)
		fi, err := os.Stat(base)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("检查 %s 失败：%w", base, err)
		}
		if !fi.IsDir() {
			it, err := itemFromFile(root, filepath.ToSlash(name), base, fi)
			if err != nil {
				return nil, err
			}
			items = append(items, it)
			continue
		}
		err = filepath.Walk(base, func(p string, info os.FileInfo, werr error) error {
			if werr != nil {
				return werr
			}
			if info.IsDir() {
				if strings.HasPrefix(info.Name(), ".delete-staging") {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(dir, p)
			if err != nil {
				return err
			}
			it, err := itemFromFile(root, filepath.ToSlash(rel), p, info)
			if err != nil {
				return err
			}
			items = append(items, it)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("遍历 %s 失败：%w", base, err)
		}
	}
	return items, nil
}

func itemFromFile(root, rel, abs string, fi os.FileInfo) (Item, error) {
	sum, size, err := sha256File(abs)
	if err != nil {
		return Item{}, fmt.Errorf("计算 %s 摘要失败：%w", abs, err)
	}
	mode := uint32(fi.Mode().Perm())
	if mode == 0 {
		mode = 0o600
	}
	return Item{Root: root, Path: rel, Bytes: size, SHA256: sum, Mode: mode}, nil
}

// safeJoin 校验恢复路径：只允许白名单 root 前缀，拒绝绝对路径与 '..'
// 穿越。这是恢复侧最重要的一道闸——备份包可能来自不信任的机器。
func safeJoin(dest string, it Item) (string, error) {
	if it.Root != RootRun && it.Root != RootData && it.Root != RootExtra {
		return "", fmt.Errorf("未知备份 root %q", it.Root)
	}
	rel := filepath.FromSlash(it.Path)
	if rel == "" || filepath.IsAbs(rel) || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("非法备份路径 %q", it.Path)
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == ".." {
			return "", fmt.Errorf("备份路径含穿越段 %q", it.Path)
		}
	}
	// dest 已由调用方按 it.Root 选定（safeJoinDest），这里只拼相对路径，
	// 不能再加一层 root，否则文件会落到 <run-dir>/run/ 这种错误位置。
	target := filepath.Join(dest, rel)
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if absTarget != absDest && !strings.HasPrefix(absTarget, absDest+string(filepath.Separator)) {
		return "", fmt.Errorf("备份路径逃出目标目录 %q", it.Path)
	}
	return target, nil
}
