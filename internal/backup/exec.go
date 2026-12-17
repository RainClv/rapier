package backup

// pg 工具封装。本机不一定装了 pg_dump/pg_restore，找不到就明确报错；
// 执行器可注入，便于在无 PG 环境下测试命令构造（尤其「密码不进 argv」）。

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type Runner interface {
	Run(name string, args []string, env []string) ([]byte, error)
}

type realRunner struct{}

func (realRunner) Run(name string, args []string, env []string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// findPGTool 依次查显式路径 → 环境变量 → PATH → 常见安装位置。返回绝对路径，
// 便于日志核对用的是哪一个 PG 版本。
func findPGTool(kind, explicit string) (string, error) {
	if v := strings.TrimSpace(explicit); v != "" {
		if _, err := os.Stat(v); err != nil {
			return "", fmt.Errorf("%s 指定的路径不可用：%w", kind, err)
		}
		return v, nil
	}
	envName := map[string]string{"pg_dump": "RAPIER_PG_DUMP", "pg_restore": "RAPIER_PG_RESTORE"}[kind]
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		if _, err := os.Stat(v); err != nil {
			return "", fmt.Errorf("%s=%q 不可用：%w", envName, v, err)
		}
		return v, nil
	}
	if p, err := exec.LookPath(kind); err == nil {
		return p, nil
	}
	var candidates []string
	homes := []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/lib/postgresql"}
	for _, h := range homes[:2] {
		candidates = append(candidates, filepath.Join(h, kind))
	}
	pgRoots, _ := filepath.Glob("/usr/lib/postgresql/*/bin/" + kind)
	candidates = append(candidates, pgRoots...)
	appRoots, _ := filepath.Glob("/Applications/Postgres.app/Contents/Versions/*/bin/" + kind)
	candidates = append(candidates, appRoots...)
	sort.Sort(sort.Reverse(sort.StringSlice(candidates)))
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("未找到 %s：请安装 PostgreSQL 客户端，或用 --pg-%s / %s 指定本机路径",
		kind, strings.TrimPrefix(kind, "pg_"), envName)
}

// dumpArgs 构造 pg_dump 参数。argv 里只有非敏感项，连接信息全在 env。
func dumpArgs(dumpPath string) []string {
	return []string{
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--file=" + dumpPath,
	}
}

// restoreArgs 构造 pg_restore 参数。force=true 才加 --clean：默认不替调用方
// 决定清库，目标非空时让 pg_restore 报错退出（--exit-on-error）。
func restoreArgs(dumpPath string, force bool) []string {
	args := []string{
		"--dbname", "", // 占位，由调用方填实际库名（非敏感）
		"--no-owner",
		"--no-privileges",
		"--exit-on-error",
	}
	if force {
		args = append(args, "--clean", "--if-exists")
	}
	return append(args, dumpPath)
}

// describeOutput 截取工具输出用于错误提示，避免把整个 dump 日志贴给用户。
func describeOutput(b []byte, limit int) string {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}
