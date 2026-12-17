// Package backup implements P17-4 一键备份迁移。
//
// 边界：
//   - 不是任务级归档（db/task_archives.go 按单任务快照），而是整库 + 有状态文件
//     的交付级备份，用于升级/清库/换机。
//   - 不自己实现 PG 协议：只封装本机 pg_dump / pg_restore CLI；缺失就明确报错，
//     不静默降级成「只备文件」——那会给出一份看起来成功、实际无法恢复的备份。
//   - 密码绝不进 argv：DSN 解析成 PG* 环境变量，命令行只有非敏感参数。
//   - 文件清单固定白名单 + 数据目录，不做「整台机器打包」。
package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	FormatVersion = "rapier-backup/v1"
	ManifestFile  = "manifest.json"
	ChecksFile    = "checksums.json"
	DumpFile      = "database.dump"
	FilesFile     = "files.tar.zst"

	RootRun   = "run"
	RootData  = "data"
	RootExtra = "extra"
)

// Manifest 是备份包的自描述。所有路径都是相对备份根目录的，不绑定源机器绝对路径
// 之外的信息（源路径只作为 source 字段供人核对）。
type Manifest struct {
	Format    string `json:"format"`
	CreatedAt string `json:"created_at"`
	Version   string `json:"version,omitempty"`
	Source    Source `json:"source"`
	Database  DBPart `json:"database"`
	Files     []Item `json:"files"`
}

type Source struct {
	RunDir     string `json:"run_dir"`
	DataDir    string `json:"data_dir"`
	ExtraDir   string `json:"extra_dir,omitempty"`
	DSNSource  string `json:"dsn_source"`
	DBName     string `json:"db_name"`
	DBHost     string `json:"db_host"`
	DBUser     string `json:"db_user"`
	SchemaHint string `json:"schema_hint,omitempty"`
}

type DBPart struct {
	Skipped bool   `json:"skipped,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// Item 是一条被纳入备份的文件。Root+Path 决定它在包内/恢复时的位置。
// Mode 用十进制记录，便于 JSON 阅读；恢复时按 0600~0777 安全钳制。
type Item struct {
	Root   string `json:"root"`
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

// Checks 是备份包完整性账本。manifest 自引用不可能，故单独一份文件记录三者。
type Checks struct {
	Manifest string `json:"manifest"`
	Database string `json:"database,omitempty"`
	Files    string `json:"files,omitempty"`
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	total, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), total, nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o600)
}

func readJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("解析 %s 失败：%w", filepath.Base(path), err)
	}
	return nil
}

// Verify 逐项核对 checksums 与 manifest：任何一项不符都拒绝恢复。
func Verify(dir string) error {
	var c Checks
	if err := readJSONFile(filepath.Join(dir, ChecksFile), &c); err != nil {
		return err
	}
	var m Manifest
	if err := readJSONFile(filepath.Join(dir, ManifestFile), &m); err != nil {
		return err
	}
	if m.Format != FormatVersion {
		return fmt.Errorf("备份格式 %q 不受支持（期望 %s）", m.Format, FormatVersion)
	}
	checks := []struct {
		name string
		file string
		want string
	}{
		{ManifestFile, ManifestFile, c.Manifest},
	}
	if !m.Database.Skipped {
		checks = append(checks, struct {
			name string
			file string
			want string
		}{DumpFile, DumpFile, c.Database})
	}
	if len(m.Files) > 0 {
		checks = append(checks, struct {
			name string
			file string
			want string
		}{FilesFile, FilesFile, c.Files})
	}
	for _, ch := range checks {
		if ch.want == "" {
			return fmt.Errorf("checksums.json 缺少 %s 的摘要", ch.name)
		}
		got, _, err := sha256File(filepath.Join(dir, ch.file))
		if err != nil {
			return fmt.Errorf("读取 %s 失败：%w", ch.file, err)
		}
		if got != ch.want {
			return fmt.Errorf("%s 摘要不符：账本 %s，实际 %s", ch.file, ch.want, got)
		}
	}
	return nil
}
