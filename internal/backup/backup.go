package backup

// 备份流程：解析 DSN → 枚举白名单文件 → 打包 → pg_dump → 写 manifest/checksums。
// 任何一步失败都留下半成品目录并明确报错，不伪装成成功。

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"
)

type BackupOptions struct {
	Out      string // 输出目录，必须不存在或为空
	RunDir   string // 二进制所在运行目录（密钥在这里）
	DataDir  string // 运行数据目录
	ExtraDir string // 可选：仓库根 data/（与运行目录 data/ 并存时）
	DSN      string // 可选：显式 DSN，默认走项目配置
	PGDump   string // 可选：pg_dump 路径
	SkipDB   bool   // 只备文件（外部卷快照场景），需在 manifest 留痕
	Version  string // RAPIER 构建版本，可选
	Runner   Runner // 可选：注入执行器，默认真实进程
}

func Backup(opts BackupOptions) (Manifest, error) {
	var m Manifest
	out, err := filepath.Abs(opts.Out)
	if err != nil {
		return m, err
	}
	if opts.RunDir == "" {
		return m, fmt.Errorf("run_dir 不能为空")
	}
	if opts.DataDir == "" {
		opts.DataDir = filepath.Join(opts.RunDir, "data")
	}
	if err := ensureEmptyDir(out); err != nil {
		return m, err
	}
	runner := opts.Runner
	if runner == nil {
		runner = realRunner{}
	}

	var conn pgConn
	var src Source
	if !opts.SkipDB {
		conn, src, err = resolveDSN(opts.DSN)
		if err != nil {
			return m, err
		}
		src.RunDir = opts.RunDir
		src.DataDir = opts.DataDir
		src.ExtraDir = opts.ExtraDir
	} else {
		src = Source{RunDir: opts.RunDir, DataDir: opts.DataDir, ExtraDir: opts.ExtraDir, DSNSource: "跳过数据库备份"}
	}
	m = Manifest{
		Format:    FormatVersion,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Version:   opts.Version,
		Source:    src,
		Database:  DBPart{Skipped: opts.SkipDB},
	}
	m.Files, err = collectFiles(opts.RunDir, opts.DataDir, opts.ExtraDir)
	if err != nil {
		return m, err
	}
	m.Files, err = collectDirs(m.Files, opts.DataDir, opts.ExtraDir)
	if err != nil {
		return m, err
	}

	checks := Checks{}
	if len(m.Files) > 0 {
		arch := filepath.Join(out, FilesFile)
		if err := writeFilesArchive(arch, opts.RunDir, opts.DataDir, opts.ExtraDir, m.Files); err != nil {
			return m, err
		}
		sum, _, err := sha256File(arch)
		if err != nil {
			return m, err
		}
		checks.Files = sum
	}
	if !opts.SkipDB {
		tool, err := findPGTool("pg_dump", opts.PGDump)
		if err != nil {
			return m, err
		}
		dumpPath := filepath.Join(out, DumpFile)
		args := dumpArgs(dumpPath)
		output, err := runner.Run(tool, args, conn.env())
		if err != nil {
			return m, fmt.Errorf("pg_dump 失败：%v：%s", err, describeOutput(output, 400))
		}
		sum, size, err := sha256File(dumpPath)
		if err != nil {
			return m, err
		}
		m.Database.SHA256 = sum
		m.Database.Bytes = size
		checks.Database = sum
	}
	if err := writeJSONFile(filepath.Join(out, ManifestFile), &m); err != nil {
		return m, err
	}
	sum, _, err := sha256File(filepath.Join(out, ManifestFile))
	if err != nil {
		return m, err
	}
	checks.Manifest = sum
	if err := writeJSONFile(filepath.Join(out, ChecksFile), &checks); err != nil {
		return m, err
	}
	return m, nil
}

func ensureEmptyDir(dir string) error {
	fi, err := os.Stat(dir)
	if err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("输出路径 %s 不是目录", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return fmt.Errorf("输出目录 %s 非空，拒绝覆盖；请换一个空目录", dir)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

// rootBase 由 item 的 root 找到源文件所在的根目录。
func rootBase(root, runDir, dataDir, extraDir string) (string, error) {
	switch root {
	case RootRun:
		return runDir, nil
	case RootData:
		return dataDir, nil
	case RootExtra:
		return extraDir, nil
	default:
		return "", fmt.Errorf("未知 root %q", root)
	}
}

func writeFilesArchive(path, runDir, dataDir, extraDir string, items []Item) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc, err := zstd.NewWriter(f)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(enc)
	for _, it := range items {
		base, err := rootBase(it.Root, runDir, dataDir, extraDir)
		if err != nil {
			return err
		}
		src := filepath.Join(base, filepath.FromSlash(it.Path))
		in, err := os.Open(src)
		if err != nil {
			return fmt.Errorf("打开 %s 失败：%w", src, err)
		}
		hdr := &tar.Header{
			Name:     it.Root + "/" + it.Path,
			Mode:     int64(it.Mode),
			Size:     it.Bytes,
			Typeflag: tar.TypeReg,
			ModTime:  time.Now(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			in.Close()
			return err
		}
		_, err = io.Copy(tw, in)
		in.Close()
		if err != nil {
			return fmt.Errorf("打包 %s 失败：%w", src, err)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return enc.Close()
}
