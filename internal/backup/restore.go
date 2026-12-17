package backup

// 恢复流程：先验包 → 再解文件 → 最后 pg_restore。
// 顺序选择：文件可先落到临时目录逐项校验后再原子改名，DB 是最后一步；
// 这样「摘要不符 / 路径越界」这类可预防的失败不会先动数据库。

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/klauspost/compress/zstd"
)

type RestoreOptions struct {
	From      string // 备份目录
	RunDir    string // 目标运行目录
	DataDir   string // 目标数据目录
	ExtraDir  string // 可选：目标仓库根 data/
	DSN       string // 目标 DSN，默认走项目配置
	PGRestore string
	Force     bool // 允许覆盖非空目录、允许 pg_restore --clean
	Runner    Runner
}

func Restore(opts RestoreOptions) (Manifest, error) {
	var m Manifest
	if opts.RunDir == "" || opts.DataDir == "" {
		return m, fmt.Errorf("目标 run_dir 与 data_dir 都必须显式给出")
	}
	if err := Verify(opts.From); err != nil {
		return m, fmt.Errorf("备份包校验失败：%w", err)
	}
	if err := readJSONFile(filepath.Join(opts.From, ManifestFile), &m); err != nil {
		return m, err
	}
	if m.Format != FormatVersion {
		return m, fmt.Errorf("不支持的备份格式 %q", m.Format)
	}

	runner := opts.Runner
	if runner == nil {
		runner = realRunner{}
	}
	if err := restoreFiles(opts, m); err != nil {
		return m, err
	}
	if !m.Database.Skipped {
		conn, src, err := resolveDSN(opts.DSN)
		if err != nil {
			return m, err
		}
		if conn.DBName != m.Source.DBName {
			return m, fmt.Errorf("目标库名 %q 与备份库名 %q 不一致；请用 --dsn 指向正确的库", conn.DBName, m.Source.DBName)
		}
		_ = src
		tool, err := findPGTool("pg_restore", opts.PGRestore)
		if err != nil {
			return m, err
		}
		args := restoreArgs(filepath.Join(opts.From, DumpFile), opts.Force)
		args[1] = conn.DBName
		output, err := runner.Run(tool, args, conn.env())
		if err != nil {
			return m, fmt.Errorf("pg_restore 失败：%v：%s", err, describeOutput(output, 400))
		}
	}
	return m, nil
}

func restoreFiles(opts RestoreOptions, m Manifest) error {
	if len(m.Files) == 0 {
		return nil
	}
	if !opts.Force {
		for _, dir := range []string{opts.RunDir, opts.DataDir} {
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
				entries, _ := os.ReadDir(dir)
				if len(entries) > 0 {
					return fmt.Errorf("目标目录 %s 非空；确认覆盖请加 --force", dir)
				}
			}
		}
	}
	f, err := os.Open(filepath.Join(opts.From, FilesFile))
	if err != nil {
		return err
	}
	defer f.Close()
	dec, err := zstd.NewReader(f)
	if err != nil {
		return err
	}
	defer dec.Close()
	tr := tar.NewReader(dec)
	want := map[string]Item{}
	for _, it := range m.Files {
		want[it.Root+"/"+it.Path] = it
	}
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("读取备份包失败：%w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("备份包含非常规条目 %q，拒绝恢复", hdr.Name)
		}
		it, ok := want[hdr.Name]
		if !ok {
			return fmt.Errorf("备份包含清单外文件 %q，拒绝恢复", hdr.Name)
		}
		seen[hdr.Name] = true
		target, err := safeJoinDest(opts, it)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := writeVerified(tr, target, it, opts.Force); err != nil {
			return err
		}
	}
	for name := range want {
		if !seen[name] {
			return fmt.Errorf("备份包缺少清单内文件 %q", name)
		}
	}
	return nil
}

func safeJoinDest(opts RestoreOptions, it Item) (string, error) {
	base := opts.RunDir
	switch it.Root {
	case RootData:
		base = opts.DataDir
	case RootExtra:
		base = opts.ExtraDir
	case RootRun:
	default:
		return "", fmt.Errorf("未知备份 root %q", it.Root)
	}
	if base == "" {
		return "", fmt.Errorf("备份项 %q 需要 --%s-dir", it.Path, it.Root)
	}
	return safeJoin(base, it)
}

// writeVerified 先写临时文件并逐字核对摘要，再改名落位。摘要不符时目标文件
// 保持原样——校验失败不该留下半截覆盖。
func writeVerified(r io.Reader, target string, it Item, force bool) error {
	tmp := target + ".rapier-restore-tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) && force {
			if err := os.Remove(tmp); err != nil {
				return err
			}
			out, err = os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return err
		}
	}
	h := sha256.New()
	mw := io.MultiWriter(out, h)
	_, err = io.Copy(mw, r)
	out.Close()
	if err != nil {
		os.Remove(tmp)
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != it.SHA256 {
		os.Remove(tmp)
		return fmt.Errorf("文件 %q 摘要不符：清单 %s，实际 %s", it.Path, it.SHA256, got)
	}
	mode := os.FileMode(it.Mode) & 0o777
	if mode == 0 {
		mode = 0o600
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if !force {
		if _, err := os.Stat(target); err == nil {
			os.Remove(tmp)
			return fmt.Errorf("目标文件 %s 已存在；确认覆盖请加 --force", target)
		}
	}
	return os.Rename(tmp, target)
}
