package backup

// CLI 挂在主二进制的子命令上（rapier backup / restore / verify）。分流在
// cmd/rapier/main.go 的 flag.Parse 之前，因此不会与服务端 -addr/-data 冲突。

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/RainClv/rapier/pkg/config"
)

// Main 解析子命令并返回进程退出码。
func Main(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	var err error
	switch strings.ToLower(args[0]) {
	case "backup":
		err = runBackupCLI(args[1:])
	case "restore":
		err = runRestoreCLI(args[1:])
	case "verify":
		err = runVerifyCLI(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n", args[0])
		printUsage()
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "失败：%v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Fprint(os.Stderr, `备份迁移（P17-4）：
  rapier backup  --out DIR [--run-dir DIR] [--data-dir DIR] [--extra-dir DIR] [--dsn DSN] [--pg-dump PATH] [--skip-db]
  rapier restore --from DIR --run-dir DIR --data-dir DIR [--extra-dir DIR] [--dsn DSN] [--pg-restore PATH] [--force]
  rapier verify  --from DIR

约定：备份包含 database.dump（pg_dump custom 格式）+ files.tar.zst（密钥/流量 CA/状态数据）
      + manifest.json + checksums.json；恢复前强制逐项校验摘要。密码只走 PGPASSWORD 环境变量。
`)
}

func newFlags(sub string) *flag.FlagSet {
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func runBackupCLI(args []string) error {
	fs := newFlags("backup")
	var o BackupOptions
	fs.StringVar(&o.Out, "out", "", "备份输出目录（必须不存在或为空）")
	fs.StringVar(&o.RunDir, "run-dir", "", "运行目录，默认可执行文件所在目录")
	fs.StringVar(&o.DataDir, "data-dir", "", "运行数据目录，默认 <run-dir>/data")
	fs.StringVar(&o.ExtraDir, "extra-dir", "", "仓库根 data/（与运行目录 data/ 并存时）")
	fs.StringVar(&o.DSN, "dsn", "", "显式 DSN；默认取 RAPIER_PG_DSN 或 config.json")
	fs.StringVar(&o.PGDump, "pg-dump", "", "pg_dump 路径；默认自动探测")
	fs.BoolVar(&o.SkipDB, "skip-db", false, "只备份文件（外部卷快照场景），manifest 会留痕")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if o.RunDir == "" {
		o.RunDir = config.BaseDir()
	}
	m, err := Backup(o)
	if err != nil {
		return err
	}
	fmt.Printf("备份完成：%s\n", o.Out)
	fmt.Printf("  数据库：")
	if m.Database.Skipped {
		fmt.Println("已跳过（--skip-db）")
	} else {
		fmt.Printf("custom dump，%d 字节，SHA256 %s\n", m.Database.Bytes, shortHash(m.Database.SHA256))
	}
	fmt.Printf("  文件：%d 项\n", len(m.Files))
	fmt.Printf("  校验：rapier verify --from %q\n", o.Out)
	return nil
}

func runRestoreCLI(args []string) error {
	fs := newFlags("restore")
	var o RestoreOptions
	fs.StringVar(&o.From, "from", "", "备份目录")
	fs.StringVar(&o.RunDir, "run-dir", "", "目标运行目录（必填）")
	fs.StringVar(&o.DataDir, "data-dir", "", "目标数据目录（必填）")
	fs.StringVar(&o.ExtraDir, "extra-dir", "", "目标仓库根 data/（可选）")
	fs.StringVar(&o.DSN, "dsn", "", "目标 DSN；默认取 RAPIER_PG_DSN 或 config.json")
	fs.StringVar(&o.PGRestore, "pg-restore", "", "pg_restore 路径；默认自动探测")
	fs.BoolVar(&o.Force, "force", false, "允许覆盖非空目录，并让 pg_restore --clean")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := Restore(o)
	if err != nil {
		return err
	}
	if m.Database.Skipped {
		fmt.Printf("恢复完成：%d 项文件（数据库已跳过，请用外部卷快照恢复）\n", len(m.Files))
	} else {
		fmt.Printf("恢复完成：%d 项文件，库 %s\n", len(m.Files), m.Source.DBName)
		fmt.Println("数据库已由 pg_restore 导入；请停服后恢复，再启动以执行幂等 schema 校准。")
	}
	return nil
}

func runVerifyCLI(args []string) error {
	fs := newFlags("verify")
	from := fs.String("from", "", "备份目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*from) == "" {
		return fmt.Errorf("--from 必填")
	}
	if err := Verify(*from); err != nil {
		return err
	}
	var m Manifest
	if err := readJSONFile(*from+string(os.PathSeparator)+ManifestFile, &m); err != nil {
		return err
	}
	fmt.Printf("校验通过：%s，格式 %s，文件 %d 项，数据库%s\n", *from, m.Format, len(m.Files),
		map[bool]string{true: "已跳过", false: "已纳入"}[m.Database.Skipped])
	return nil
}

func shortHash(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
