// Package kb 的 B 轨：外部大库（CVE×CPE / CVE 参考 / OSV）。
//
// 移植自 ARTEX 二开分支 L10 的 kb/big.go + autoload.go，按 RAPIER 口径调整：
//   - 环境变量 RAPIER_KB_BIG_DIR（原 ARTEX_KB_BIG_DIR）；
//   - 去掉建库路径（数据以 .db 分发，建库工具一次性产物，运行期只读）；
//   - 自动发现失败只降级，不影响 A 轨四张 embed 库。
//
// 设计要点：
//   - 数据文件不进二进制（1.1GB），运行时按候选目录只读打开；
//   - 缺文件时所有 Big* API 返回 ErrBigNotReady，不 panic；
//   - 状态机 0=未尝试 / 1=尝试中 / 2=可用 / 3=不可用（并发安全）。
package kb

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// ErrBigNotReady 表示大库文件不存在或尚未打开。
var ErrBigNotReady = errors.New("kb: 大库未就绪（未找到 rapier-big.db）")

const bigDBName = "rapier-big.db"

var (
	bigState    atomic.Int32 // 0=未尝试 1=尝试中 2=可用 3=不可用
	bigStatMu   sync.Mutex
	bigDirFound string
	bigLoadErr  error
	bigStats    BigStats
)

// BigStats 是大库规模信息（由同名 .meta 文件提供）。
type BigStats struct {
	CveCpeRows int    `json:"cve_cpe_rows"`
	CveRefRows int    `json:"cve_ref_rows"`
	UniqueCves int    `json:"unique_cves"`
	OsvRows    int    `json:"osv_rows"`
	CorpusRows int    `json:"corpus_rows"`
	DBBytes    int64  `json:"db_bytes"`
	DBPath     string `json:"db_path"`
	Built      bool   `json:"built"`
}

// BigAvailable 报告目录里是否有可用的大库 .db（只查文件存在且非空）。
func BigAvailable(dir string) bool {
	if dir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(dir, bigDBName))
	return err == nil && st.Size() > 0
}

// CandidateDirs 按优先级返回大库候选目录。
// dataDir 由调用方（server 装配）传入运行时数据目录。
func CandidateDirs(dataDir string) []string {
	var out []string
	if v := os.Getenv("RAPIER_KB_BIG_DIR"); v != "" {
		out = append(out, v)
	}
	if dataDir != "" {
		out = append(out, filepath.Join(dataDir, "kb", "big"))
		out = append(out, filepath.Join(dataDir, "..", "assets", "kb", "big"))
	}
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Join(filepath.Dir(exe), "assets", "kb", "big"))
	}
	if wd, err := os.Getwd(); err == nil {
		out = append(out, filepath.Join(wd, "assets", "kb", "big"))
	}
	return out
}

// FindBig 按候选顺序找第一个可用的大库目录，找不到返回空串。
func FindBig(dataDir string) string {
	for _, d := range CandidateDirs(dataDir) {
		if BigAvailable(d) {
			return d
		}
	}
	return ""
}

// AutoLoadBig 后台探测并只读打开大库（非阻塞，只执行一次）。
// 成功：bigState=2 并 OpenBig；失败：bigState=3，A 轨不受影响。
func AutoLoadBig(dataDir string) {
	if !bigState.CompareAndSwap(0, 1) {
		return
	}
	go func() {
		dir := FindBig(dataDir)
		if dir == "" {
			log.Printf("[kb] 大库未找到（CVE×CPE 310 万 / CVE 参考 136 万 / OSV 172 万不可用）。"+
				"探测过：%v；可用 RAPIER_KB_BIG_DIR 指定目录", CandidateDirs(dataDir))
			bigStatMu.Lock()
			bigLoadErr = ErrBigNotReady
			bigStatMu.Unlock()
			bigState.Store(3)
			return
		}
		if err := OpenBig(dir); err != nil {
			log.Printf("[kb] 大库打开失败：%v", err)
			bigStatMu.Lock()
			bigLoadErr = err
			bigStatMu.Unlock()
			bigState.Store(3)
			return
		}
		st, err := readBigStats(dir)
		if err != nil {
			st = BigStats{DBPath: filepath.Join(dir, bigDBName), Built: true}
		}
		bigStatMu.Lock()
		bigDirFound = dir
		bigStats = st
		bigLoadErr = nil
		bigStatMu.Unlock()
		bigState.Store(2)
		log.Printf("[kb] 大库就绪：%s（cve_cpe=%d / osv=%d）", st.DBPath, st.CveCpeRows, st.OsvRows)
		// 增量情报层：底座同目录的 intel.db，建表失败只降级不影响底座。
		if e := OpenIntel(dir); e != nil {
			log.Printf("[kb] 增量情报层不可用（不影响只读大库）：%v", e)
		} else {
			log.Printf("[kb] 增量情报层就绪：%s", IntelStatsSnapshot().DBPath)
		}
	}()
}

func readBigStats(dir string) (BigStats, error) {
	b, err := os.ReadFile(filepath.Join(dir, "rapier-big.meta"))
	if err != nil {
		return BigStats{}, err
	}
	var s BigStats
	if err := json.Unmarshal(b, &s); err != nil {
		return BigStats{}, err
	}
	if st, e := os.Stat(filepath.Join(dir, bigDBName)); e == nil {
		s.DBBytes = st.Size()
	}
	s.DBPath = filepath.Join(dir, bigDBName)
	s.Built = true
	return s, nil
}

// BigState 返回加载状态：0=未尝试 1=尝试中 2=可用 3=不可用。
func BigState() int { return int(bigState.Load()) }

// BigLoaded 报告大库是否可用。
func BigLoaded() bool { return bigState.Load() == 2 }

// BigStatsSnapshot 返回大库统计快照（不可用时 Built=false）。
func BigStatsSnapshot() BigStats {
	bigStatMu.Lock()
	defer bigStatMu.Unlock()
	return bigStats
}

// BigLoadError 返回加载错误（若有）。
func BigLoadError() error {
	bigStatMu.Lock()
	defer bigStatMu.Unlock()
	return bigLoadErr
}

// BigStatusText 返回一行可读状态，供 /api 或日志使用。
func BigStatusText() string {
	switch bigState.Load() {
	case 0:
		return "大库：未尝试"
	case 1:
		return "大库：加载中"
	case 2:
		s := BigStatsSnapshot()
		return "大库：可用（cve_cpe=" + itoaBig(s.CveCpeRows) +
			" / cve_ref=" + itoaBig(s.CveRefRows) + " / osv=" + itoaBig(s.OsvRows) + "）"
	default:
		return "大库：不可用（可用 RAPIER_KB_BIG_DIR 指定目录）"
	}
}

func itoaBig(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
