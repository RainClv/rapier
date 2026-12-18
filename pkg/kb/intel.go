// Package kb 的增量情报层：叠加在只读大库（rapier-big.db）之上的可写 SQLite。
//
// 为什么独立一层：
//   - 底座是 1.14GB 的只读分发 db，不能改也不该改（升级时整体替换即可）；
//   - "保持最新"靠这层承载新 CVE / 修正条目，查询时按 CVE 合并、增量优先；
//   - 随时可清空重建，不污染底座，回滚就是把 intel.db 删掉重启。
//
// 存储位置：与大库同目录的 intel.db（data/kb/big/intel.db），
// 可用 RAPIER_KB_INTEL_DB 显式指定完整路径覆盖。
package kb

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// IntelItem 是一条增量情报（一条 CVE 的完整记录）。
// 字段刻意对齐 cve_corpus + 常用补充字段，best-effort，可只填一部分。
type IntelItem struct {
	CVE          string   `json:"cve"`
	Summary      string   `json:"summary,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	CVSSVector   string   `json:"cvss_vector,omitempty"`
	CVSSScore    float64  `json:"cvss_score,omitempty"`
	CWE          string   `json:"cwe,omitempty"`
	AttackVector string   `json:"attack_vector,omitempty"`
	Products     []string `json:"products,omitempty"`
	Vendors      []string `json:"vendors,omitempty"`
	References   []string `json:"references,omitempty"`
	Published    string   `json:"published,omitempty"`  // 官方发布日期（原样透传）
	Source       string   `json:"source,omitempty"`     // 来源标识：manual / nvd / osv / ...
	UpdatedAt    string   `json:"updated_at,omitempty"` // 本层写入/更新时间（自动维护）
}

// IntelStats 汇报增量层规模。
type IntelStats struct {
	Enabled  bool   `json:"enabled"`
	DBPath   string `json:"db_path,omitempty"`
	Rows     int    `json:"rows"`
	LastSync string `json:"last_sync,omitempty"`
	Error    string `json:"error,omitempty"`
}

var (
	intelDB   *sql.DB
	intelMu   sync.RWMutex
	intelPath string
	intelErr  error
)

// intelDBPath 解析增量库路径：显式环境变量优先，否则放底座同目录。
func intelDBPath(bigDir string) string {
	if v := os.Getenv("RAPIER_KB_INTEL_DB"); v != "" {
		return v
	}
	if bigDir == "" {
		return ""
	}
	return filepath.Join(bigDir, "intel.db")
}

// OpenIntel 打开（或首次建表）增量库。bigDir 传底座目录，用于默认路径推导。
// 失败只记录到 intelErr，返回 error 但不影响只读底座查询。
func OpenIntel(bigDir string) error {
	intelMu.Lock()
	defer intelMu.Unlock()
	p := intelDBPath(bigDir)
	if p == "" {
		intelErr = errors.New("kb: 增量库路径为空（未指定大库目录）")
		return intelErr
	}
	if intelDB != nil && intelPath == p {
		return nil
	}
	if intelDB != nil {
		_ = intelDB.Close()
		intelDB = nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		intelErr = fmt.Errorf("kb: 建增量库目录失败: %w", err)
		return intelErr
	}
	db, err := sql.Open("sqlite", "file:"+p+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		intelErr = fmt.Errorf("kb: 打开增量库失败: %w", err)
		return intelErr
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		intelErr = fmt.Errorf("kb: 增量库不可用: %w", err)
		return intelErr
	}
	if err := initIntelSchema(db); err != nil {
		_ = db.Close()
		intelErr = fmt.Errorf("kb: 初始化增量库失败: %w", err)
		return intelErr
	}
	intelDB, intelPath, intelErr = db, p, nil
	return nil
}

func initIntelSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS intel_cve (
			cve           TEXT PRIMARY KEY,
			summary       TEXT DEFAULT '',
			severity      TEXT DEFAULT '',
			cvss_vector   TEXT DEFAULT '',
			cvss_score    REAL DEFAULT 0,
			cwe           TEXT DEFAULT '',
			attack_vector TEXT DEFAULT '',
			products      TEXT DEFAULT '[]',
			vendors       TEXT DEFAULT '[]',
			refs          TEXT DEFAULT '[]',
			published     TEXT DEFAULT '',
			source        TEXT DEFAULT 'manual',
			updated_at    TEXT DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_intel_severity ON intel_cve(severity)`,
		`CREATE TABLE IF NOT EXISTS intel_meta (
			k TEXT PRIMARY KEY,
			v TEXT DEFAULT ''
		)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return err
		}
	}
	return nil
}

// CloseIntel 关闭增量库。
func CloseIntel() {
	intelMu.Lock()
	defer intelMu.Unlock()
	if intelDB != nil {
		_ = intelDB.Close()
		intelDB = nil
	}
	intelPath = ""
}

func intelDBHandle() (*sql.DB, error) {
	intelMu.RLock()
	defer intelMu.RUnlock()
	if intelDB == nil {
		if intelErr != nil {
			return nil, intelErr
		}
		return nil, errors.New("kb: 增量库未初始化")
	}
	return intelDB, nil
}

// IntelEnabled 报告增量库是否可用。
func IntelEnabled() bool {
	intelMu.RLock()
	defer intelMu.RUnlock()
	return intelDB != nil
}

// IntelUpsert 新增或更新一条情报。以 CVE 为主键，整行替换（空字段也会覆盖）。
// source 缺省 manual；updated_at 自动填当前时间。
func IntelUpsert(it IntelItem) error {
	db, err := intelDBHandle()
	if err != nil {
		return err
	}
	cve := strings.ToUpper(strings.TrimSpace(it.CVE))
	if cve == "" {
		return errors.New("kb: cve 必填")
	}
	it.CVE = cve
	if it.Source == "" {
		it.Source = "manual"
	}
	it.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	prods, _ := json.Marshal(it.Products)
	vends, _ := json.Marshal(it.Vendors)
	refs, _ := json.Marshal(it.References)
	_, err = db.Exec(`INSERT INTO intel_cve
		(cve,summary,severity,cvss_vector,cvss_score,cwe,attack_vector,products,vendors,refs,published,source,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve) DO UPDATE SET
		summary=excluded.summary, severity=excluded.severity, cvss_vector=excluded.cvss_vector,
		cvss_score=excluded.cvss_score, cwe=excluded.cwe, attack_vector=excluded.attack_vector,
		products=excluded.products, vendors=excluded.vendors, refs=excluded.refs,
		published=excluded.published, source=excluded.source, updated_at=excluded.updated_at`,
		it.CVE, it.Summary, it.Severity, it.CVSSVector, it.CVSSScore, it.CWE, it.AttackVector,
		string(prods), string(vends), string(refs), it.Published, it.Source, it.UpdatedAt)
	return err
}

// IntelUpsertBatch 批量 upsert（单事务，供同步脚本/手动导入使用）。返回成功条数。
func IntelUpsertBatch(items []IntelItem) (int, error) {
	db, err := intelDBHandle()
	if err != nil {
		return 0, err
	}
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO intel_cve
		(cve,summary,severity,cvss_vector,cvss_score,cwe,attack_vector,products,vendors,refs,published,source,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve) DO UPDATE SET
		summary=excluded.summary, severity=excluded.severity, cvss_vector=excluded.cvss_vector,
		cvss_score=excluded.cvss_score, cwe=excluded.cwe, attack_vector=excluded.attack_vector,
		products=excluded.products, vendors=excluded.vendors, refs=excluded.refs,
		published=excluded.published, source=excluded.source, updated_at=excluded.updated_at`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	n := 0
	for _, it := range items {
		cve := strings.ToUpper(strings.TrimSpace(it.CVE))
		if cve == "" {
			continue
		}
		it.CVE, it.UpdatedAt = cve, now
		if it.Source == "" {
			it.Source = "manual"
		}
		prods, _ := json.Marshal(it.Products)
		vends, _ := json.Marshal(it.Vendors)
		refs, _ := json.Marshal(it.References)
		if _, err := stmt.Exec(it.CVE, it.Summary, it.Severity, it.CVSSVector, it.CVSSScore, it.CWE,
			it.AttackVector, string(prods), string(vends), string(refs), it.Published, it.Source, it.UpdatedAt); err != nil {
			continue
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// IntelDelete 删除一条情报。
func IntelDelete(cve string) error {
	db, err := intelDBHandle()
	if err != nil {
		return err
	}
	_, err = db.Exec(`DELETE FROM intel_cve WHERE cve = ?`, strings.ToUpper(strings.TrimSpace(cve)))
	return err
}

// IntelGet 按 CVE 精确取一条（增量层）。
func IntelGet(cve string) (*IntelItem, error) {
	db, err := intelDBHandle()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT cve,summary,severity,cvss_vector,cvss_score,cwe,attack_vector,products,vendors,refs,published,source,updated_at
		FROM intel_cve WHERE cve = ?`, strings.ToUpper(strings.TrimSpace(cve)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanIntel(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// IntelList 列出增量层条目（按 updated_at 倒序），q 为 CVE/摘要/CWE 子串过滤。
func IntelList(q string, limit int) ([]IntelItem, error) {
	db, err := intelDBHandle()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	q = strings.TrimSpace(q)
	var rows *sql.Rows
	if q == "" {
		rows, err = db.Query(`SELECT cve,summary,severity,cvss_vector,cvss_score,cwe,attack_vector,products,vendors,refs,published,source,updated_at
			FROM intel_cve ORDER BY updated_at DESC LIMIT ?`, limit)
	} else {
		like := "%" + q + "%"
		rows, err = db.Query(`SELECT cve,summary,severity,cvss_vector,cvss_score,cwe,attack_vector,products,vendors,refs,published,source,updated_at
			FROM intel_cve WHERE cve LIKE ? OR summary LIKE ? OR cwe LIKE ? ORDER BY updated_at DESC LIMIT ?`,
			like, like, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIntel(rows)
}

// IntelByProduct 在增量层按 product 子串反查 CVE（匹配 products JSON 列）。
// 返回 []CveCpe，形状与 BigByProduct 一致，便于与底座结果合并去重。
// 增量层的 products 常来自 OSV 包名/quoted 产品名，故用 LIKE 子串匹配。
func IntelByProduct(product string, limit int) ([]CveCpe, error) {
	db, err := intelDBHandle()
	if err != nil {
		return nil, err
	}
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := db.Query(`SELECT cve,products,vendors FROM intel_cve
		WHERE lower(products) LIKE ? ORDER BY updated_at DESC LIMIT ?`,
		"%"+product+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CveCpe
	seen := map[string]bool{}
	for rows.Next() {
		var cve, prods, vends string
		if err := rows.Scan(&cve, &prods, &vends); err != nil {
			continue
		}
		var ps, vs []string
		_ = json.Unmarshal([]byte(prods), &ps)
		_ = json.Unmarshal([]byte(vends), &vs)
		p, v := product, ""
		if len(ps) > 0 {
			p = ps[0]
		}
		if len(vs) > 0 {
			v = vs[0]
		}
		key := cve + "|" + p
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, CveCpe{CVE: cve, Product: p, Vendor: v, CPE: "intel:" + p})
	}
	return out, rows.Err()
}

func scanIntel(rows *sql.Rows) ([]IntelItem, error) {
	var out []IntelItem
	for rows.Next() {
		var it IntelItem
		var prods, vends, refs string
		if err := rows.Scan(&it.CVE, &it.Summary, &it.Severity, &it.CVSSVector, &it.CVSSScore, &it.CWE,
			&it.AttackVector, &prods, &vends, &refs, &it.Published, &it.Source, &it.UpdatedAt); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(prods), &it.Products)
		_ = json.Unmarshal([]byte(vends), &it.Vendors)
		_ = json.Unmarshal([]byte(refs), &it.References)
		out = append(out, it)
	}
	return out, rows.Err()
}

// IntelExistingCount 返回 ids 中已存在于增量层的条数（分批查，规避 SQLite 变量上限）。
// 检查更新时用「远端窗口 CVE 数 - 已存在数」得出本地缺多少，不写入。
func IntelExistingCount(ids []string) (int, error) {
	db, err := intelDBHandle()
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	total := 0
	const batch = 900
	for i := 0; i < len(ids); i += batch {
		end := min(i+batch, len(ids))
		chunk := ids[i:end]
		ph := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for j, id := range chunk {
			ph[j], args[j] = "?", strings.ToUpper(strings.TrimSpace(id))
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM intel_cve WHERE cve IN (`+strings.Join(ph, ",")+`)`, args...).Scan(&n); err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// IntelSetMeta / IntelGetMeta 维护增量层元信息（如 last_sync）。
func IntelSetMeta(k, v string) error {
	db, err := intelDBHandle()
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO intel_meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func IntelGetMeta(k string) string {
	db, err := intelDBHandle()
	if err != nil {
		return ""
	}
	var v string
	if err := db.QueryRow(`SELECT v FROM intel_meta WHERE k = ?`, k).Scan(&v); err != nil {
		return ""
	}
	return v
}

// IntelStatsSnapshot 汇报增量层状态。
func IntelStatsSnapshot() IntelStats {
	intelMu.RLock()
	p, e, ok := intelPath, intelErr, intelDB != nil
	intelMu.RUnlock()
	st := IntelStats{Enabled: ok, DBPath: p}
	if e != nil {
		st.Error = e.Error()
	}
	if !ok {
		return st
	}
	db, err := intelDBHandle()
	if err == nil {
		_ = db.QueryRow(`SELECT COUNT(*) FROM intel_cve`).Scan(&st.Rows)
	}
	st.LastSync = IntelGetMeta("last_sync")
	return st
}

// MergeCVEDetail 把增量层的详情合并进底座查询结果。
// 语义：底座负责 CPE 影响面 + refs（事实面），增量层负责摘要/评分/CWE 等详情；
// 增量层有的详情字段覆盖底座 corpus，没有的保留底座；references 追加到底座 refs。
func MergeCVEDetail(cve string, base *CorpusCVE, baseRefs []CveRef) (map[string]any, error) {
	out := map[string]any{"cve": strings.ToUpper(strings.TrimSpace(cve))}
	// 先铺底座 corpus 详情。
	if base != nil {
		out["severity"] = base.Severity
		out["attack_vector"] = base.AttackVector
		out["scope"] = base.Scope
		out["cwe"] = base.CWE
		out["cvss_vector"] = base.CVSSVector
		out["products"] = base.Products
		out["vendors"] = base.Vendors
		out["source_base"] = "corpus"
	}
	// 底座 refs → 字符串数组（保留全部，去重在前端做无用，这里直接给）。
	refURLs := make([]string, 0, len(baseRefs))
	for _, r := range baseRefs {
		refURLs = append(refURLs, r.URL)
	}
	out["refs"] = refURLs

	// 增量层覆盖/补充。
	if IntelEnabled() {
		it, err := IntelGet(cve)
		if err == nil && it != nil {
			if it.Summary != "" {
				out["summary"] = it.Summary
			}
			if it.Severity != "" {
				out["severity"] = it.Severity
			}
			if it.CVSSVector != "" {
				out["cvss_vector"] = it.CVSSVector
			}
			if it.CVSSScore > 0 {
				out["cvss_score"] = it.CVSSScore
			}
			if it.CWE != "" {
				out["cwe"] = it.CWE
			}
			if it.AttackVector != "" {
				out["attack_vector"] = it.AttackVector
			}
			if len(it.Products) > 0 {
				out["products"] = it.Products
			}
			if len(it.Vendors) > 0 {
				out["vendors"] = it.Vendors
			}
			if len(it.References) > 0 {
				seen := map[string]bool{}
				for _, u := range refURLs {
					seen[u] = true
				}
				for _, u := range it.References {
					if !seen[u] {
						refURLs = append(refURLs, u)
						seen[u] = true
					}
				}
				out["refs"] = refURLs
			}
			if it.Published != "" {
				out["published"] = it.Published
			}
			out["source"] = it.Source
			out["updated_at"] = it.UpdatedAt
			out["source_intel"] = true
		}
	}
	return out, nil
}
