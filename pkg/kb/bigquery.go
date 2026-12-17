// Package kb 的 B 轨查询层（SQLite，纯 Go 驱动 modernc.org/sqlite）。
// 移植自 ARTEX 二开分支 L10 的 kb/bigquery.go，逻辑不变。
//
//	kb.OpenBig(dir)            // 只读打开连接池
//	kb.BigByProduct("weblogic")
//	kb.BigOsvByCVE("CVE-2021-44228")
//	kb.CloseBig()
package kb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

var (
	bdb    *sql.DB
	bdbMu  sync.RWMutex
	bdbDir string
)

// CveCpe 是一条 CVE 与 CPE 的关联条目。
type CveCpe struct {
	CVE     string `json:"cve"`
	CPE     string `json:"cpe"`
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
}

// CveRef 是 CVE 的一条参考链接。
type CveRef struct {
	CVE    string `json:"cve"`
	URL    string `json:"url"`
	Source string `json:"source,omitempty"`
	Tags   string `json:"tags,omitempty"`
}

// OsvVuln 是一条 OSV 漏洞记录。
type OsvVuln struct {
	OID       string `json:"oid"`
	Ecosystem string `json:"ecosystem"`
	Summary   string `json:"summary"`
	Details   string `json:"details"`
	Aliases   string `json:"aliases"`
	CVE       string `json:"cve"`
	Severity  string `json:"severity"`
	Package   string `json:"package"`
	HasFix    bool   `json:"has_fix"`
}

// CorpusCVE 是一条 CVE 语料记录（cve_corpus 表，一 CVE 一行）。
type CorpusCVE struct {
	ID           string   `json:"id"`
	Products     []string `json:"products,omitempty"`
	Vendors      []string `json:"vendors,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	AttackVector string   `json:"attack_vector,omitempty"`
	Scope        string   `json:"scope,omitempty"`
	CWE          string   `json:"cwe,omitempty"`
	CVSSVector   string   `json:"cvss_vector,omitempty"`
}

const corpusCols = `id, products, vendors, severity, attack_vector, scope, cwe, cvss_vector`

// OpenBig 只读打开大库（连接池 4）。同一目录重复调用直接返回。
func OpenBig(dir string) error {
	if dir == "" {
		return ErrBigNotReady
	}
	bdbMu.Lock()
	defer bdbMu.Unlock()
	if bdb != nil && bdbDir == dir {
		return nil
	}
	if bdb != nil {
		_ = bdb.Close()
		bdb = nil
	}
	if !BigAvailable(dir) {
		return ErrBigNotReady
	}
	dsn := "file:" + filepath.Join(dir, bigDBName) + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("kb: 打开大库失败: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return fmt.Errorf("kb: 大库不可用: %w", err)
	}
	bdb = db
	bdbDir = dir
	return nil
}

// CloseBig 关闭大库连接。
func CloseBig() {
	bdbMu.Lock()
	defer bdbMu.Unlock()
	if bdb != nil {
		_ = bdb.Close()
		bdb = nil
		bdbDir = ""
	}
}

func bigDB() (*sql.DB, error) {
	bdbMu.RLock()
	defer bdbMu.RUnlock()
	if bdb == nil {
		return nil, ErrBigNotReady
	}
	return bdb, nil
}

// BigByCVE 查某 CVE 影响的全部 CPE 条目（最多 500）。
func BigByCVE(cve string) ([]CveCpe, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT cve, cpe, vendor, product FROM cve_cpe WHERE cve = ? LIMIT 500`, cve)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCveCpe(rows)
}

// BigByProduct 按产品名前缀查受影响 CVE（范围比较走索引，不用 LIKE 全表扫）。
func BigByProduct(product string, limit int) ([]CveCpe, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil, nil
	}
	hi := product + "￿"
	rows, err := db.Query(
		`SELECT cve, cpe, vendor, product FROM cve_cpe WHERE product >= ? AND product < ? LIMIT ?`,
		product, hi, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCveCpe(rows)
}

// BigRefs 查某 CVE 的参考链接（最多 200）。
func BigRefs(cve string) ([]CveRef, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT cve, url, source, tags FROM cve_ref WHERE cve = ? LIMIT 200`, cve)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CveRef
	for rows.Next() {
		var r CveRef
		if err := rows.Scan(&r.CVE, &r.URL, &r.Source, &r.Tags); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// BigOsvByCVE 按 CVE 查 OSV 记录（一个 CVE 可能对应多个生态的包）。
func BigOsvByCVE(cve string) ([]OsvVuln, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT oid,ecosystem,summary,details,aliases,cve,severity,package,has_fix
		FROM osv_vulns WHERE cve = ? LIMIT 50`, cve)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOsv(rows)
}

// BigOsvByPackage 按包名子串查 OSV（如 gogs/django）。
func BigOsvByPackage(pkg string, limit int) ([]OsvVuln, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT oid,ecosystem,summary,details,aliases,cve,severity,package,has_fix
		FROM osv_vulns WHERE package LIKE ? LIMIT ?`, "%"+pkg+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOsv(rows)
}

// BigOsvByEcosystem 按生态查 OSV（go/npm/pypi/maven…）。
func BigOsvByEcosystem(eco string, limit int) ([]OsvVuln, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := db.Query(`SELECT oid,ecosystem,summary,details,aliases,cve,severity,package,has_fix
		FROM osv_vulns WHERE ecosystem = ? LIMIT ?`, eco, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanOsv(rows)
}

func scanOsv(rows *sql.Rows) ([]OsvVuln, error) {
	var out []OsvVuln
	for rows.Next() {
		var v OsvVuln
		var fix int
		if err := rows.Scan(&v.OID, &v.Ecosystem, &v.Summary, &v.Details, &v.Aliases,
			&v.CVE, &v.Severity, &v.Package, &fix); err != nil {
			continue
		}
		v.HasFix = fix != 0
		out = append(out, v)
	}
	return out, rows.Err()
}

// BigCorpusByID 按 CVE 编号精确查语料。
func BigCorpusByID(id string) (*CorpusCVE, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	if id == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT `+corpusCols+` FROM cve_corpus WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanCorpus(rows)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// BigCorpusByProduct 按产品名查语料（products 列存 JSON 数组字符串）。
func BigCorpusByProduct(product string, limit int) ([]CorpusCVE, error) {
	db, err := bigDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil, nil
	}
	rows, err := db.Query(
		`SELECT `+corpusCols+` FROM cve_corpus WHERE products LIKE ? LIMIT ?`,
		"%\""+product+"\"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCorpus(rows)
}

func scanCorpus(rows *sql.Rows) ([]CorpusCVE, error) {
	var out []CorpusCVE
	for rows.Next() {
		var c CorpusCVE
		var prods, vends string
		if err := rows.Scan(&c.ID, &prods, &vends, &c.Severity,
			&c.AttackVector, &c.Scope, &c.CWE, &c.CVSSVector); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(prods), &c.Products)
		_ = json.Unmarshal([]byte(vends), &c.Vendors)
		out = append(out, c)
	}
	return out, rows.Err()
}

// BigCount 读库内行数（先读 meta 表，缺失时实时 count）。
func BigCount() (cveCpe int, cveRef int, err error) {
	db, err := bigDB()
	if err != nil {
		return 0, 0, err
	}
	var v string
	if e := db.QueryRow(`SELECT v FROM meta WHERE k='cve_cpe_rows'`).Scan(&v); e == nil {
		fmt.Sscanf(v, "%d", &cveCpe)
	}
	if e := db.QueryRow(`SELECT v FROM meta WHERE k='cve_ref_rows'`).Scan(&v); e == nil {
		fmt.Sscanf(v, "%d", &cveRef)
	}
	if cveCpe > 0 && cveRef > 0 {
		return cveCpe, cveRef, nil
	}
	if e := db.QueryRow(`SELECT COUNT(*) FROM cve_cpe`).Scan(&cveCpe); e != nil {
		return 0, 0, e
	}
	if e := db.QueryRow(`SELECT COUNT(*) FROM cve_ref`).Scan(&cveRef); e != nil {
		cveRef = 0
	}
	return cveCpe, cveRef, nil
}

func scanCveCpe(rows *sql.Rows) ([]CveCpe, error) {
	var out []CveCpe
	for rows.Next() {
		var r CveCpe
		if err := rows.Scan(&r.CVE, &r.CPE, &r.Vendor, &r.Product); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
