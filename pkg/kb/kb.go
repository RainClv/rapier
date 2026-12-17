// Package kb 是 RAPIER 的内置离线知识库（来源：ARTEX 二开分支 l4-speedup 的 L10 层，经蒸馏）。
//
// 蒸馏取什么、舍什么：
//
//	保留（A 轨）：四张小库，启动即可检索，不需要任何外部数据目录。
//	  weapons.jsonl   40,803 条  武器库（code/name/type/product/path/pre/tags/cve）
//	  payloads.jsonl   6,693 条  Payload 弹药（id/src/path/section/cat/body）
//	  nuclei.jsonl    11,096 条  Nuclei 模板索引（id/name/tags/sev/desc/path/author）
//	  msf.jsonl        5,057 条  Metasploit 模块（path/kind/name/cve/platform/rank/desc）
//
//	舍弃（B 轨）：原项目的 CVE×CPE 309 万 / CVE 参考 136 万 / OSV 172 万的 1.06GB
//	  外部 SQLite。数据本来就不在源码包里（单独分发、且源端已不能续传），把它连同
//	  bigquery/autoload/kb_osv 一起搬过来，只会得到一段永远查不到数据的死代码。
//	  同理舍弃 pgheap/（离线解析 PG 堆文件，只为把数据导出成本包的 JSONL，导出已完成）
//	  与 cmd/pg*/（一次性诊断程序）。
//
// 与原实现的差异：数据以 gzip 落盘并 embed（33MB → 6.1MB），Load 时解压。
// 二进制因此只多 6MB 而不是 33MB，代价是首次调用多一次解压（一次性，约数百毫秒）。
//
// 检索模型：全量内存索引，首次 Load 时一次建好。
//   - weapons 建倒排索引 token -> 记录下标，按命中 token 数排序；另建 type/CVE 直查表；
//   - nuclei/msf 建 tag/kind 倒排，payload/nuclei/msf 另存预小写化整行 blob；
//   - 所有「精确字段查」（type/cve/tag/kind）走 O(k) 倒排，不再每轮扫全表；
//   - 查询侧别名表与 skill_search 同构：中文问法（云/域/内网/免杀…）扩成库里真实用词，
//     技能文件与 JSONL 数据零改动。
package kb

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

//go:embed data/weapons.jsonl.gz
var weaponsGZ []byte

//go:embed data/payloads.jsonl.gz
var payloadsGZ []byte

//go:embed data/nuclei.jsonl.gz
var nucleiGZ []byte

//go:embed data/msf.jsonl.gz
var msfGZ []byte

//go:embed data/vuln.jsonl.gz
var vulnGZ []byte

// 各库条数：与 data/*.jsonl 逐行对齐的常量，供「不触发加载」的提示词/接口直接引用。
// kb_test.go 用实际加载结果校验这几个数，数据换了忘改会直接让测试红。
const (
	CountWeapons  = 40803
	CountPayloads = 6693
	CountNuclei   = 11096
	CountMSF      = 5057
	CountVulns    = 107
)

// Weapon 是一条武器库记录。
//
// 刻意不带源数据的 verified/hits/misses/reuse 四列：它们来自 PG 堆文件解析，
// 实测 4 万条里只有 verified=0/1 两类可信，其余是错列的随机整数（-1920472667、
// 808591407 这类）。按它排序等于按噪声排序，故整列丢弃，排序只按命中 token 数与 Code。
type Weapon struct {
	Code    string `json:"code"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Product string `json:"product"`
	Path    string `json:"path"`
	Pre     string `json:"pre"`
	Tags    string `json:"tags"`
	CVE     string `json:"cve"`
}

// Payload 是一条 payload 弹药记录。
type Payload struct {
	ID      string `json:"id"`
	Src     string `json:"src"`
	Path    string `json:"path"`
	Section string `json:"section"`
	Cat     string `json:"cat"`
	Body    string `json:"body"`
}

// Nuclei 是一条 nuclei 模板索引。
type Nuclei struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tags   string `json:"tags"`
	Sev    string `json:"sev"`
	Desc   string `json:"desc"`
	Path   string `json:"path"`
	Author string `json:"author"`
}

// MSF 是一条 Metasploit 模块记录。
type MSF struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	CVE      string `json:"cve"`
	Platform string `json:"platform"`
	Rank     string `json:"rank"`
	Desc     string `json:"desc"`
}

// Vuln 是一条从 skills/*/SKILL.md 机械提取的半结构化漏洞索引。
//
// 只存可机械判定的字段：原理/推理/决策树属叙述内容，不强行结构化——
// 需要时按 Skill 字段调用 Skill(name) 加载正文。cve 来自正文正则（覆盖率低），
// 故带 CVESource 标注来源，调用方不得当作权威 CVE 关联。
type Vuln struct {
	Skill          string   `json:"skill"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Category       string   `json:"category"`
	Layer          string   `json:"layer"`
	Tags           []string `json:"tags"`
	VulnType       string   `json:"vuln_type"`
	CVE            []string `json:"cve"`
	CVESource      string   `json:"cve_source"`
	SectionTags    []string `json:"section_tags"`
	PayloadBlocks  int      `json:"payload_blocks"`
	TableRows      int      `json:"table_rows"`
	ChecklistItems int      `json:"checklist_items"`
	SourcePath     string   `json:"source_path"`
}

// Counts 是库的规模统计。
type Counts struct {
	Weapons  int `json:"weapons"`
	Payloads int `json:"payloads"`
	Nuclei   int `json:"nuclei"`
	MSF      int `json:"msf"`
	Vulns    int `json:"vulns"`
}

// TypeCount 是一种武器类型及其条数（Types 的稳定输出单元）。
type TypeCount struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}

var (
	once sync.Once

	weapons  []Weapon
	payloads []Payload
	nucleis  []Nuclei
	msfMods  []MSF
	vulns    []Vuln

	wInv        map[string][]int32 // token -> weapons 下标
	wType       map[string][]int32 // type -> weapons 下标
	wCVE        map[string][]int32 // 大写 CVE -> weapons 下标
	weaponTypes []TypeCount        // 预计算的类型分布（只读）
	nucTags     map[string][]int32 // tag -> nuclei 下标
	msfKind     map[string][]int32 // kind -> msf 下标
	vInv        map[string][]int32 // token -> vulns 下标
	vCat        map[string][]int32 // category -> vulns 下标
	vCVE        map[string][]int32 // 大写 CVE -> vulns 下标
	vulnBlob    []string           // 预小写化整行 blob

	// 预小写化 blob：把逐字段 strings.ToLower 从「每次查询 × 每条记录」挪到 Load 一次。
	// \x00 作字段分隔，避免跨字段拼出假匹配（正常查询不会含 \x00）。
	nucBlob []string
	payBlob []string
	msfBlob []string

	loaded bool
)

// blobSep 是预小写化 blob 的字段分隔符。
const blobSep = "\x00"

// Load 懒加载并建索引。多次调用只执行一次。
func Load() {
	once.Do(func() {
		weapons = decodeJSONL[Weapon](weaponsGZ)
		payloads = decodeJSONL[Payload](payloadsGZ)
		nucleis = decodeJSONL[Nuclei](nucleiGZ)
		msfMods = decodeJSONL[MSF](msfGZ)
		vulns = decodeJSONL[Vuln](vulnGZ)

		wInv = make(map[string][]int32, len(weapons)*4)
		wType = make(map[string][]int32, 32)
		wCVE = make(map[string][]int32, 4096)
		typeCounts := make(map[string]int, 32)
		for i := range weapons {
			w := &weapons[i]
			bag := w.Code + " " + w.Name + " " + w.Type + " " + w.Product + " " + w.Tags + " " + w.CVE
			seen := make(map[string]struct{}, 16)
			for _, t := range tokenize(bag) {
				if _, dup := seen[t]; dup {
					continue
				}
				seen[t] = struct{}{}
				wInv[t] = append(wInv[t], int32(i))
			}
			if w.Type != "" {
				wType[w.Type] = append(wType[w.Type], int32(i))
				// 源数据 type 基本是小写；补一个小写别名兜住偶发大小写漂移。
				if lk := strings.ToLower(w.Type); lk != w.Type {
					wType[lk] = append(wType[lk], int32(i))
				}
				typeCounts[w.Type]++
			}
			if cve := strings.ToUpper(strings.TrimSpace(w.CVE)); cve != "" {
				wCVE[cve] = append(wCVE[cve], int32(i))
			}
		}
		weaponTypes = make([]TypeCount, 0, len(typeCounts))
		for k, v := range typeCounts {
			weaponTypes = append(weaponTypes, TypeCount{Type: k, Count: v})
		}
		sort.Slice(weaponTypes, func(i, j int) bool {
			if weaponTypes[i].Count != weaponTypes[j].Count {
				return weaponTypes[i].Count > weaponTypes[j].Count
			}
			return weaponTypes[i].Type < weaponTypes[j].Type
		})

		nucTags = make(map[string][]int32, 512)
		nucBlob = make([]string, len(nucleis))
		for i := range nucleis {
			n := &nucleis[i]
			nucBlob[i] = strings.ToLower(n.Name + blobSep + n.Tags + blobSep + n.Desc + blobSep + n.Path)
			for _, t := range strings.Split(n.Tags, ",") {
				if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
					nucTags[t] = append(nucTags[t], int32(i))
				}
			}
		}

		payBlob = make([]string, len(payloads))
		for i := range payloads {
			p := &payloads[i]
			payBlob[i] = strings.ToLower(p.Path + blobSep + p.Section + blobSep + p.Cat + blobSep + p.Src)
		}

		msfKind = make(map[string][]int32, 16)
		msfBlob = make([]string, len(msfMods))
		for i := range msfMods {
			m := &msfMods[i]
			msfBlob[i] = strings.ToLower(m.Name + blobSep + m.Path + blobSep + m.Desc)
			if k := strings.ToLower(strings.TrimSpace(m.Kind)); k != "" {
				msfKind[k] = append(msfKind[k], int32(i))
			}
		}
		// 源数据的 kind 是复数列（exploits/payloads/encoders/nops），而模型习惯写单数。
		// 建完索引再补单数别名，避免别名指向的切片头在后续 append 时失效。
		for k, idxs := range msfKind {
			if s := strings.TrimSuffix(k, "s"); s != k {
				if _, exists := msfKind[s]; !exists {
					msfKind[s] = idxs
				}
			}
		}

		vInv = make(map[string][]int32, len(vulns)*8)
		vCat = make(map[string][]int32, 32)
		vCVE = make(map[string][]int32, 64)
		vulnBlob = make([]string, len(vulns))
		for i := range vulns {
			v := &vulns[i]
			bag := v.Skill + " " + v.Name + " " + v.Description + " " + v.Category + " " +
				v.VulnType + " " + strings.Join(v.Tags, " ") + " " + strings.Join(v.SectionTags, " ") +
				" " + strings.Join(v.CVE, " ")
			vulnBlob[i] = strings.ToLower(bag)
			seen := make(map[string]struct{}, 32)
			for _, t := range tokenize(bag) {
				if _, dup := seen[t]; dup {
					continue
				}
				seen[t] = struct{}{}
				vInv[t] = append(vInv[t], int32(i))
			}
			if c := strings.ToLower(strings.TrimSpace(v.Category)); c != "" {
				vCat[c] = append(vCat[c], int32(i))
			}
			for _, cve := range v.CVE {
				if cve = strings.ToUpper(strings.TrimSpace(cve)); cve != "" {
					vCVE[cve] = append(vCVE[cve], int32(i))
				}
			}
		}
		loaded = true
	})
}

// IsLoaded 报告索引是否已建好（供 /api/kb 区分「未使用过」与「已加载」）。
func IsLoaded() bool { return loaded }

// gunzip 解压 embed 的 gzip 数据。
func gunzip(raw []byte) []byte {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil
	}
	return out
}

// decodeJSONL 逐行解 JSON，坏行跳过（宁可少一条也不要整库加载失败）。
func decodeJSONL[T any](raw []byte) []T {
	plain := gunzip(raw)
	if len(plain) == 0 {
		return nil
	}
	var out []T
	sc := bufio.NewScanner(bytes.NewReader(plain))
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var v T
		if err := json.Unmarshal(line, &v); err != nil {
			continue
		}
		out = append(out, v)
	}
	return out
}

// tokenize 把一段文本切成检索 token：按空白与常见分隔符切，只留长度 >= 2 的。
func tokenize(s string) []string {
	f := func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ',', ';', '/', '\\', '-', '_', '.',
			'(', ')', '[', ']', '{', '}', ':', '|', '"', '\'', '=', '&', '?', '#', '@', '+', '*':
			return true
		}
		return false
	}
	var out []string
	for _, t := range strings.FieldsFunc(s, f) {
		t = strings.ToLower(strings.TrimSpace(t))
		runes := []rune(t)
		// ASCII 单字母是噪声（a/i）；CJK 单字是合法问法（云/域/库），与 skill 检索同口径。
		if len(runes) >= 2 || (len(runes) == 1 && runes[0] > 0x2E80) {
			out = append(out, t)
		}
	}
	return out
}

// queryAliases 是**查询侧**的中文/口语 → 库内用词映射。
//
// 与 internal/norma/skill 的 queryAliases 同一条纪律：只改查询，不改 JSONL；
// 每加一条都要在四张库里找到真实命中（kb_test.go 的 TestQueryAliasesHitData 守）。
// 实测基线："云"/"域"/"内网"/"免杀"/"供应链" 四库召回均为 0。
var queryAliases = map[string][]string{
	"云":    {"cloud", "aws", "azure", "gcp", "iam", "metadata"},
	"域":    {"domain", "active-directory", "kerberos", "ntlm", "ldap"},
	"内网":   {"lateral", "pivot", "smb", "netbios"},
	"免杀":   {"evasion", "amsi", "shellcode"},
	"供应链":  {"supply", "chain", "dependency", "npm", "maven"},
	"提权":   {"privesc", "privilege", "escalation", "root"},
	"反序列化": {"deserialization", "unserialize", "java", "php"},
	"注入":   {"injection", "sqli", "cmdi", "ssti"},
	"上传":   {"upload"},
	"越权":   {"idor", "authbypass", "unauthorized", "bola"},
	"信息泄露": {"info", "leak", "exposure", "disclosure"},
	"工控":   {"ics", "scada", "modbus", "plc"},
	"无线":   {"wifi", "wireless", "bluetooth"},
	"逆向":   {"reverse", "deobfuscation", "decompile"},
	"内存马":  {"memshell", "webshell"},
	"中间件":  {"tomcat", "weblogic", "jenkins", "nginx", "apache"},
	"钓鱼":   {"phishing", "spear"},
	"泛微":   {"weaver", "ecology"},
	"用友":   {"yonyou", "nc"},
	"通达":   {"tongda"},
	"致远":   {"seeyon"},
}

// weaponQueryTokens 给武器检索用：**只对库里没有直接命中的 token 做别名回退**，
// 且只保留索引里真实存在的别名词。
//
// 为什么不无条件扩张：原词命中时别名会稀释排序。实测 "用友" 原本 5 条精准命中，
// 无条件带上别名 "nc" 后与无关条目同分，精准条目反而掉出前 10。
func weaponQueryTokens(toks []string) []string {
	seen := make(map[string]bool, len(toks)*2)
	out := make([]string, 0, len(toks)*2)
	add := func(t string) {
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	for _, t := range toks {
		add(t)
		if len(wInv[t]) > 0 {
			continue
		}
		for _, a := range queryAliases[t] {
			if len(wInv[a]) > 0 {
				add(a)
			}
		}
	}
	return out
}

// QueryExpansion 返回武器检索实际使用的 token（含按需别名回退），供工具层回显诊断。
func QueryExpansion(query string) []string {
	Load()
	return weaponQueryTokens(tokenize(query))
}

// searchWithAliasFallback 给子串检索用：直接查询有结果就不动语义；
// 只有空结果时才按别名逐个重试，避免中文问法一次查空就放弃。
func searchWithAliasFallback[T any](q string, limit int, direct func(string, int) []T) []T {
	out := direct(q, limit)
	if len(out) > 0 || limit == 0 {
		return out
	}
	for _, a := range queryAliases[strings.ToLower(strings.TrimSpace(q))] {
		n := limit - len(out)
		out = append(out, direct(a, n)...)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// Stats 返回各库条目数（只读，不触发加载：用常量，保证接口与提示词零代价）。
func Stats() Counts {
	return Counts{Weapons: CountWeapons, Payloads: CountPayloads, Nuclei: CountNuclei, MSF: CountMSF, Vulns: CountVulns}
}

// LoadedStats 返回实际加载后的条数（供自检；会触发加载）。
func LoadedStats() Counts {
	Load()
	return Counts{
		Weapons:  len(weapons),
		Payloads: len(payloads),
		Nuclei:   len(nucleis),
		MSF:      len(msfMods),
		Vulns:    len(vulns),
	}
}

// Summary 返回一行人类可读的规模描述，供 system prompt 注入。
func Summary() string {
	s := Stats()
	return fmt.Sprintf("武器 %d 条 / Payload %d 条 / Nuclei %d 条 / MSF %d 条 / 漏洞索引 %d 条",
		s.Weapons, s.Payloads, s.Nuclei, s.MSF, s.Vulns)
}

// SearchWeapons 按 token 命中数降序返回武器，limit <= 0 表示不限。
// 排序：命中 token 多的优先，平局按 Code 字典序，保证结果稳定。
// 中文问法先过查询侧别名表（QueryExpansion 可回显实际 token）。
func SearchWeapons(query string, limit int) []Weapon {
	Load()
	toks := weaponQueryTokens(tokenize(query))
	if len(toks) == 0 {
		return nil
	}
	score := make(map[int32]int, 64)
	for _, t := range toks {
		for _, idx := range wInv[t] {
			score[idx]++
		}
	}
	if len(score) == 0 {
		return nil
	}
	idxs := make([]int32, 0, len(score))
	for i := range score {
		idxs = append(idxs, i)
	}
	sort.Slice(idxs, func(a, b int) bool {
		ia, ib := idxs[a], idxs[b]
		if score[ia] != score[ib] {
			return score[ia] > score[ib]
		}
		return weapons[ia].Code < weapons[ib].Code
	})
	if limit > 0 && len(idxs) > limit {
		idxs = idxs[:limit]
	}
	out := make([]Weapon, len(idxs))
	for i, idx := range idxs {
		out[i] = weapons[idx]
	}
	return out
}

// FindCVE 精确查某个 CVE 关联的武器（走 Load 期 CVE 倒排，O(命中数)）。
func FindCVE(cve string) []Weapon {
	Load()
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil
	}
	idxs := wCVE[cve]
	out := make([]Weapon, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, weapons[i])
	}
	return out
}

// ByType 按类型（rce/sqli/xss/upload/...）筛选，limit <= 0 不限（走 type 倒排）。
func ByType(typ string, limit int) []Weapon {
	Load()
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		return nil
	}
	idxs := wType[typ]
	capHint := len(idxs)
	if limit > 0 && capHint > limit {
		capHint = limit
	}
	out := make([]Weapon, 0, capHint)
	for _, i := range idxs {
		out = append(out, weapons[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// Types 返回所有武器类型及数量（Load 时算好并排好，调用方零计算）。
// 返回副本，避免调用方改到共享索引。
func Types() []TypeCount {
	Load()
	return append([]TypeCount(nil), weaponTypes...)
}

// SearchPayload 在 payload 的 path/section/cat/src 里做子串匹配。
func SearchPayload(q string, limit int) []Payload {
	Load()
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	return searchWithAliasFallback(q, limit, func(term string, n int) []Payload {
		var out []Payload
		for i := range payloads {
			if strings.Contains(payBlob[i], term) {
				out = append(out, payloads[i])
				if n > 0 && len(out) >= n {
					break
				}
			}
		}
		return out
	})
}

// SearchNuclei 在 name/desc/tags/path 里做子串匹配。
func SearchNuclei(q string, limit int) []Nuclei {
	Load()
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	return searchWithAliasFallback(q, limit, func(term string, n int) []Nuclei {
		var out []Nuclei
		for i := range nucleis {
			if strings.Contains(nucBlob[i], term) {
				out = append(out, nucleis[i])
				if n > 0 && len(out) >= n {
					break
				}
			}
		}
		return out
	})
}

// NucleiByTag 按 tag 精确查模板，limit <= 0 不限。
func NucleiByTag(tag string, limit int) []Nuclei {
	Load()
	idxs := nucTags[strings.ToLower(strings.TrimSpace(tag))]
	out := make([]Nuclei, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, nucleis[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// SearchMSF 在 path/name/desc 里做子串匹配。
func SearchMSF(q string, limit int) []MSF {
	Load()
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	return searchWithAliasFallback(q, limit, func(term string, n int) []MSF {
		var out []MSF
		for i := range msfMods {
			if strings.Contains(msfBlob[i], term) {
				out = append(out, msfMods[i])
				if n > 0 && len(out) >= n {
					break
				}
			}
		}
		return out
	})
}

// MSFByKind 按 kind（auxiliary/exploit/payload/post/encoder/nop/evasion）筛选。
func MSFByKind(kind string, limit int) []MSF {
	Load()
	out := make([]MSF, 0, 32)
	for _, i := range msfKind[strings.ToLower(strings.TrimSpace(kind))] {
		out = append(out, msfMods[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// SearchVulns 按 token 命中数降序返回漏洞索引，limit <= 0 表示不限。
// 字段已预小写化到 vInv，中文问法复用 queryAliases 按需回退。
func SearchVulns(query string, limit int) []Vuln {
	Load()
	toks := tokenize(query)
	if len(toks) == 0 {
		return nil
	}
	// 与 weapon 同纪律：原词有命中就不扩别名，避免稀释排序。
	seen := make(map[string]bool, len(toks)*2)
	expanded := make([]string, 0, len(toks)*2)
	for _, t := range toks {
		if seen[t] {
			continue
		}
		seen[t] = true
		expanded = append(expanded, t)
		if len(vInv[t]) > 0 {
			continue
		}
		for _, a := range queryAliases[t] {
			if !seen[a] && len(vInv[a]) > 0 {
				seen[a] = true
				expanded = append(expanded, a)
			}
		}
	}
	score := make(map[int32]int, 64)
	for _, t := range expanded {
		for _, idx := range vInv[t] {
			score[idx]++
		}
	}
	if len(score) == 0 {
		return nil
	}
	idxs := make([]int32, 0, len(score))
	for i := range score {
		idxs = append(idxs, i)
	}
	sort.Slice(idxs, func(a, b int) bool {
		ia, ib := idxs[a], idxs[b]
		if score[ia] != score[ib] {
			return score[ia] > score[ib]
		}
		return vulns[ia].Skill < vulns[ib].Skill
	})
	if limit > 0 && len(idxs) > limit {
		idxs = idxs[:limit]
	}
	out := make([]Vuln, len(idxs))
	for i, idx := range idxs {
		out[i] = vulns[idx]
	}
	return out
}

// VulnsByCategory 按 category（web/system/pwn/cloud/...）筛选，limit <= 0 不限。
func VulnsByCategory(category string, limit int) []Vuln {
	Load()
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" {
		return nil
	}
	idxs := vCat[cat]
	out := make([]Vuln, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, vulns[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// VulnByCVE 查正文提到某 CVE 的技能索引（cve_source=body，非权威关联）。
func VulnByCVE(cve string, limit int) []Vuln {
	Load()
	cve = strings.ToUpper(strings.TrimSpace(cve))
	if cve == "" {
		return nil
	}
	idxs := vCVE[cve]
	out := make([]Vuln, 0, len(idxs))
	for _, i := range idxs {
		out = append(out, vulns[i])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// VulnCategories 返回所有漏洞索引 category 及数量（Load 期算好，调用方零计算）。
func VulnCategories() []TypeCount {
	Load()
	counts := make(map[string]int, len(vCat))
	for k, idxs := range vCat {
		counts[k] = len(idxs)
	}
	out := make([]TypeCount, 0, len(counts))
	for k, v := range counts {
		out = append(out, TypeCount{Type: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Type < out[j].Type
	})
	return out
}
