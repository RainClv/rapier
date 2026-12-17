package server

// 思维层知识库（knowledge/）的文件系统读取 API。
//
// 与 skills/ 的区别：skills 是给 Agent 的招式谱（106 个，进 listing 预算），
// knowledge 是给「人 + Agent」的心法（三类条目，不进 listing，靠路径按需读）。
// 因此这里复用 skillRelPath 的路径安全校验，但用独立的 frontmatter 结构
// （description 给 Agent 检索、human_summary 给 UI 卡片、kind 分类）。
//
// 目录来源：config.BaseDir()/knowledge —— 独立语料库，不跟随 RAPIER_SKILL_DIR。

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/RainClv/rapier/pkg/config"
	"gopkg.in/yaml.v3"
)

// knowledgeKind 是知识条目的三类 + 索引。
// 三类对应 README 里的能力地图 / 思路方法 / 方向罗盘；index 是 README。
type knowledgeKind string

const (
	knowledgeCapability knowledgeKind = "capability"
	knowledgeMindset    knowledgeKind = "mindset"
	knowledgeDirection  knowledgeKind = "direction"
	knowledgeIndex      knowledgeKind = "index"
)

// knowledgeMeta 是返回给前端卡片/导航的元数据（不含正文）。
type knowledgeMeta struct {
	Path          string   `json:"path"` // 相对 knowledgeDir 的路径，用于取正文
	Name          string   `json:"name"`
	Title         string   `json:"title"`        // 正文 H1，去掉 "# " 前缀
	Description   string   `json:"description"`  // 给 Agent 的检索描述
	HumanSummary  string   `json:"humanSummary"` // 给人的一句话概述
	Kind          string   `json:"kind"`
	Tags          []string `json:"tags"`
	RelatedSkills []string `json:"relatedSkills"`
	Entrypoint    bool     `json:"entrypoint"`
}

// knowledgeFrontmatter 是条目头部的 YAML。audience 既接受行内数组也接受标量，
// 与 skill 包同款宽松解析；这里只需要 tags 和 related_skills 两个列表字段。
type knowledgeFrontmatter struct {
	Name          string   `yaml:"name"`
	Description   string   `yaml:"description"`
	HumanSummary  string   `yaml:"human_summary"`
	Kind          string   `yaml:"kind"`
	Audience      []string `yaml:"audience"`
	Tags          []string `yaml:"tags"`
	RelatedSkills []string `yaml:"related_skills"`
	Entrypoint    bool     `yaml:"entrypoint"`
}

// knowledgeRoot 允许测试注入临时目录；生产为 nil 时走 BaseDir()/knowledge。
var knowledgeRoot string

// knowledgeDir 返回知识库根目录（BaseDir()/knowledge），确保存在。
// 独立语料库：不跟随 RAPIER_SKILL_DIR——那个环境变量只管 Agent 招式谱。
func knowledgeDir() string {
	d := knowledgeRoot
	if d == "" {
		d = os.Getenv("RAPIER_KNOWLEDGE_DIR")
	}
	if d == "" {
		d = filepath.Join(config.BaseDir(), "knowledge")
	}
	_ = os.MkdirAll(d, 0o755)
	return d
}

// parseKnowledge 解析一个 md 文件：YAML 头 + Markdown 正文。
// 坏头不丢整篇——字段留空、正文照常返回（与 skill.parse 同一宽容策略）。
func parseKnowledge(content string) (knowledgeFrontmatter, string) {
	var fm knowledgeFrontmatter
	body := content
	if strings.HasPrefix(content, "---") {
		rest := strings.TrimLeft(strings.TrimPrefix(content, "---"), "\r\n")
		if i := strings.Index(rest, "\n---"); i >= 0 {
			head := rest[:i]
			body = strings.TrimLeft(rest[i+len("\n---"):], "-\r\n")
			_ = yaml.Unmarshal([]byte(head), &fm)
		}
	}
	return fm, strings.TrimSpace(body)
}

// knowledgeTitle 从正文取第一个 H1 作为卡片标题；没有就退回 name。
func knowledgeTitle(body, name string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "# "))
		}
	}
	return name
}

// fsListKnowledge 扫描 knowledgeDir 下所有 .md，解析元数据返回。
// GET /api/knowledge
func (s *Server) fsListKnowledge(w http.ResponseWriter, r *http.Request) {
	root := knowledgeDir()
	var metas []knowledgeMeta
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".md") {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		fm, body := parseKnowledge(string(data))
		// 无 name 且非 index 的散文件不进列表（避免污染 UI）。
		if fm.Name == "" && !fm.Entrypoint {
			return nil
		}
		if fm.Tags == nil {
			fm.Tags = []string{}
		}
		if fm.RelatedSkills == nil {
			fm.RelatedSkills = []string{}
		}
		metas = append(metas, knowledgeMeta{
			Path:          filepath.ToSlash(rel),
			Name:          fm.Name,
			Title:         knowledgeTitle(body, fm.Name),
			Description:   fm.Description,
			HumanSummary:  fm.HumanSummary,
			Kind:          fm.Kind,
			Tags:          fm.Tags,
			RelatedSkills: fm.RelatedSkills,
			Entrypoint:    fm.Entrypoint,
		})
		return nil
	})
	if metas == nil {
		metas = []knowledgeMeta{}
	}
	// 稳定排序：索引在前，再按 kind 分组，组内按路径。
	kindOrder := map[string]int{"index": 0, "capability": 1, "mindset": 2, "direction": 3}
	sort.Slice(metas, func(i, j int) bool {
		ki, kj := kindOrder[metas[i].Kind], kindOrder[metas[j].Kind]
		if ki != kj {
			return ki < kj
		}
		return metas[i].Path < metas[j].Path
	})
	writeJSON(w, 200, map[string]any{"items": metas})
}

// fsReadKnowledge 读取单条正文。复用 skillRelPath 防目录穿越。
// GET /api/knowledge/{file...}
func (s *Server) fsReadKnowledge(w http.ResponseWriter, r *http.Request) {
	rel, errMsg := skillRelPath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	if !strings.EqualFold(filepath.Ext(rel), ".md") {
		writeErr(w, 400, "only .md files are readable")
		return
	}
	data, err := os.ReadFile(filepath.Join(knowledgeDir(), rel))
	if os.IsNotExist(err) {
		writeErr(w, 404, "knowledge item not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	fm, body := parseKnowledge(string(data))
	writeJSON(w, 200, map[string]any{
		"content":      body,
		"path":         rel,
		"name":         fm.Name,
		"title":        knowledgeTitle(body, fm.Name),
		"description":  fm.Description,
		"humanSummary": fm.HumanSummary,
		"kind":         fm.Kind,
	})
}

// knowledgeWriteRequest 是前端新增/编辑共用的载荷。path 只在新增时使用；
// 编辑的目标路径来自 URL，避免通过 body 改写文件位置。
type knowledgeWriteRequest struct {
	Path          string   `json:"path"`
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	HumanSummary  string   `json:"humanSummary"`
	Kind          string   `json:"kind"`
	Tags          []string `json:"tags"`
	RelatedSkills []string `json:"relatedSkills"`
	Content       string   `json:"content"` // Markdown 正文，含 H1 标题
}

// knowledgeWritePath 校验可写路径，规则与读取共用（防目录穿越），并限定 .md。
func knowledgeWritePath(raw string) (string, string) {
	rel, errMsg := skillRelPath(strings.TrimSpace(raw))
	if errMsg != "" {
		return "", errMsg
	}
	if !strings.EqualFold(filepath.Ext(rel), ".md") {
		return "", "only .md files are writable"
	}
	return filepath.ToSlash(rel), ""
}

func validKnowledgeKind(kind string) bool {
	switch knowledgeKind(kind) {
	case knowledgeIndex, knowledgeCapability, knowledgeMindset, knowledgeDirection:
		return true
	}
	return false
}

func validateKnowledgeWrite(body knowledgeWriteRequest) string {
	if !validSkillName(body.Name) {
		return "name must be 1-64 chars, start with a lowercase/CJK letter, letters/digits/hyphens only, no '--'"
	}
	if !validKnowledgeKind(body.Kind) {
		return "invalid knowledge kind"
	}
	if strings.TrimSpace(body.Content) == "" {
		return "content is required"
	}
	return ""
}

// knowledgeDocument 生成 frontmatter + 正文，字段顺序与现有语料保持一致。
func knowledgeDocument(fm knowledgeFrontmatter, content string) ([]byte, error) {
	if fm.Tags == nil {
		fm.Tags = []string{}
	}
	if fm.RelatedSkills == nil {
		fm.RelatedSkills = []string{}
	}
	head, err := yaml.Marshal(&fm)
	if err != nil {
		return nil, err
	}
	return []byte("---\n" + string(head) + "---\n\n" + strings.TrimSpace(content) + "\n"), nil
}

// fsCreateKnowledge 新建条目。
// POST /api/knowledge
func (s *Server) fsCreateKnowledge(w http.ResponseWriter, r *http.Request) {
	var body knowledgeWriteRequest
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rel, errMsg := knowledgeWritePath(body.Path)
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	if msg := validateKnowledgeWrite(body); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	full := filepath.Join(knowledgeDir(), filepath.FromSlash(rel))
	if _, err := os.Stat(full); err == nil {
		writeErr(w, 409, "knowledge item already exists")
		return
	} else if !os.IsNotExist(err) {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	fm := knowledgeFrontmatter{
		Name:          strings.TrimSpace(body.Name),
		Description:   strings.TrimSpace(body.Description),
		HumanSummary:  strings.TrimSpace(body.HumanSummary),
		Kind:          body.Kind,
		Audience:      []string{"human", "agent"},
		Tags:          body.Tags,
		RelatedSkills: body.RelatedSkills,
	}
	doc, err := knowledgeDocument(fm, body.Content)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(full, doc, 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"path": rel})
}

// fsUpdateKnowledge 覆盖编辑已有条目。audience / entrypoint 是语料库的固有属性，
// 前端不暴露，编辑时沿用文件中的旧值。
// PUT /api/knowledge/{file...}
func (s *Server) fsUpdateKnowledge(w http.ResponseWriter, r *http.Request) {
	rel, errMsg := knowledgeWritePath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	full := filepath.Join(knowledgeDir(), filepath.FromSlash(rel))
	existing, err := os.ReadFile(full)
	if os.IsNotExist(err) {
		writeErr(w, 404, "knowledge item not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	oldFM, _ := parseKnowledge(string(existing))

	var body knowledgeWriteRequest
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if msg := validateKnowledgeWrite(body); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	fm := knowledgeFrontmatter{
		Name:          strings.TrimSpace(body.Name),
		Description:   strings.TrimSpace(body.Description),
		HumanSummary:  strings.TrimSpace(body.HumanSummary),
		Kind:          body.Kind,
		Audience:      oldFM.Audience,
		Tags:          body.Tags,
		RelatedSkills: body.RelatedSkills,
		Entrypoint:    oldFM.Entrypoint,
	}
	doc, err := knowledgeDocument(fm, body.Content)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(full, doc, 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": rel})
}

// fsDeleteKnowledge 删除条目。路径校验与写入共用，避免删到 knowledgeDir 之外。
// DELETE /api/knowledge/{file...}
func (s *Server) fsDeleteKnowledge(w http.ResponseWriter, r *http.Request) {
	rel, errMsg := knowledgeWritePath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	full := filepath.Join(knowledgeDir(), filepath.FromSlash(rel))
	if err := os.Remove(full); err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "knowledge item not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": rel})
}
