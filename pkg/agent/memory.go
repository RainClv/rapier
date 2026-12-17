package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/RainClv/rapier/pkg/config"
	"github.com/RainClv/rapier/internal/norma/memory"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// 跨任务长期记忆（R25/P19-2）。
//
// 定位：intent_reflections 管「本任务内、同一 phase 的终态教训」；这一层管
// 「跨任务、跨目标类型」的稳定情报——某类站点的拦截表现、接口位置、认证形态、
// 无效打法。两者都只是线索，不升级任何 verification 状态（工件派生三态不破）。
//
// 三条边界（D2 定案）：
//  1. **只出全局一份**：不按任务隔离。记忆的价值就在复用，按任务隔离等于没记忆。
//  2. **只有 planner / mainagent 能写**：worker 一次跑只看到一条意图的局部事实，
//     又整天泡在目标响应里，让它写等于给投毒开正门；worker 只给读。
//  3. **写入是模型驱动的（record_memory），读出一定重新验证**：注入与召回都带
//     「不是证据」的固定声明，且 recall 的输出按外部来源包不可信边界（见
//     server/externaltool.go），因为它可能含目标侧投毒的文本。
//
// 存储用 SDK 的 memory.Store（文件 + MEMORY.md 索引），目录 = BaseDir()/memory。
const (
	memoryRecallDefault   = 4
	memoryRecallMax       = 6
	memoryRecallBodyRunes = 600  // 单条召回正文上限，防止一条记忆吃掉整个上下文
	memoryNameRunes       = 60   // 记忆名上限
	memoryDescRunes       = 120  // 一行描述上限
	memoryContentRunes    = 1200 // 单条正文上限（超截断，不报错）
	memoryIndexCap        = 12   // 态势里索引最多列几条
	memoryWritesPerTask   = 5    // 单任务写入上限，防一个任务把全局记忆刷满
)

// memoryRoot 允许测试注入临时目录；生产为 nil 时走 RAPIER_MEMORY_DIR / BaseDir()/memory。
var memoryRoot string

// SetMemoryRoot 覆盖记忆目录（测试与部署用）。空串 = 回落默认。
func SetMemoryRoot(dir string) { memoryRoot = strings.TrimSpace(dir) }

func memoryDir() string {
	if memoryRoot != "" {
		return memoryRoot
	}
	if d := os.Getenv("RAPIER_MEMORY_DIR"); d != "" {
		return d
	}
	return filepath.Join(config.BaseDir(), "memory")
}

// memoryStore 返回记忆库；目录不可建时返回 nil（工具降级为「不可用」，不报错）。
func memoryStore() *memory.Store {
	d := memoryDir()
	if d == "" {
		return nil
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return nil
	}
	return memory.NewStore(d)
}

// recallMemory 是只读召回工具：planner / worker / mainagent 都能用。
func (t *ToolSet) recallMemory() actool.CoreTool {
	return readTool("recall_memory",
		"跨任务长期记忆召回：按关键词（域名/技术栈/接口路径/漏洞类型/拦截表现）从历史任务沉淀的笔记里取回最相关的几条。"+
			"这些是线索不是证据——引用前必须在当前任务重新验证，冲突时以实测为准；也不得据此标 verified 或直接上报漏洞。",
		obj(map[string]any{
			"query": str("检索关键词，中文或英文均可（如「登录 接口」「某CMS WAF」）"),
			"limit": map[string]any{
				"type":        "number",
				"description": fmt.Sprintf("最多返回几条，默认 %d，上限 %d", memoryRecallDefault, memoryRecallMax),
			},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Result{}, err
			}
			q := strings.TrimSpace(a.Query)
			if q == "" {
				return actool.Errorf("query 不能为空"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = memoryRecallDefault
			}
			if limit > memoryRecallMax {
				limit = memoryRecallMax
			}
			store := memoryStore()
			if store == nil {
				return actool.Text("长期记忆不可用（记忆目录无法创建）。"), nil
			}
			mems := store.Relevant(q, limit)
			if len(mems) == 0 {
				return actool.Text("没有命中记忆。"), nil
			}
			return actool.Text(renderMemoryRecall(mems)), nil
		})
}

// recordMemory 是写入工具：只绑 planner / mainagent（worker 不给写）。
func (t *ToolSet) recordMemory() actool.CoreTool {
	return writeTool("record_memory",
		"把一条**跨任务可复用**的结论写进长期记忆（全局，所有任务共享）。适合记：目标的技术栈与认证形态、WAF/拦截的表现与有效变形、"+
			"接口位置规律、已验证无效的打法（省下一次重复劳动）。不适合记：本任务的一次性事实（走 record_fact）、漏洞结论（走 report_finding）、"+
			"目标响应原文、真实凭据。同名会覆盖旧内容——修正旧记忆就复用同一个名字。",
		obj(map[string]any{
			"name":        str("简短标题（≤60 字），同类情报复用同名以便覆盖更新"),
			"description": str("一行摘要（≤120 字），用于索引列表"),
			"type": map[string]any{
				"type":        "string",
				"description": "project（目标/项目特性，默认）| reference（外部资源/文档线索）| feedback（打法经验：什么有效/什么无效）",
			},
			"content": str("正文（≤1200 字）。写结论与判据，不要贴大段原文"),
		}, "name", "content"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Type        string `json:"type"`
				Content     string `json:"content"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Result{}, err
			}
			name := strings.TrimSpace(a.Name)
			content := strings.TrimSpace(a.Content)
			if name == "" || content == "" {
				return actool.Errorf("name 与 content 都不能为空"), nil
			}
			if t.memWrites >= memoryWritesPerTask {
				return actool.Errorf(fmt.Sprintf("本任务已写 %d 条记忆（上限 %d）。跨任务记忆要克制：只留真正可复用的结论。",
					t.memWrites, memoryWritesPerTask)), nil
			}
			// 不把真实凭据落进全局记忆：记忆是长期文件，泄一次就一直在。
			// 只查真凭据类规则——内网段（internal_ip）恰恰是内网任务的有用情报，不拦。
			if kind := memorySecretKind(content); kind != "" {
				return actool.Errorf(fmt.Sprintf("内容命中 %s 形态的凭据，拒绝写入。记忆不存真实密钥/令牌；需要记就写「存在硬编码凭据，位置：…」这类描述。", kind)), nil
			}
			store := memoryStore()
			if store == nil {
				return actool.Text("长期记忆不可用（记忆目录无法创建）。"), nil
			}
			m := memory.Memory{
				Name:        truncRunes(name, memoryNameRunes),
				Description: truncRunes(strings.TrimSpace(a.Description), memoryDescRunes),
				Type:        memoryType(a.Type),
				Content:     truncRunes(content, memoryContentRunes) + memoryProvenance(t.taskID),
			}
			if err := store.Save(m); err != nil {
				return actool.Errorf(fmt.Sprintf("写入记忆失败：%v", err)), nil
			}
			invalidateMemoryCache()
			t.memWrites++
			return actool.Text(fmt.Sprintf("已记住 %q（%s）。记忆只是线索：下次引用前须在当前任务重新验证。", m.Name, m.Type)), nil
		})
}

// memoryType 收敛类型，非法值一律落到 project（不报错：类型只影响索引分组）。
func memoryType(s string) memory.Type {
	switch memory.Type(strings.ToLower(strings.TrimSpace(s))) {
	case memory.TypeProject:
		return memory.TypeProject
	case memory.TypeReference:
		return memory.TypeReference
	case memory.TypeFeedback:
		return memory.TypeFeedback
	}
	return memory.TypeProject
}

// memoryProvenance 追加来源行：没有出处的记忆无法判断过期。
func memoryProvenance(taskID int64) string {
	if taskID <= 0 {
		return "\n\n> 来源：未绑定任务（手动/测试写入）"
	}
	return fmt.Sprintf("\n\n> 来源：task #%d，记录于 %s", taskID, time.Now().Format("2006-01-02"))
}

// renderMemoryRecall 渲染召回结果。抬头固定写明「不是证据」，与经验层同口径。
func renderMemoryRecall(mems []memory.Memory) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 长期记忆（命中 %d 条）\n", len(mems))
	b.WriteString("以下是历史任务留下的线索，**不是证据**：与当前实测冲突时以实测为准；不得据此标 verified 或直接上报漏洞。\n")
	for _, m := range mems {
		fmt.Fprintf(&b, "\n## %s（%s，%s）\n", m.Name, memoryTypeLabel(m.Type), memoryAgeCN(m.ModTime))
		if d := strings.TrimSpace(m.Description); d != "" {
			b.WriteString(d + "\n")
		}
		b.WriteString(truncRunes(strings.TrimSpace(m.Content), memoryRecallBodyRunes))
		b.WriteString("\n")
	}
	return b.String()
}

func memoryTypeLabel(t memory.Type) string {
	switch t {
	case memory.TypeProject:
		return "目标情报"
	case memory.TypeReference:
		return "外部线索"
	case memory.TypeFeedback:
		return "打法经验"
	case memory.TypeUser:
		return "操作者偏好"
	}
	return "情报"
}

func memoryAgeCN(mod time.Time) string {
	if mod.IsZero() {
		return "时间不明"
	}
	d := time.Since(mod)
	switch {
	case d < 24*time.Hour:
		return "今天"
	case d < 48*time.Hour:
		return "昨天"
	default:
		return fmt.Sprintf("%d 天前", int(d.Hours()/24))
	}
}

// plannerMemoryIndex 给态势用的记忆索引：只有名字 + 摘要 + 龄期，正文要靠 recall_memory 取。
// 记忆写入是低频事件（单任务 ≤5 条），但一旦写入就会改变这一段——所以它排在态势最末尾。
//
// 索引走 30s 缓存：graph_overview 每轮都调，而 Scan 会把目录里每个文件读一遍并解
// frontmatter；记忆攒到几百条后这是纯浪费。写入侧（recordMemory）会立刻失效缓存，
// 所以同一进程里「写完下一轮就可见」不受影响。
func plannerMemoryIndex(cap int) []string {
	if cap <= 0 {
		cap = memoryIndexCap
	}
	store := memoryStore()
	if store == nil {
		return nil
	}
	mems := cachedMemoryScan(store.Dir)
	if len(mems) == 0 {
		return nil
	}
	out := make([]string, 0, min(cap, len(mems)))
	for _, m := range mems {
		if len(out) >= cap {
			break
		}
		line := m.Name
		if d := strings.TrimSpace(m.Description); d != "" {
			line += " — " + d
		}
		out = append(out, fmt.Sprintf("%s（%s）", line, memoryAgeCN(m.ModTime)))
	}
	return out
}

var (
	memCacheMu   sync.Mutex
	memCacheDir  string
	memCacheAt   time.Time
	memCacheMems []memory.Memory
)

const memCacheTTL = 30 * time.Second

func cachedMemoryScan(dir string) []memory.Memory {
	memCacheMu.Lock()
	if memCacheDir == dir && time.Since(memCacheAt) < memCacheTTL {
		mems := memCacheMems
		memCacheMu.Unlock()
		return mems
	}
	memCacheMu.Unlock()

	mems, err := memory.NewStore(dir).Scan()
	if err != nil {
		return nil
	}
	memCacheMu.Lock()
	memCacheDir, memCacheAt, memCacheMems = dir, time.Now(), mems
	memCacheMu.Unlock()
	return mems
}

// invalidateMemoryCache 在写入后清缓存：否则同一进程里刚记的条目要等 TTL 才进索引。
func invalidateMemoryCache() {
	memCacheMu.Lock()
	memCacheDir, memCacheAt, memCacheMems = "", time.Time{}, nil
	memCacheMu.Unlock()
}

// memorySecretKind 复用 js_audit 的真凭据规则（不含内网段，见调用处）。
func memorySecretKind(s string) string {
	for _, k := range []string{
		"aliyun_ak", "aws_ak", "private_key", "jwt", "tencent_sk", "google_api",
		"gcp_sa", "stripe", "sendgrid", "github_pat", "slack", "generic_value",
	} {
		if re, ok := secretPatterns[k]; ok && re.MatchString(s) {
			return k
		}
	}
	return ""
}

// truncRunes 按字符截断，避免切坏 UTF-8。
func truncRunes(s string, max int) string {
	r := []rune(s)
	if max <= 0 || len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
