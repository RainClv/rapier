package traffic

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/RainClv/rapier/internal/norma/permission"
	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: TrafficSearchDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "按主机过滤（必填；如 '107.172.96.177'、'107.172.96.177:8082' 或 'http://107.172.96.177:8082/path'）"},
				"contains":      map[string]any{"type": "string", "description": "URL 子串过滤（可选，如 'api' / 'login'）"},
				"body_contains": map[string]any{"type": "string", "description": "正文全文搜索（可选，至少 3 个字符），匹配请求/响应的头与正文，如 'password' / 'root:x:0' / '内网测试'"},
				"limit":         map[string]any{"type": "integer", "description": "每页条数，默认 3，最大 10"},
				"page":          map[string]any{"type": "integer", "description": "页码，从 0 开始，默认 0（按 ts 倒序分页）"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host 为必填参数：请指定裸主机、主机:端口或完整 URL，避免全库扫描。"), nil
			}
			rows, err := t.query(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("无匹配流量。"), nil
			}
			// 精简为最小索引：仅保留定位所需字段 + 响应码/长度，不带任何响应内容。
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name: "traffic_get",
		Description: "按 id 取一条已抓流量的请求/响应原文（过大会截断）。配合 traffic_search 用，避免重复 curl。" +
			"超大正文在结果里显示为 '…[truncated] @blob sha256:<hash>'，把该 hash 传进来即可分段读全文（hash + offset + length，单次最多 8KB，返回总长）；" +
			"适合翻阅备份文件、源码泄露、大 JSON 导出等超过内联阈值的响应。id 与 hash 二选一。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":     map[string]any{"type": "string", "description": "traffic_search 返回的 id"},
				"hash":   map[string]any{"type": "string", "description": "续读大正文时用：@blob sha256: 后面的 64 位十六进制值"},
				"offset": map[string]any{"type": "integer", "description": "续读起始字节偏移，默认 0"},
				"length": map[string]any{"type": "integer", "description": "续读字节数，默认且最大 8192"},
			},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID     string `json:"id"`
				Hash   string `json:"hash"`
				Offset int64  `json:"offset"`
				Length int64  `json:"length"`
			}
			_ = json.Unmarshal(in, &a)

			// 续读分支：hash 优先，直接按字节窗口取大正文。
			if h := strings.TrimSpace(a.Hash); h != "" {
				if a.Length <= 0 || a.Length > maxBlobRead {
					a.Length = maxBlobRead
				}
				data, total, err := t.BlobRange(h, a.Offset, a.Length)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if len(data) == 0 {
					return actool.Text(fmt.Sprintf("偏移 %d 已超出内容长度（总长 %d 字节）。", a.Offset, total)), nil
				}
				head := fmt.Sprintf("[offset=%d 本次=%d 总长=%d]\n", a.Offset, len(data), total)
				if isBinaryBody("", data) {
					return actool.Text(head + "二进制内容，以十六进制展示前 512 字节：\n" + hex.EncodeToString(clipBytes(data, 512))), nil
				}
				return actool.Text(head + truncateUTF8(data, len(data))), nil
			}

			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id 必填（或用 hash 续读大正文）"), nil
			}
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("=== REQUEST ===\n" + clip(req, 2500) + "\n\n=== RESPONSE ===\n" + clip(resp, 4000)), nil
		},
	})

	return []actool.CoreTool{search, get}
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [截断，共 %d 字节；完整在流量文件树] ...", len(s))
}

// RecentCorrelationIDs 返回时间窗内带 X-Rapier-Correlation 请求头的流量关联 ID。
// P1-1 的孤儿对账只认这个头：没有头的流量（Bash/curl、手工浏览）无法归因到
// 某次工具调用，不参与判定，避免把无关流量算成告警。
func (t *Traffic) RecentCorrelationIDs(since int64) ([]string, error) {
	if t == nil || t.db == nil {
		return nil, nil
	}
	rows, err := t.db.Query(`
SELECT b.req_head FROM exchange_bodies b JOIN exchanges e ON e.id=b.id
WHERE e.ts>=? AND b.req_head<>''`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var head string
		if err := rows.Scan(&head); err != nil {
			return nil, err
		}
		if corr := headerValue(head, "X-Rapier-Correlation"); corr != "" && !seen[corr] {
			seen[corr] = true
			out = append(out, corr)
		}
	}
	return out, rows.Err()
}

// CorrelationTrafficIDs 返回请求头 X-Rapier-Correlation 精确等于 corr 的流量 ID，
// 按时间正序、最多 limit 条。供 finding 落库时按当前意图的关联号确定性地取回
// 该意图经平台 HTTP 工具发出的真实请求，作为证据锚点（supporting）绑定。
// 没有该头的流量（Bash/curl、手工浏览）无法归因，不参与——与孤儿对账同口径。
func (t *Traffic) CorrelationTrafficIDs(corr string, limit int) ([]string, error) {
	if t == nil || t.db == nil || corr == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := t.db.Query(`
SELECT e.id, b.req_head FROM exchange_bodies b JOIN exchanges e ON e.id=b.id
WHERE b.req_head<>'' ORDER BY e.ts ASC, e.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, head string
		if err := rows.Scan(&id, &head); err != nil {
			return nil, err
		}
		if headerValue(head, "X-Rapier-Correlation") == corr {
			out = append(out, id)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, rows.Err()
}

// headerValue 从严解读原始请求头块：冒号前行名忽略大小写与首尾空白，
// 冒号后去掉前导空格。解析失败返回空串，不抛错（流量记录可能被截断）。
func headerValue(head, name string) string {
	for _, line := range strings.Split(head, "\n") {
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:i]), name) {
			return strings.TrimSpace(line[i+1:])
		}
	}
	return ""
}
