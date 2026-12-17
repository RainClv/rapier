package db

import (
	"database/sql"
	"encoding/json"
)

// 端点级覆盖度（覆盖率三元组的 endpoint × parameter × vuln-class 那一半）。
//
// 为什么单独做一层：`TaskCoverageWithSources` 只给「按类型的总数/已测」，那是
// **资产计数**，回答不了「哪个接口还没碰」。而规划者真正需要的是具体的线下一条：
// "POST /api/order/{id} 有 3 个参数、试过 sqli、没试过 idor"。这张表在 RAPIER 里
// 其实早就存在——`assets`(type=endpoint) 带 url/method/params，事实锚点带 phase；
// 缺的只是把它们按端点聚合成一个视图。
//
// 三个维度都来自**既有账本**，不新增记账点：
//   - endpoint：`assets` type='endpoint'，范围口径与覆盖度一致（scope ∪ 事实锚点）。
//   - parameter：`assets.params` 里的 name/location（insert_assets 早已支持）。
//   - vuln-class：锚到该端点的 **fact** 的 `payload.phase`（P1-10 的记账）。
//
// 刻意不在这里判断"测过算不算有效"：某端点有 fact 无 phase 就是「碰过但没记账手法」，
// 原样呈现比替模型猜更可靠——猜错会给出虚假的完成感，正是这张表要治的病。

// EndpointParam 是端点上的一个参数（名字 + 位置）。
type EndpointParam struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
}

// EndpointCoverageRow 是一个端点及其已被锚定的产出。
type EndpointCoverageRow struct {
	AssetID  int64           `json:"asset_id"`
	URL      string          `json:"url"`
	Method   string          `json:"method"`
	Params   []EndpointParam `json:"params"`
	Classes  []string        `json:"classes"` // 锚定 fact 的 phase（手法），去重
	Facts    int             `json:"facts"`
	Findings int             `json:"findings"`
	Tested   bool            `json:"tested"` // 有 fact 锚点（与覆盖度口径一致）
}

// EndpointCoverage 是一次端点覆盖度查询的结果。
type EndpointCoverage struct {
	Total     int                   `json:"total"`      // 上下文内端点总数
	Tested    int                   `json:"tested"`     // 其中被 fact 锚过的
	ParamRows int                   `json:"param_rows"` // 所有端点登记的参数条目数（不是去重后的名字数）
	Rows      []EndpointCoverageRow `json:"rows"`
	Truncated bool                  `json:"truncated"` // 行被 limit 截断
}

// endpointCoverageCTE 在 contextCoverageCTE（target + tested）之上补两张小表：
// eps = 上下文内的端点资产（参数与位置预先摊平成 JSON 文本，避免扫描 jsonb[]）；
// anchored = 这些端点被哪些节点锚过（fact 计手法，finding 记漏洞）。
const endpointCoverageCTE = contextCoverageCTE + `,
eps AS (
  SELECT a.id,
         COALESCE(a.url,'')    AS url,
         COALESCE(a.method,'') AS method,
         COALESCE(array_length(a.params,1),0) AS pc,
         to_jsonb(COALESCE(ARRAY(
           SELECT (p->>'name') FROM unnest(a.params) p
           WHERE COALESCE(p->>'name','') <> ''
         ), '{}'::text[]))::text AS params_json,
         to_jsonb(COALESCE(ARRAY(
           SELECT COALESCE(p->>'location','') FROM unnest(a.params) p
           WHERE COALESCE(p->>'name','') <> ''
         ), '{}'::text[]))::text AS locs_json,
         (a.id IN (SELECT asset_id FROM tested)) AS tested
  FROM assets a
  WHERE a.type='endpoint' AND a.id IN (SELECT id FROM target)
),
anchored AS (
  SELECT ea.asset_id,
         count(*) FILTER (WHERE en.kind='fact')::int    AS facts,
         count(*) FILTER (WHERE en.kind='finding')::int AS findings,
         to_jsonb(COALESCE(array_remove(array_agg(DISTINCT
           CASE WHEN en.kind='fact' AND COALESCE(en.payload->>'phase','') <> ''
                THEN en.payload->>'phase' END), NULL), '{}'::text[]))::text AS classes_json
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id=ea.node_id
  JOIN context_tasks ctx ON ctx.exploration_id=en.exploration_id
  WHERE ea.asset_id IN (SELECT id FROM eps)
  GROUP BY ea.asset_id
)`

// EndpointCoverage 返回任务上下文里的端点清单（按"最值得先看"排序）与汇总计数。
//
// 排序：未测优先 → 参数多的优先 → 已有漏洞的优先。理由是规划者只有几个位置，
// 未测且有参数的端点才是下一步该去的地方；已测完、无参数的端点排在最后。
func (s *AssetStore) EndpointCoverage(taskID int64, limit int) (*EndpointCoverage, error) {
	out := &EndpointCoverage{Rows: []EndpointCoverageRow{}}
	if taskID <= 0 {
		return out, nil
	}
	if limit <= 0 {
		limit = 8
	}
	if err := s.db.QueryRow(`WITH `+endpointCoverageCTE+`
SELECT (SELECT count(*) FROM eps),
       (SELECT count(*) FROM eps WHERE tested),
       (SELECT COALESCE(sum(pc),0) FROM eps)`, taskID).
		Scan(&out.Total, &out.Tested, &out.ParamRows); err != nil {
		return nil, err
	}
	if out.Total == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`WITH `+endpointCoverageCTE+`
SELECT e.id, e.url, e.method, e.params_json, e.locs_json, e.tested,
       COALESCE(x.facts,0), COALESCE(x.findings,0), COALESCE(x.classes_json,'[]')
FROM eps e LEFT JOIN anchored x ON x.asset_id=e.id
ORDER BY e.tested ASC, e.pc DESC, COALESCE(x.findings,0) DESC, e.id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			r                    EndpointCoverageRow
			paramsJSON, locsJSON string
			classesJSON          string
			nullClasses          sql.NullString
		)
		if err := rows.Scan(&r.AssetID, &r.URL, &r.Method, &paramsJSON, &locsJSON,
			&r.Tested, &r.Facts, &r.Findings, &nullClasses); err != nil {
			return nil, err
		}
		classesJSON = nullClasses.String
		var names, locs []string
		_ = json.Unmarshal([]byte(paramsJSON), &names)
		_ = json.Unmarshal([]byte(locsJSON), &locs)
		r.Params = make([]EndpointParam, 0, len(names))
		for i, n := range names {
			p := EndpointParam{Name: n}
			if i < len(locs) {
				p.Location = locs[i]
			}
			r.Params = append(r.Params, p)
		}
		r.Classes = []string{}
		_ = json.Unmarshal([]byte(classesJSON), &r.Classes)
		out.Rows = append(out.Rows, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out.Truncated = out.Total > len(out.Rows)
	return out, nil
}
