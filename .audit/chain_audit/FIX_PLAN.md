# 攻击链进度 — 修复方案

> 配套 `FINDINGS.md`。目标：修 P0（失败结论点亮成进度 / 阶段倒挂 / 成功证据识别不到）。
> 状态：方案，未改业务代码。

## 0. 先定性：不做"阶段传递"

在写代码前要拍板一件事——链的语义。

- **账本语义**（当前设计）：每格独立查自己的证据，后面亮不代表前面自动亮。
- **进度语义**（追问"打到内网为什么前面不亮"隐含的期望）：后面阶段点亮时回头补亮前置。

**建议：保持账本语义，不做阶段传递。** 理由：真实攻击链不是线性的，横向不必然经过提权，外带不必然经过凭据。强行线性传递会制造"假进度"，比空格更糟——那正是当前 bug 的镜像。

用户看到的"阶段倒挂"不是传递缺失，是**识别问题**：

1. 成功证据（webshell 命令执行、MySQL 明文凭据）因挂根意图、phase 空 → 映射不到 → 空格；
2. 失败结论（提权失败、凭据复用失败、转发通道不存在）因带 phase → 被点亮 → 假进度。

修这两条即可，不需要传递逻辑。

核心手段：**给 fact 增加"结论极性"维度（outcome），把"观察到什么"和"做成了什么"分开。**

---

## 1. 写入侧：fact 加 outcome

**文件 `agent/tools.go`**

### 1.1 `factItem` 加字段（约 2216 行）

```go
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`
	Confidence string            `json:"confidence"`
	Outcome    string            `json:"outcome"` // success（做成/拿到）| blocked（探到死路）| unverified（未定，默认）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
	Phase      string            `json:"phase"`
	Conditions map[string]string `json:"conditions"`
}
```

### 1.2 归一化函数（放在 `factState` 附近，约 2233 行）

```go
// normalizeOutcome 把 worker 的结论极性标签归一化。
// 注意：只认 success/blocked，其余一律 unverified——默认不点亮，宁可空格不可假进度。
func normalizeOutcome(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "succeeded", "achieved", "done":
		return "success"
	case "blocked", "failed", "negative", "deadend":
		return "blocked"
	default:
		return "unverified"
	}
}
```

### 1.3 `recordOneFact` 写入 payload（约 2265 行 `payload := ...` 之后）

```go
payload := map[string]any{"summary": it.Summary, "confidence": confidence}
payload["outcome"] = normalizeOutcome(it.Outcome) // 永久字段，缺省 unverified
```

幂等键提示：`factDedupeKey`（约 2400 行）基于 payload 算哈希，加 outcome 后同一事实不同极性会分成两条——这是期望行为（"试过失败"和"后来做成"应可并存）。

### 1.4 `record_fact` 的 schema 与提示（约 2408-2426 行）

schema 的 `obj(...)` 里加：

```go
"outcome": str("结论极性：success（做成/拿到/证明成立）| blocked（探到死路/失败/不成立）| unverified（未定，默认）。攻击链只把 success 计为进度；blocked 记为实测线索但不点亮阶段。"),
```

description 里补一条（接在 confidence 说明后）：

```
  · outcome=success（本次确实做成/拿到，如拿到明文凭据、命令执行成功）| blocked（实测确认此路不通，如凭据复用失败、端口关闭）| unverified（未定，默认）。**它与 confidence 正交**：否定结论用 confidence=observed + outcome=blocked，才是正确标注。
```

### 1.5 worker 纪律（`agent/playbook.go:280` 附近）

把现有"record_fact 不算证据"的措辞对齐成新语义：

```
每条 record_fact 必须带 outcome：做成写 success，实测死路写 blocked，判断未定写 unverified。
攻击链只把 success 显示为阶段进度；blocked 会保留为实测线索但不会点亮阶段。
后渗透方向的命令回显仍须走 postex_cmd_record 收证（工件才可能 verified）；
record_fact 的 success 只代表"实测推进"，不等同于平台工件背书。
```

---

## 2. 读取侧：链只认 success，且成功优先

**文件 `report/postex_chain.go` `enrichFromFacts`（154 行起）**

### 2.1 查询加 outcome，排序改"成功优先 + id 升序"

```go
rows, err := d.Query(`SELECT id, payload::json->>'phase', payload::json->>'confidence',
  COALESCE(payload::json->>'outcome','unverified'), payload::json->>'summary'
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='confirmed'
ORDER BY CASE payload::json->>'outcome' WHEN 'success' THEN 0 ELSE 1 END, id ASC`, explorationID)
```

改动点：
- `COALESCE(...,'unverified')`：老 fact 无 outcome → 默认不点亮（安全侧）；
- `success` 排前：修掉 fact#442（失败，id 大）挤掉 fact#441（成功，id 小）的问题；
- `id ASC`：同极性取最早的，避免新鲜失败盖掉旧成功。

### 2.2 Scan 与过滤

```go
var id int64
var phase, confidence, outcome, summary sql.NullString
if err := rows.Scan(&id, &phase, &confidence, &outcome, &summary); err != nil {
	continue
}
if !confidence.Valid || confidence.String != "observed" {
	continue // inferred 不算进度
}
if outcome.String != "success" {
	continue // blocked/unverified 不点亮；实测线索展示另见第 4 节
}
```

### 2.3 存量数据迁移说明（必须写进 commit message）

老 fact 无 outcome 字段 → 全部按 unverified → 现有 task#26 的三格点亮（fact#450/455/442，均为失败结论）会**消失**。这是正确结果，不是回归。若希望平滑过渡，可在读取侧对无 outcome 的老 fact 做一次性启发式回填（否定特征：失败/受阻/未取得/不成立/不能/无可用/被拒/FAIL），但必须标记为过渡逻辑并设删除期限。

---

## 3. 映射侧：补全 phase 覆盖 + 根意图兜底

**文件 `report/postex_chain.go` `factPhaseToStep`（140 行起）**

### 3.1 补全方法论 phase 映射

按 task#26 实测分布补：

```go
var factPhaseToStep = map[string][]PostExStep{
	"cmdi":                 {PostExFoothold, PostExReliability},
	"sqli":                 {PostExFoothold, PostExReliability},
	"upload":               {PostExFoothold},
	"host-privesc":         {PostExPrivesc},
	"privilege-escalation": {PostExPrivesc},
	"credential-access":    {PostExCredential, PostExLateral},
	"lateral-movement":     {PostExLateral, PostExFoothold},
	"exfil":                {PostExExfil},
	"binary-exploit":       {PostExPrivesc, PostExFoothold},
	// --- 新增：task#26 暴露的缺口 ---
	"weak-cred":   {PostExCredential},          // 弱口令/空口令命中 → 凭据
	"ad-attack":   {PostExCredential, PostExLateral}, // AD 攻击 → 凭据或横向
	"persistence": {PostExFoothold},            // 持久化 → 立足点
	// 侦察类不映射后渗透步骤，明确留空（health 检查能区分"没配"和"不该配"）
	"subdomain":   {},
	"fingerprint": {},
}
```

完整 phase 清单应从 `db` 的 technique catalog 导出后对齐，不要手写猜测。

### 3.2 根意图空 phase 的根治

根因在 `agent/tools.go:2303-2312` —— fact 从 intent 继承 phase，根意图（planner 的任务总意图）无 phase，导致 fact#432/433/434 空 phase。

两条路（建议 1）：

1. **规划侧根治**：planner 派意图时必须带 phase（`agent/planner.go` 第 5 步的提示词加硬约束），根意图除外——但根意图不该产出后渗透事实，worker 应把结论挂到对应手法的子意图上。事实#432/433/434 是**血缘挂错**，应派专门意图重记。
2. **读取侧兜底**：`enrichFromFacts` 在 phase 空时从 summary 关键词推断（webshell/命令执行→foothold，注入/sqli→foothold）。启发式，会误判，仅作过渡。

### 3.3 reliability 定性（二选一）

- **删掉**：从 `PostExStep` 常量、labels、`steps` 数组、typescript union、前端图标里移除。最简单，且当前没有任何写入路径。
- **定义判据**：把"输入可靠性"定义为入口参数的可利用性验证（真假分叉成立、sleep 线性对应、PoC 可复算），由 `postex_cmd_record(phase=reliability)` 或 fact phase=reliability + outcome=success 点亮。需要 planner 的 phase 清单里有 reliability。

建议删掉，除非产品侧明确要这一格。

---

## 4. 展示侧：DTO 与前端区分进度/线索

### 4.1 DTO（`report/postex_chain.go` `PostExChainNode`，35 行起）

```go
Outcome string `json:"outcome,omitempty"` // success | blocked | unverified
```

`enrichFromFacts` 给 blocked 的 fact 也留一条"实测线索"记录（可选，见下）：

```go
// 在 outcome != success 的分支里，若该步仍为空且是 blocked，记一条 note 但不设 FactID：
if outcome.String == "blocked" && nodes[idx].FactID == 0 && nodes[idx].ArtifactID == 0 && nodes[idx].Note == "" {
	nodes[idx].Note = "实测到此路不通（点开 fact #" + fmt.Sprint(id) + " 看原因）"
}
```

### 4.2 前端类型（`web/src/lib/types.ts:2304`）

```ts
export interface PostexChainNode {
  // ...
  outcome?: "success" | "blocked" | "unverified";
}
```

### 4.3 前端渲染（`postex-chain.tsx`）

- `outcome === "success"` → 现有蓝圈 +「实测·点开看」，文案改「实测达成·点开看」；
- `outcome === "blocked"` → 灰圈带斜杠图标（如 `BanIcon`），Badge 写「此路不通」，`note` 可点开看 detail；
- `verification === "verified"` → 仍保持绿勾最高优先级（工件背书 > fact 进度）。

---

## 5. 验证

### 5.1 单测（`report/postex_chain_test.go` 追加）

1. `TestChainIgnoresBlockedFact`：造一条 outcome=blocked 的 observed fact，断言对应节点仍为空（FactID=0）。
2. `TestChainPrefersSuccessFact`：同一 phase 造 blocked（id 大）+ success（id 小），断言取到 success。
3. `TestChainOldFactWithoutOutcome`：造无 outcome 字段的老 fact，断言不点亮（安全侧）。
4. `TestChainEnrichesFromIntentPhase`：造带 phase 的 intent + 挂其上的 success fact，断言派生成功。

### 5.2 真库回归

```bash
set -a; . ./rapier.env; set +a
go run ./.audit/chain_audit   # task#26 修复后应：foothold 仍空（血缘挂错），privesc/credential/lateral 的失败点亮消失
```

预期变化（task#26）：

| 步 | 修复前 | 修复后 |
|---|---|---|
| foothold | 空 | 空（fact#432/433 血缘挂错，需按 3.2 根治） |
| privesc | fact#455（失败） | 空或改"此路不通"线索 |
| credential | fact#442（失败） | fact#441（成功，MySQL 明文）若补 outcome=success |
| lateral | fact#450（失败） | 空或改"此路不通"线索 |

### 5.3 编译与前端

```bash
go build ./...
go test ./agent ./report -run 'Fact|PostEx' -count=1
cd web && npx tsc --noEmit
```

---

## 6. 改动文件清单

| 文件 | 改动 |
|---|---|
| `agent/tools.go` | factItem 加 Outcome；normalizeOutcome；payload 写入；schema/提示 |
| `agent/playbook.go` | worker 纪律对齐 outcome 语义 |
| `agent/planner.go` | （可选）派意图必带 phase 的硬约束 |
| `report/postex_chain.go` | enrichFromFacts 读 outcome + 排序；映射表补全；DTO 加 Outcome |
| `report/postex_chain_test.go` | 4 个回归测试 |
| `web/src/lib/types.ts` | PostexChainNode 加 outcome |
| `web/src/app/(main)/function/tasks/detail/_tabs/postex-chain.tsx` | blocked 样式与文案 |
| `.audit/chain_audit/FINDINGS.md` | 修完后更新状态 |

保守估计：7 个文件，约 120 行改动 + 4 个测试。
