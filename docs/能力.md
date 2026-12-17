# 能力

> 能力专项：双图记忆、四角色协作、工具与技能、知识库双轨、后渗透工作台、报告导出。

## 1. 双图记忆

RAPIER 用两张图组织上下文，解决长任务里"代理忘了前面做了什么"：

- **全局资产图**：跨任务真值库，存资产、凭据（加密）、已验证事实，由所有任务共享。资产按企业/域名/IP/子域名/应用/服务/接口分类，支持 Scope Lock。
- **每任务探索图**：`goal → intent → fact → finding` 的血缘链，记录本任务全部推理与执行过程。

两图通过锚点相连：探索图里的 fact 引用资产图节点。图变更（debounce）自动唤醒 planner，形成事件驱动闭环。

**共享 todolist**：规划待办按任务常驻，跨轮次推进有依赖的多步利用链，避免重复和错序。worker 失败重派时，同方向若仍留在 running 视图会被去重拦截，需先让它出视图或改成机理不同的方向。

## 2. 四角色协作

| 角色 | 定义位置 | 职责 |
| :--- | :--- | :--- |
| `goals` | `pkg/agent/goals.go` | 一次性目标分解：识别最终交付目标、用 `set_constraints` 抽操作约束、`add_task_scope` 登记最小资产范围、`set_goals` 提交 |
| `planner` | `pkg/agent/planner.go` | 唯一意图生成器；图变化后读路线/查资产/判目标，产出 0..N 个 intent 入 frontier |
| `worker ×N` | `pkg/agent/worker.go` | 以 CAS 领一个 intent，用真实工具执行（Bash 经录制代理），写回 fact，然后停；不生成新方向 |
| `mainagent` | `pkg/agent/mainagent.go` | 人在环路接口：对话、@提及、`/btw` 旁路问答；只观察并注入 hint 或高优先级意图，不跑自主循环 |

工具面按角色分层（`pkg/agent/toolcatalog.go` 把三者映射成 agent key）：`MainAgentTools()` / `PlannerTools()` / `WorkerTools()`。另有 `auto` / `pentest` 作为工具绑定分组，不是独立自主 agent。

**旁路问答 `/btw`**：`POST /api/side-questions` → `sidequestion.Service` → `/events` SSE → `/cancel`。一次 completion 只读回答，无 harness/工具/transcript，不打断主流程。

## 3. 工具与技能体系

- **工具目录**：分层下发，deferred 按需检索（`internal/norma/tool`）；每次调用经 guard 审计、intercept 规则评估、失败归因。
- **内置工具**：文件/ls/ripgrep/search、shell/pty、任务控制、webfetch/websearch、MCP 客户端等，定义在 `internal/norma/tool` 与 `pkg/agent/tools.go`。
- **技能目录**：107 个技能，覆盖 web / system / pwn / tradecraft / crypto / cloud / tooling / mobile / doctrine / ai 十类，存 `skills/`，由 `RAPIER_SKILL_DIR` 或同级目录发现。技能的 Vuln 索引被机械提取进 A 轨知识库。
- **MCP**：`pkg/mcphttp` 支持远程 Streamable HTTP 与旧版 SSE 两种传输。

## 4. 知识库双轨

### A 轨：embed 小库

四张小库与漏洞索引 embed 进二进制，`//go:embed data/*.jsonl.gz`，全内存倒排索引，首次加载解压数百毫秒：

| 库 | 条目数 |
| :--- | :--- |
| 武器库 weapons | 40803 |
| Payload | 6693 |
| Nuclei | 11096 |
| MSF | 5057 |
| 漏洞索引 vulns | 107 |

检索 API：`SearchWeapons / FindCVE / SearchPayload / SearchNuclei / SearchMSF / SearchVulns / VulnsByCategory` 等（`pkg/kb/kb.go`）。

### B 轨：外部大库

`rapier-big.db`（1.1GB，运行期只读，不进二进制）：

- CVE×CPE 约 310 万、CVE 参考约 136 万、OSV 约 172 万。
- 状态机 0 未尝试 / 1 尝试中 / 2 可用 / 3 不可用，并发安全；自动发现失败只降级，不影响 A 轨。
- 候选目录优先级：`RAPIER_KB_BIG_DIR` → `<dataDir>/kb/big` → 其他 assets 位置。
- 查询层：`BigByCVE / BigByProduct / BigRefs / BigOsvByCVE / BigOsvByPackage` 等，结果经 `AggregateImpact / CompactRefs` 整形省 token。

### 增量情报层

叠在只读大库上的可写 SQLite（`intel.db`，`RAPIER_KB_INTEL_DB` 可覆盖路径）：

- 手动新增/编辑单条情报，或批量导入 JSON。
- 查询时增量优先，随时可重建不影响底座。
- 前端情报页支持从 NVD / OSV 检查更新并写入（需 `NVD_API_KEY`）。

## 5. 后渗透工作台

- **C2 通道**：`pkg/c2server` 提供 checkin/heartbeat/task_poll/result，AES-GCM 加密信封 + pair code + token SHA256 + seq 防重放，自动登记 postex_session 与收证；`/c2/` 前缀绕平台 JWT。`cmd/implant` 是可交叉编译的 beacon，由 listener 注入 endpoint/key。
- **载荷纪律**：平台仅 Linux/Windows，只渲染不执行（`executed:false`），只接受目录内 shell id，IP/port 强校验。
- **执行权限档位**（`pkg/db/execmode.go` + `pkg/server/execmode.go`）：

  | 档位 | 含义 | 放行的工具面 |
  | :--- | :--- | :--- |
  | `safe` | 只读评估 | 不含 shell / 利用 / 主动工具 |
  | `scan` | 扫描评估 | 加子域名枚举等轻量扫描，仍不含 shell / 利用 |
  | `active` | 主动验证 | 加 shell 与利用类，排除 postex 全套 |
  | `full` | 完整（默认） | 全部工具面 |

  档位是总闸，intercept 是细则，逐调用取交集。可选 Docker 后端把 shell 关进一次性容器（`RAPIER_EXEC_BACKEND=docker`）。

- **爆炸半径**：全局 Kill Switch + 高风险调用数 / 出站请求数 / 窗口时长上限，fail-closed。

## 6. 报告导出

`pkg/report` 提供确定性渲染（不依赖外部转换器）：

| 格式 | 入口 | 说明 |
| :--- | :--- | :--- |
| Markdown | `Markdown` / `FindingsMarkdown` | 含流量证据块与复现步骤，可带截图 |
| CSV | `FindingsCSV` | findings 表格 |
| DOCX | `FindingsDocx` | 确定性 OOXML，把确认过的 Markdown 详细报告转 Word（标题/段落/列表/代码块/截图） |
| SARIF | `FindingsSARIF` | 静态分析标准格式 |
| ATT&CK | `MapATTACK` / `ATTACKMarkdown` | 战术映射 |

配套：`RenderTrafficShot` 生成报文截图 PNG，`LintFindingReport` 检查证据引用做报告门禁，`snapshot` 管线对报告证据做 hash 校验。HTML 由前端渲染，`pkg/report` 不直接产 HTML 文件。

## 7. 证据与验证等级

- **证据快照**：`pkg/evidence` 内容寻址（sha256）存 finding 证据，独立于易失流量。
- **验证等级派生**：finding 的验证等级由流量绑定、独立复测等工件派生，不采信模型自述。`validate_finding` / `finding_retest` 等 host 工具做确定性判定。
- **审计关联链**：默认关闭；开启后按 `task/intent` 关联号把 run、模型调用、工具调用与审批串成哈希链，配合流量对账发现孤儿请求，只承诺"篡改可发现"。

## 8. 规模口径（核对命令）

数字随版本增长，以实测为准：

```bash
ls skills | wc -l                                             # 技能数
grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go | sort -u | wc -l   # 去重 API 路径数
grep -rhoiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db | sort -u | wc -l  # 表数
cat data/kb/big/rapier-big.meta                               # 大库规模
```
