# 能力

> 能力专项：双图记忆、四角色协作、工具与技能、知识库双轨、后渗透工作台、代码审计、报告导出。

## 1. 双图记忆

- **全局资产图**：跨任务真值库，存资产、凭据（加密）、已验证事实，按企业 / 域名 / IP / 子域名 / 应用 / 服务 / 接口分类，支持 Scope Lock。
- **每任务探索图**：`goal → intent → fact → finding` 血缘链，记录本任务推理与执行过程。
- 两图通过锚点相连：探索图里的 fact 引用资产图节点。
- 图变更（debounce）自动唤醒 planner。
- **共享 todolist**：规划待办按任务常驻，跨轮次推进多步利用链。

## 2. 四角色协作

| 角色 | 职责 |
| :--- | :--- |
| `goals` | 一次性目标分解：识别交付目标、抽取约束、登记最小资产范围 |
| `planner` | 唯一意图生成器；图变化后读路线、查资产、判目标，产出 intent |
| `worker ×N` | CAS 领单执行，写回 fact，不自造新方向 |
| `mainagent` | 人在环路：对话、@提及、`/btw` 旁路问答；只注入 hint 或高优先级意图 |

工具面按角色分层：`MainAgentTools()` / `PlannerTools()` / `WorkerTools()`。`auto` / `pentest` 是工具绑定分组，不是独立自主 agent。

## 3. 工具与技能体系

- **工具目录**：分层下发，deferred 按需检索；每次调用经 guard 审计、intercept 评估与失败归因。
- **内置工具**：文件 / ls / ripgrep / search、shell / pty、任务控制、webfetch / websearch、MCP 客户端。
- **技能目录**：107 个技能，覆盖 web / system / pwn / tradecraft / crypto / cloud / tooling / mobile / doctrine / ai；技能的 Vuln 索引被机械提取进 A 轨知识库。
- **MCP**：`pkg/mcphttp` 支持远程 Streamable HTTP 与旧版 SSE。

## 4. 知识库双轨

### A 轨：embed 小库

| 库 | 条目数 |
| :--- | :--- |
| 武器库 weapons | 40803 |
| Payload | 6693 |
| Nuclei | 11096 |
| MSF | 5057 |
| 漏洞索引 vulns | 107 |

检索 API：`SearchWeapons / FindCVE / SearchPayload / SearchNuclei / SearchMSF / SearchVulns / VulnsByCategory`。

### B 轨：外部大库

`rapier-big.db`（1.1GB，运行期只读，不进二进制）：

- CVE×CPE 约 310 万、CVE 参考约 136 万、OSV 约 172 万。
- 状态机 0 未尝试 / 1 尝试中 / 2 可用 / 3 不可用，并发安全。
- 候选目录优先级：`RAPIER_KB_BIG_DIR` → `<dataDir>/kb/big` → 其他 assets 位置。

### 增量情报层

叠在只读大库上的可写 SQLite（`intel.db`）：手动或批量导入，查询时增量优先，可重建不影响底座。

## 5. 后渗透工作台

- **C2 通道**：`pkg/c2server` 提供 checkin / heartbeat / task_poll / result；AES-GCM 加密信封 + pair code + token SHA256 + seq 防重放；`cmd/implant` 可交叉编译。C2 前端导航已下线，但后端能力与路由保留。
- **载荷纪律**：平台仅 Linux / Windows，只渲染不执行（`executed:false`），只接受目录内 shell id，IP / port 强校验。
- **执行权限档位**：

| 档位 | 含义 | 放行的工具面 |
| :--- | :--- | :--- |
| `safe` | 只读评估 | 不含 shell / 利用 / 主动工具 |
| `scan` | 扫描评估 | 加轻量扫描，仍不含 shell / 利用 |
| `active` | 主动验证 | 加 shell 与利用类，排除 postex 全套 |
| `full` | 完整（默认） | 全部工具面 |

档位是总闸，intercept 是细则，逐调用取交集。

## 6. 代码审计工作台

- **只产候选，不判定**：把源码 / SAST 原始输出转成结构化候选清单，不写库、不把候选直接升格 finding。判定仍走 `report_finding` 闸门。
- **两种后端**：内置正则规则包（`builtin`）与 Semgrep 一次性容器（`--network none`、只读挂载、内嵌规则）。
- **路径约束**：源码路径必须真实可读；拒绝对路径直给、拒 `..` 逃逸、拒符号链接逃逸；`exclude` 按相对路径前缀排除。
- **前端流水线**：发起审计 → 任务与进度 → 漏洞复核 → 审计报告。

## 7. 报告导出

| 格式 | 入口 | 说明 |
| :--- | :--- | :--- |
| Markdown | `Markdown` / `FindingsMarkdown` | 含流量证据块与复现步骤 |
| CSV | `FindingsCSV` | findings 表格 |
| DOCX | `FindingsDocx` | 确定性 OOXML |
| SARIF | `FindingsSARIF` | 静态分析标准格式 |
| ATT&CK | `MapATTACK` / `ATTACKMarkdown` | 战术映射 |

配套：证据快照内容寻址、报告 lint 门禁、证据 hash 校验。

## 8. 证据与验证等级

- **证据快照**：`pkg/evidence` 内容寻址（sha256）存 finding 证据。
- **验证等级派生**：由流量绑定、独立复测等工件派生，不采信模型自述。
- **审计关联链**：默认关闭；开启后按 `task/intent` 关联号把 run、模型调用、工具调用与审批串成哈希链。

## 9. 规模口径

```bash
ls skills | wc -l                                             # 技能数
grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go | sort -u | wc -l   # 去重 API 路径数
grep -rhoiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db/schema.sql | sort -u | wc -l  # 表数
cat data/kb/big/rapier-big.meta                               # 大库规模
```
