# 概览

> 快速认识 RAPIER：定位、能力、架构与边界。

## 1. 定位

RAPIER 是 LLM 多 Agent 驱动的自主渗透测试与代码审计工作台。它把一次测试拆成目标分解、规划、执行、人在环路操舵四类角色，用两张图组织上下文：

- **全局资产图**：跨任务真值库，保存资产、凭据与已验证事实。
- **每任务探索图**：记录 `goal → intent → fact → finding` 血缘链。

规划、执行、写回、再唤醒构成闭环。验证等级由工件派生，不采信模型自述。平台自保护、出站隔离与证据门控是代码层能力。

RAPIER 面向隔离环境中的技术验证与代码研究。

## 2. 核心能力

| 能力 | 说明 |
| :--- | :--- |
| 双图架构 | 全局资产图保存跨任务真值；每任务探索图保存执行血缘 |
| 四角色协作 | `goals` 分解目标 → `planner` 生成意图 → `worker ×N` 领单执行 → `mainagent` 操舵 |
| 事件驱动闭环 | 图变更唤醒规划，worker CAS 领单，写回再次唤醒规划 |
| 共享 todolist | 多步利用链跨轮次常驻 |
| 证据门控与报告 | finding 必须带证据；支持 Markdown / CSV / DOCX / SARIF / ATT&CK 导出 |
| 过程级复用 | worker 可检索同任务其他 worker 的执行过程 |
| 模型池与旁路问答 | 全局池轮换、熔断、配额恢复；`/btw` 不打断主流程 |
| 工具与技能体系 | 离线知识库、107 个技能目录、MCP 客户端、拦截与审计 |
| 平台自保护与隔离 | 平台自身地址、环回与云元数据默认拒绝；可选 Docker 执行后端 |
| 审计关联链 | 默认关闭；开启后按 `task/intent` 关联号串联调用与审批 |
| 跨任务继承 | 来源任务可撤销，后续任务立即不可继承 |
| 执行权限档位 | safe / scan / active / full 四档 |
| 双工作台 | 渗透测试平台与代码审计平台，侧栏一键切换 |

## 3. 整体架构

```text
浏览器 (Next.js)
   │  HTTP / SSE :8091
   ▼
pkg/server  (Server / Manager / Engine)
   │
   ├── planner / worker×N / mainagent
   ├── guard / intercept / netguard / execsandbox
   ├── llmpool / llmrec / provider
   └── traffic / kb / report / notify / c2 / codeaudit
   │
   ▼
PostgreSQL：任务 / 探索图 / 资产 / finding / 规则 / 审计 / settings
   │
   ▼
data/：流量 SQLite / 证据快照 / 转录 / 会话 / 任务工件
知识库：A 轨 embed 小库 · B 轨 rapier-big.db · 增量 intel.db
```

- 单二进制 `cmd/rapier` 内嵌前端（`-tags embedui`）。
- PostgreSQL 是唯一权威数据源；`data/` 是旁路文件存储。
- 流量代理默认监听 `127.0.0.1:8099`。

## 4. 四角色闭环

1. **建任务**：`POST /api/tasks` 写 PG 任务行并建探索图存储。
2. **启动**：`Engine.Run` 标记 running，起 `plannerLoop` 与 N 个 `workerLoop`。
3. **规划**：planner 在图变化后产出 0..N 个 intent 入 frontier。
4. **执行**：worker 以 CAS 领一个 open intent，调用工具执行后写回 fact。
5. **写回 finding**：确认漏洞时通过 `report_finding` 落库，唤醒 planner 进入下一轮。

`goals` 是一次性目标分解器；`mainagent` 只观察并注入 hint 或高优先级意图。

## 5. 双工作台

| 工作台 | 入口 | 流水线 |
| :--- | :--- | :--- |
| 渗透测试平台 | `/dashboard`、`/function/*` | 建任务 → 四角色闭环 → 资产 / 漏洞 / 流量取证 → 报告 |
| 代码审计平台 | `/codeaudit/*` | 发起审计 → 扫描进度 → 候选复核 → 审计报告 |

代码审计只产候选不判定；判定仍走 `report_finding` 闸门。

## 6. 安全防线

| 层 | 机制 |
| :--- | :--- |
| 目标准入 | 平台自身端口与本机地址默认拒绝；域名即时解析防 DNS rebinding |
| 出站隔离 | 流量代理拨号前双层判定，自身端口永不放开 |
| 工具拦截 | intercept 规则 allow / deny / ask；ask 走人工审批 |
| 执行边界 | safe / scan / active / full 四档；可选 Docker 一次性容器 |
| 调用护栏 | guard Pre/Post 审计与失败归因 |
| 全局熔断 | Kill Switch + 爆炸半径上限，fail-closed |
| 治理 | 审计链 HMAC 签名、授权凭证、自治档位 |
| 会话安全 | 同源校验 + CSRF 防护 |

## 7. 数据与知识库

**数据存储**：PostgreSQL 存任务、探索图、资产、findings、规则、审计、settings。`data/` 存旁路文件。

**知识库双轨**：

- **A 轨**：embed 进二进制的四张小库与漏洞索引，全内存倒排。
- **B 轨**：外部 `rapier-big.db`，运行期只读打开。
- **增量情报层**：叠在只读大库上的可写 SQLite。

## 8. 边界

- 不采信模型自述：验证等级从工件派生。
- 不默认打本机：自保护是代码层硬规则。
- 候选不等于漏洞：代码审计只产候选。
- 权威与旁路分离：PG 是唯一真值源。
