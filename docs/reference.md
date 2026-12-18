# 参考

> 工程参考：包地图、入口与链路、API 索引、环境变量、核对命令。

## 1. 代码包地图

Go module `github.com/RainClv/rapier`，Go 1.26.3。

### 入口（cmd/）

| 目录 | 用途 |
| :--- | :--- |
| `cmd/rapier` | 主后端单二进制；`backup`/`restore`/`verify` 子命令在启动前分流 |
| `cmd/implant` | C2 beacon，由 listener 注入 endpoint/key/pair code，仅依赖标准库 + `internal/c2` |

### 领域包（pkg/）

| 包 | 职责 |
| :--- | :--- |
| `pkg/agent` | LLM 驱动的 planner / worker / mainagent + 全部工具面 |
| `pkg/server` | HTTP/SSE API、引擎（plannerLoop/workerLoop）、调度与装配 |
| `pkg/db` | PostgreSQL 权威数据源；任务、探索图、资产、findings、intercept、审计、settings |
| `pkg/config` | 运行时配置，env 优先（`BaseDir` / `PostgresDSN` / `SkillDir`） |
| `pkg/intercept` | 工具调用拦截层，规则存 DB，allow/deny/ask 三动作 |
| `pkg/guard` | 安全边界：PreToolUse 审计 + 拦截评估，PostToolUse 失败归因 |
| `pkg/wafcore` | 纯判定层「响应 → 拦截形态」 |
| `pkg/evasioncore` | 纯判定层「检测事件 → 对抗是否有效」 |
| `pkg/kb` | 离线知识库 A/B 双轨 + 增量情报层 |
| `pkg/report` | Markdown / CSV / DOCX / SARIF 报告渲染与证据校验 |
| `pkg/traffic` | 请求录制代理（:8099）+ 出口自保护 |
| `pkg/evidence` | finding 证据快照库，内容寻址 |
| `pkg/notify` | 钉钉/企微/飞书/Telegram/邮件/Webhook 推送 + 出站 SSRF 防护 |
| `pkg/c2server` | C2 listener handler，加密信封 + pair code + 防重放 |
| `pkg/llmpool` | LLM failover 轮询、健康计数与熔断 |
| `pkg/llmrec` | LLM 调用记录与 token 计费 |
| `pkg/selfupdate` | 页面一键更新、staged 交换与回滚 |
| `pkg/sidequestion` | `/btw` 旁路问题捕获 |
| `pkg/mcphttp` | 远程 MCP 客户端（Streamable HTTP / SSE） |
| `pkg/codeaudit` | 源码白盒审计确定性底座：内置规则 / Semgrep 容器扫描、候选清单、补丁 diff 扫描 |
| `pkg/enrich` | 引擎侧资产自动补全 |

### 基础包（internal/）

| 包 | 职责 |
| :--- | :--- |
| `internal/norma` | 内置 agent-core SDK（vendored）：llm / harness / tool / permission / memory / compaction / subagent / skill / transcript / mcp 等 |
| `internal/corrctx` | 流量关联 ID 跨层传递 |
| `internal/backup` | 一键备份迁移，`backup`/`restore`/`verify` 实现 |
| `internal/c2` | C2 协议：消息结构、AES-GCM 信封、jitter |
| `internal/execsandbox` | shell 执行后端切换（local / docker） |
| `internal/governance` | 审计链 HMAC、授权凭证、自治档位、抗审批疲劳 |
| `internal/netguard` | 服务端主动 HTTP 的地址策略（拒环回/元数据，放行 RFC1918） |
| `internal/toolconv` | JSON tool helpers |

> 说明：`internal/norma/permission` 定义 allow/deny/ask 与 6 种 Mode，RAPIER agent 实际以 `ModeBypass` 运行，真正的门控在 guard / intercept / execmode。

## 2. 启动链路

`cmd/rapier/main.go` 的 `run()` 顺序：

1. `backup`/`restore`/`verify` 子命令分流 → `internal/backup.Main`
2. 解析 flag：`-addr`(:8091) / `-data`(BaseDir/data) / `-proxy`(127.0.0.1:8099)
3. 设置 `BuildVersion`、启动日志捕获
4. `selfupdate.Bootstrap()` 自更新引导/回滚
5. `signal.NotifyContext` + `shutdownContext`（cancel cause 传给所有 agent）
6. `server.NewManager(dataDir, proxy)` → `selfupdate.Settle()` → `server.New(...)`
7. `ListenAndServe`；等 ctx.Done 或 `RestartRequested()` 退出

退出码参与自更新协议（0 正常、75 请求重启、其他崩溃）。

## 3. 关键链路索引

| 链路 | 入口 |
| :--- | :--- |
| 建任务 | `pkg/server` `s.createTask` → `Manager.CreateTaskWithOptions` → `Scheduler.fireTaskCreates` |
| 引擎循环 | `Engine.Run` → `plannerLoop` + `workerLoop` + `startDeadlineCoordinator` |
| 规划 | `planner.Plan`（`pkg/agent/planner.go`）产出 intent 入 frontier |
| 执行 | `workerLoop.claimNext`（Frontier+ClaimIntent CAS）→ `runIntent` → `worker.Execute` |
| 写回 finding | `report_finding` tool → `FindingRecorder`（host 注入）落库 → 唤醒 planner |
| 旁路问答 | `POST /api/side-questions` → `sidequestion.Service` → `/events` SSE |
| 报告生成 | `pkg/server/orchestration.go hostTools()` 挂证据工具 → `pkg/report` 渲染 |
| 备份 | `cmd/rapier` 子命令 → `internal/backup` |

## 4. API 索引

路由注册形如 `mux.HandleFunc("METHOD /api/path", handler)`，全部在 `pkg/server/*.go`。下表为 **285 条去重路径**（同一路径多方法算一条），用下方命令现取，增删路由后照此刷新：

| 前缀 | 条数 | 前缀 | 条数 |
| :--- | :--- | :--- | :--- |
| tasks | 56 | exploration | 27 |
| intercept | 18 | c2 | 15 |
| llm / agents | 各 14 | audit-tasks | 11 |
| skills | 9 | governance / conversations | 各 8 |
| workspace | 7 | tools / notify / kb / auth | 各 6 |
| traffic / tokens / task-archives / logs | 各 5 | visibility / update / settings / mcp / companies | 各 4 |
| chat / audit-reports / asset-intercept | 各 3 | | |
| task-templates / task-categories / storage / side-questions / knowledge / health / finding-templates / commands / assets | 各 2 | triggers / targets / stats / report / findings / audit / active | 各 1 |

核对命令：

```bash
grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go \
  | sed 's/HandleFunc("//;s/"$//' | awk '{print $NF}' \
  | grep '^/api/' | sort -u | wc -l
```

按一级前缀分组（直接产上表计数，`-t` 列在左、`-u` 列在右）：

```bash
grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go \
  | sed 's/HandleFunc("//;s/"$//' | awk '{print $NF}' \
  | grep '^/api/' | sort -u | awk -F/ '{print $3}' \
  | sort | uniq -c | sort -k1,1nr -k2,2
```

前端 API 客户端在 `web/src/lib/api.ts`，类型定义 `web/src/lib/types.ts`；`/api/*` 由 `next.config.mjs` rewrites 反代到 Go 后端。

## 5. 环境变量速查

完整清单见 [指南 · 配置](guide.md#2-配置) 与 `.env.example`。运行时由代码读取的主要前缀：

- **数据库**：`RAPIER_PG_DSN`、`RAPIER_PG_MIGRATE_DSN`、`RAPIER_CONFIG`
- **目录**：`RAPIER_SKILL_DIR`、`RAPIER_KNOWLEDGE_DIR`、`RAPIER_MEMORY_DIR`、`RAPIER_KB_BIG_DIR`、`RAPIER_KB_INTEL_DB`
- **LLM**：`RAPIER_LLM_PROVIDER`、`RAPIER_LLM_MODEL`、`RAPIER_LLM_BASE_URL`、`RAPIER_LLM_PROXY`、`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GEMINI_API_KEY`、`RAPIER_LLM_CALL_TIMEOUT`、`RAPIER_LLM_IDLE_TIMEOUT`
- **安全**：`RAPIER_ALLOW_LOCAL`、`RAPIER_ALLOWED_HOSTS`、`RAPIER_SELF_PORTS`
- **执行**：`RAPIER_EXEC_BACKEND`、`RAPIER_DOCKER_IMAGE`、`RAPIER_DOCKER_NETWORK`
- **其他**：`RAPIER_BTW_MAX_OUTPUT_TOKENS`、`NVD_API_KEY`、`RAPIER_PLAYWRIGHT_MODULE`、`RAPIER_PLAYWRIGHT_CHANNEL`

由 `scripts/build-envfile.py` 从 `.env` 白名单生成、source 给本地二进制的只有：`RAPIER_PG_DSN`、`RAPIER_SKILL_DIR`、`RAPIER_KNOWLEDGE_DIR`、`RAPIER_ALLOW_LOCAL`、超时两项，权限 0600。compose 专用键（如 `RAPIER_TAG`、`RAPIER_LLM_*`）不带进本地二进制。

## 6. 前端工程

- 技术栈：Next.js 16 + React 19 + TypeScript 5.9、Tailwind CSS 4、shadcn/radix、zustand、react-hook-form + zod、tanstack table、recharts、@xyflow/react、G6、biome。
- 路由组：`web/src/app/(main)`（dashboard / chat / function / knowledge / skill-atlas / skills / system）、`codeaudit`（代码审计工作台）与 `(auth)`（login / setup / change-password / select-mode）。
- 侧栏四组导航：指挥（总览 / 任务 / 对话）· 目标与证据（资产 / 漏洞 / 流量）· 能力装配（模型与 Agent / 工具链 / 知识与情报）· 风控与运维（审批中心 / 风控与规则 / 通知推送 / 系统日志 / 系统配置）；侧栏顶部常驻工作台切换器（渗透测试平台 / 代码审计平台）。C2 已从导航下线（`/function/c2` 无页面文件，访问重定向总览），但后端 C2 路由（18 条）与 `cmd/implant` 仍保留。
- `function/` 页面：资产、检查清单、命令、漏洞发现、情报、LLM 记录、任务、流量、工作台；侧栏按「指挥 / 目标与证据」两组收纳高频入口，其余作为兼容路由保留。C2 旧路由已无页面内容。
- `system/` 页面：agents、approvals、governance、intercept、llm、logs、mcp、notify、settings、skills、tools。
- 静态导出：`NEXT_EXPORT=1 next build` → `web/out` → `pkg/server/webui/dist` → `go:embed`。

## 7. 核对命令集

```bash
# 版本与规模
git describe --tags --always --dirty
ls skills | wc -l                                              # 技能数
find . -path ./web -prune -o -name '*.go' -print | wc -l       # Go 源文件数
cat data/kb/big/rapier-big.meta                                # 大库规模与路径

# API 路径数（第 4 节命令）
# 表数
grep -rhoiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db/schema.sql | sort -u | wc -l   # 当前 86

# 构建与静态检查
go build ./...
go vet ./...
npm --prefix web run check                                     # 需先 npm ci
```

## 8. 工程约定

- **PG 为唯一权威源**：不要往文件型旁路存储写权威状态。
- **重启即迁移**：schema 幂等重跑，无需手动 migration。
- **密钥落可执行文件同目录**：复制二进制部署时要连同 `jwt.key` / `rapier_secret.key` / `initial_password` 一起，否则会话失效或解密失败。
- **技能与 launcher 同级**：部署目录需有 `skills/` 与 `start.sh`，否则技能列表为空、无法自动重拉。
- **测试代码**：磁盘 38 个 `*_test.go`（4 个纳入版本跟踪），`go test ./...` 与隔离库脚本验证；评测 CLI 非产品组件。
