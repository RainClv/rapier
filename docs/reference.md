# 参考

> 工程参考：包地图、入口链路、API 索引、环境变量、前端工程、核对命令。

## 1. 代码包地图

Go module `github.com/RainClv/rapier`，Go 1.26.3。

### 入口

| 目录 | 用途 |
| :--- | :--- |
| `cmd/rapier` | 主后端单二进制；`backup`/`restore`/`verify` 子命令在启动前分流 |
| `cmd/implant` | C2 beacon，由 listener 注入 endpoint/key/pair code |

### 领域包

| 包 | 职责 |
| :--- | :--- |
| `pkg/agent` | goals / planner / worker / mainagent 与工具面 |
| `pkg/server` | HTTP/SSE API、引擎、调度与装配 |
| `pkg/db` | PostgreSQL 权威数据源 |
| `pkg/config` | 运行时配置，env 优先 |
| `pkg/intercept` | 工具调用拦截层，allow / deny / ask |
| `pkg/guard` | PreToolUse 审计 + 拦截评估，PostToolUse 失败归因 |
| `pkg/kb` | 离线知识库 A/B 双轨 + 增量情报层 |
| `pkg/report` | Markdown / CSV / DOCX / SARIF 报告渲染 |
| `pkg/traffic` | 请求录制代理（:8099）+ 出口自保护 |
| `pkg/evidence` | finding 证据快照库，内容寻址 |
| `pkg/notify` | 通知渠道与 fan-out |
| `pkg/c2server` | C2 listener handler |
| `pkg/llmpool` | LLM failover、健康计数与熔断 |
| `pkg/codeaudit` | 源码白盒审计确定性底座 |

### 基础包

| 包 | 职责 |
| :--- | :--- |
| `internal/norma` | 内置 agent-core SDK：llm / harness / tool / permission / memory / compaction / subagent / skill / transcript / mcp |
| `internal/backup` | 一键备份迁移 |
| `internal/c2` | C2 协议与 AES-GCM 信封 |
| `internal/execsandbox` | shell 执行后端切换（local / docker） |
| `internal/governance` | 审计链 HMAC、授权凭证、自治档位 |
| `internal/netguard` | 服务端主动 HTTP 地址策略 |

## 2. 启动链路

`cmd/rapier/main.go` 的 `run()` 顺序：

1. `backup`/`restore`/`verify` 子命令分流。
2. 解析 flag：`-addr`(:8091) / `-data`(BaseDir/data) / `-proxy`(127.0.0.1:8099)。
3. 注入 `BuildVersion`、启动日志捕获。
4. `selfupdate.Bootstrap()` 自更新引导/回滚。
5. `signal.NotifyContext` + `shutdownContext`。
6. `server.NewManager` → `selfupdate.Settle` → `server.New`。
7. `ListenAndServe`；等 ctx.Done 或 RestartRequested 退出。

退出码参与自更新协议：0 正常、75 请求重启、其他崩溃。

## 3. 关键链路索引

| 链路 | 入口 |
| :--- | :--- |
| 建任务 | `s.createTask` → `Manager.CreateTaskWithOptions` → `Scheduler.fireTaskCreates` |
| 引擎循环 | `Engine.Run` → `plannerLoop` + `workerLoop` |
| 规划 | `planner.Plan` 产出 intent 入 frontier |
| 执行 | `workerLoop.claimNext` → `runIntent` → `worker.Execute` |
| 写回 finding | `report_finding` → `FindingRecorder` 落库 → 唤醒 planner |
| 旁路问答 | `POST /api/side-questions` → `sidequestion.Service` → `/events` SSE |
| 备份 | `cmd/rapier` 子命令 → `internal/backup` |

## 4. API 索引

路由注册形如 `mux.HandleFunc("METHOD /api/path", handler)`，全部在 `pkg/server/*.go`。下表为 **285 条去重路径**，用下方命令现取。

| 前缀 | 条数 | 前缀 | 条数 |
| :--- | :--- | :--- | :--- |
| tasks | 56 | exploration | 27 |
| intercept | 18 | c2 | 15 |
| llm / agents | 各 14 | audit-tasks | 11 |
| skills | 9 | governance / conversations | 各 8 |
| workspace | 7 | tools / notify / kb / auth | 各 6 |
| traffic / tokens / task-archives / logs | 各 5 | visibility / update / settings / mcp / companies | 各 4 |
| chat / audit-reports / asset-intercept | 各 3 | task-templates / task-categories / storage / side-questions / knowledge / health / finding-templates / commands / assets | 各 2 |
| triggers / targets / stats / report / findings / audit / active | 各 1 | | |

核对命令：

```bash
grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go \
  | sed 's/HandleFunc("//;s/"$//' | awk '{print $NF}' \
  | grep '^/api/' | sort -u | wc -l
```

前端 API 客户端在 `web/src/lib/api.ts`，类型定义 `web/src/lib/types.ts`。

## 5. 环境变量速查

- **数据库**：`RAPIER_PG_DSN`、`RAPIER_PG_MIGRATE_DSN`、`RAPIER_CONFIG`
- **目录**：`RAPIER_SKILL_DIR`、`RAPIER_KNOWLEDGE_DIR`、`RAPIER_MEMORY_DIR`、`RAPIER_KB_BIG_DIR`、`RAPIER_KB_INTEL_DB`
- **LLM**：`RAPIER_LLM_PROVIDER`、`RAPIER_LLM_MODEL`、`RAPIER_LLM_BASE_URL`、`RAPIER_LLM_PROXY`、`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GEMINI_API_KEY`
- **安全**：`RAPIER_ALLOW_LOCAL`、`RAPIER_ALLOWED_HOSTS`、`RAPIER_SELF_PORTS`
- **执行**：`RAPIER_EXEC_BACKEND`、`RAPIER_DOCKER_IMAGE`、`RAPIER_DOCKER_NETWORK`
- **其他**：`RAPIER_BTW_MAX_OUTPUT_TOKENS`、`NVD_API_KEY`、`RAPIER_PLAYWRIGHT_MODULE`、`RAPIER_PLAYWRIGHT_CHANNEL`

配置示例只使用占位值：

```env
POSTGRES_PASSWORD=change-me-please
```

```text
postgres://user:pass@db.example.com:5432/rapier?sslmode=require
```

真实密码、API key、token 与密钥不得写入版本库。

## 6. 前端工程

- 技术栈：Next.js 16 + React 19 + TypeScript 5.9、Tailwind CSS 4、shadcn/radix、zustand、react-hook-form + zod、tanstack table、recharts、@xyflow/react、G6、biome。
- 路由组：`(main)`、`codeaudit`、`(auth)`、`profile`。
- 静态导出：`NEXT_EXPORT=1 next build` → `web/out` → `pkg/server/webui/dist` → `go:embed`。
- 侧栏四组：指挥 / 目标与证据 / 能力装配 / 风控与运维；顶部常驻工作台切换器。

## 7. 核对命令集

```bash
git describe --tags --always --dirty
ls skills | wc -l
find . -path ./web -prune -o -name '*.go' -print | wc -l
cat data/kb/big/rapier-big.meta

grep -rhoE 'HandleFunc\("[^"]+"' pkg/server/*.go \
  | sed 's/HandleFunc("//;s/"$//' | awk '{print $NF}' \
  | grep '^/api/' | sort -u | wc -l

grep -rhoiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db/schema.sql | sort -u | wc -l

go build ./...
go vet ./...
npm --prefix web run check
```

## 8. 工程约定

- PG 为唯一权威源，不往文件型旁路存储写权威状态。
- 重启即迁移：schema 幂等重跑。
- 密钥落可执行文件同目录：复制二进制部署时连同 `jwt.key` / `rapier_secret.key` / `initial_password` 一起。
- 配置示例只写占位值，真实凭据不入库。
- C2 前端导航已下线；后端 C2 路由与 `cmd/implant` 保留。
