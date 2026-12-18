# 指南

> 上手使用：安装部署、配置、启停、构建换装、备份恢复与排障。

## 1. 快速开始

### 方式一：一键安装脚本

```bash
./scripts/install.sh
```

交互式菜单：

- **选 1（Docker）**：检测并安装 Docker，生成 `.env`（随机数据库密码与 API key），`docker compose pull && up -d`，访问 `http://localhost:8091`。
- **选 2（本地编译）**：选已有 PostgreSQL 或用脚本起 `rapier-pg`（16-alpine），生成 `config.json`，检查 Go ≥ 1.26，有 npm 则构建前端并编译带 `embedui` 的单二进制，最后前台启动 `./rapier`。

### 方式二：Docker Compose

```bash
cp .env.example .env      # 必填 POSTGRES_PASSWORD
docker compose up -d
# → http://localhost:8091
```

compose 起两个服务：`postgres`（16-alpine，卷 `pgdata`）与 `rapier`（镜像 `RAPIER_TAG`，挂载 `./data` 与 `./skills`）。

### 方式三：从源码编译

```bash
cd web && npm ci && npm run build:static   # 生成 web/out
cd .. && rsync -a --delete web/out/ pkg/server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o rapier ./cmd/rapier
./rapier                                   # 默认 :8091 + 代理 127.0.0.1:8099
```

启动参数：`-addr :9000` 改端口，`-proxy ""` 关闭流量代理，`-data DIR` 指定数据目录（默认可执行文件同级 `data/`）。

## 2. 配置

配置优先级：环境变量 > `config.json` > 可执行文件同级目录默认值。

### config.json

从 `config.example.json` 复制而来，只含两项：

- `database`：host / port / user / password / dbname / sslmode，或直接填 `dsn`（非空时忽略分字段）。环境变量 `RAPIER_PG_DSN` 优先于此文件。
- `skill_dir`：`RAPIER_SKILL_DIR` > 此字段 > 可执行文件同级 `skills/`。

LLM 等运行时配置在应用内页面设置，或走环境变量。

### 关键环境变量

| 变量 | 用途 |
| :--- | :--- |
| `RAPIER_PG_DSN` | PostgreSQL 连接串（覆盖 config.json） |
| `RAPIER_PG_MIGRATE_DSN` | DDL 迁移专用连接串，用于数据库分权 |
| `RAPIER_CONFIG` | 指定 config.json 路径 |
| `RAPIER_SKILL_DIR` | 技能目录 |
| `RAPIER_KNOWLEDGE_DIR` | 独立语料库 knowledge/ 路径 |
| `RAPIER_MEMORY_DIR` | 记忆目录 |
| `RAPIER_KB_BIG_DIR` | B 轨大库 `rapier-big.db` 所在目录 |
| `RAPIER_KB_INTEL_DB` | 增量情报层 SQLite 完整路径 |
| `RAPIER_LLM_PROVIDER` / `RAPIER_LLM_MODEL` / `RAPIER_LLM_BASE_URL` / `RAPIER_LLM_PROXY` | LLM 接入 |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` | 各家 API key |
| `RAPIER_LLM_CALL_TIMEOUT` / `RAPIER_LLM_IDLE_TIMEOUT` | 调用与空闲超时护栏 |
| `RAPIER_ALLOW_LOCAL` | 允许本机地址作为目标（1 放行；自身端口永不放开）。兼容旧名 `RAPIER_EGRESS_ALLOW_LOCAL` / `RAPIER_ALLOW_LOCAL_TARGETS` |
| `RAPIER_ALLOWED_HOSTS` | 反向代理访问时的允许域名，多个逗号分隔 |
| `RAPIER_EXEC_BACKEND` / `RAPIER_DOCKER_IMAGE` / `RAPIER_DOCKER_NETWORK` | shell 执行后端（local / docker） |
| `RAPIER_SELF_PORTS` | 覆盖默认自身端口（8091 / 8099） |
| `NVD_API_KEY` | 增量情报从 NVD 拉取时的 key |

完整键名见 `.env.example` 与 `pkg/config/config.go`。

## 3. 初始口令与密钥

三者都在**首次启动时由后端生成**，落在可执行文件同目录，权限 0600，不是脚本产物：

| 文件 | 内容 | 用途 |
| :--- | :--- | :--- |
| `initial_password` | 18 位随机口令 | 出厂默认账号 `rapier` 的初始口令，bcrypt 后写 settings 表，不回显明文 |
| `jwt.key` | 32 字符签名密钥 | 会话 JWT（HS256）签名 |
| `rapier_secret.key` | 32 字节 base64 | AES-256-GCM 主密钥，加密平台登录态/API token（密文带 `enc:v1:` 前缀） |

首次登录口令仅在**本机同源**页面上回显；远程部署需从程序目录的 `initial_password` 文件读取。改密后初始口令文件保留作审计，会话密钥轮换使旧会话失效。

## 4. 启动与停止

### 前台守护（start.sh）

```bash
./start.sh                          # 前台
nohup ./start.sh > rapier.log 2>&1 & # 后台
./start.sh -addr :9000              # 参数透传
```

`start.sh` 是 Linux/macOS/Docker 的 ENTRYPOINT，按退出码决定重拉：0 正常退出、75 请求重启（页面一键更新/回滚）、其他崩溃按 1→2→4…最多 60s 退避。若根目录有 `.env`，它调用 `scripts/build-envfile.py` 生成 `rapier.env` 并 source。

### tmux 后台挂起（start-bg / stop）

```bash
./scripts/start-bg    # tmux 会话 rapier 托管，健康检查通过后返回
./scripts/stop        # SIGTERM 优雅关闭，15s 未退才 SIGKILL
```

`start-bg` 刻意不做守护和自动重拉。`stop` 用 lsof 盯 8091；硬杀会让在途意图停留 running，下次启动自动重置为 open。当前开发实例即用此方式托管，日志在 `data/rapier-restart.log`。

### 开发模式

```bash
./scripts/dev.sh      # 后端 go run + 前端 next dev（:3000，/api 反代到 :8091）
```

## 5. 构建与换装

### build.sh

```bash
./scripts/build.sh                       # 当前 OS/ARCH
./scripts/build.sh --target linux/amd64  # 指定单目标
./scripts/build.sh --release             # 全平台 + zip + SHA256SUMS
```

关键环境变量：`RAPIER_OUTPUT` / `RAPIER_OUTPUT_DIR`（默认 dist）、`RAPIER_BUILD_VERSION`、`RAPIER_COMPRESS`（off/auto/required）、`RAPIER_SKIP_FRONTEND=1`（复用已有 `webui/dist`）、`RAPIER_SKIP_NPM_CI=1`。

编译核心：`CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags "-s -w -buildid= -X main.version=<ver>" -o rapier ./cmd/rapier`。版本来自 `git describe --tags --always --dirty`。

归档（--release）含二进制 + `start.sh`/`start.bat` + `skills/` + `config.example.json` + `README.md`。单目标构建还会把 `skills/` 和 `start.sh` 拷到二进制同级——缺了会导致技能列表为空、无法自动重拉、密钥分裂。

前端 embed 实现在 `pkg/server/webui_embed.go`（`//go:embed all:webui/dist`）。重新生成前端后二进制仍返回旧界面时，需 `touch pkg/server/webui_embed.go && go clean -cache` 再带 `-a` 重编——`go:embed` 会命中旧快照。

### update.sh

```bash
./scripts/update.sh   # 菜单：1 Docker / 2 本地编译
```

**重启即迁移**：rapier 每次启动幂等重跑 `schema.sql`（含 ADD COLUMN / CREATE INDEX IF NOT EXISTS），无需手动跑 migration。`pgdata` / `./data` / `./skills` 数据卷不受更新影响。

## 6. 备份与恢复

主通道是二进制子命令（`cmd/rapier` 在启动前分流），不是脚本：

```bash
rapier backup  --out DIR [--run-dir DIR] [--data-dir DIR] [--dsn DSN] [--pg-dump PATH] [--skip-db]
rapier restore --from DIR --run-dir DIR --data-dir DIR [--dsn DSN] [--pg-restore PATH] [--force]
rapier verify  --from DIR
```

备份内容：`database.dump`（pg_dump custom）+ `files.tar.zst`（密钥、流量 CA、状态数据）+ `manifest.json` + `checksums.json`。恢复前强制逐项校验摘要；密码只走 PGPASSWORD。恢复完成后停服→恢复→再启动以执行幂等 schema 校准。

配套工具：

- `scripts/reset-password.sh`：本地（psql 直连）/ docker（进 postgres 容器）两种模式，用 pgcrypto 在库内 upsert bcrypt 口令并写 `auth.revoke_before` 使旧会话立即失效，无需重启。
- `scripts/db-least-privilege.sql`：以迁移角色执行，建运行角色并授予最小 DML 权限，兜底断言无 SUPERUSER/CREATEDB/CREATEROLE。
- `scripts/sync-evidence`：换装/迁移前后做证据目录双向 SHA-256 校验补齐。

## 7. 排障

| 现象 | 先查什么 |
| :--- | :--- |
| `dial tcp 127.0.0.1:5432 refused` | Docker daemon 与 postgres 容器健康状态 |
| 页面 401 / 登录态全失效 | 二进制是否被复制到新目录，`jwt.key` 是否同目录 |
| 加密字段解密失败 | `rapier_secret.key` 是否与备份时一致 |
| 健康通过后端口很快清空 | 是否用了 `nohup`；改用 `scripts/start-bg` 或 `start.sh` |
| SSE 一直转圈 | 反向代理是否关闭 buffering，是否长连接超时 |
| stats 与列表不一致 | 是否遗留 mock 路由或未清理的代理规则 |
| 大库不可用 | `RAPIER_KB_BIG_DIR` 是否指向含 `rapier-big.db` 的目录，重启服务 |
| 前端返回旧界面 | `go:embed` 命中旧快照，按第 5 节清缓存重编 |

## 8. 运维可见性

- `GET /api/health` 返回服务版本与健康状态。
- 前端 `system/logs`、`system/approvals`、`system/governance` 页面汇总事件、待审批与治理状态。
- 侧栏顶部可切换工作台：渗透测试平台（`/dashboard`）与代码审计平台（`/codeaudit`）；代码审计的源码路径须在服务端可读，扫描规则随二进制离线发布。
