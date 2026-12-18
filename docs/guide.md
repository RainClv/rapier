# 指南

> 安装部署、配置、初始口令、启停、构建换装、备份恢复与排障。

## 1. 快速开始

### 一键安装

```bash
git clone https://github.com/RainClv/rapier.git
cd rapier
./scripts/install.sh
```

交互菜单：

- **选 1（Docker）**：检测并安装 Docker，生成 `.env`，`docker compose pull && up -d`，访问 `http://localhost:8091`。
- **选 2（本地编译）**：选已有 PostgreSQL 或用脚本起 `rapier-pg`，生成 `config.json`，构建前端并编译带 `embedui` 的单二进制。

### Docker Compose

```bash
cp .env.example .env
# 编辑 .env，设置 POSTGRES_PASSWORD
docker compose up -d
# → http://localhost:8091
```

`.env.example` 中的默认示例值为：

```env
POSTGRES_USER=rapier
POSTGRES_PASSWORD=change-me-please
POSTGRES_DB=rapier
```

`change-me-please` 只是占位示例，部署时应替换为自己的密码。`data/` 与 `skills/` 通过挂载持久化。

### 从源码编译

```bash
cd web && npm ci && npm run build:static
cd .. && rsync -a --delete web/out/ pkg/server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -o rapier ./cmd/rapier
./rapier
```

启动参数：

- `-addr :9000`：改 HTTP 端口
- `-proxy ""`：关闭流量代理
- `-data DIR`：指定数据目录

## 2. 配置

配置优先级：环境变量 > `config.json` > 可执行文件同级目录默认值。

### config.json

从 `config.example.json` 复制而来，只含两项：

- `database`：host / port / user / password / dbname / sslmode，或直接填 `dsn`。环境变量 `RAPIER_PG_DSN` 优先。
- `skill_dir`：`RAPIER_SKILL_DIR` > 此字段 > 可执行文件同级 `skills/`。

示例配置（占位值，不含真实凭据）：

```json
{
  "database": {
    "host": "127.0.0.1",
    "port": 5432,
    "user": "rapier",
    "password": "change-me-please",
    "dbname": "rapier",
    "sslmode": "disable"
  }
}
```

完整 DSN 示例：

```text
postgres://user:pass@db.example.com:5432/rapier?sslmode=require
```

### 关键环境变量

| 变量 | 用途 |
| :--- | :--- |
| `RAPIER_PG_DSN` | PostgreSQL 连接串（覆盖 config.json） |
| `RAPIER_PG_MIGRATE_DSN` | DDL 迁移专用连接串，用于数据库分权 |
| `RAPIER_CONFIG` | 指定 config.json 路径 |
| `RAPIER_SKILL_DIR` | 技能目录 |
| `RAPIER_KB_BIG_DIR` | B 轨大库目录 |
| `RAPIER_KB_INTEL_DB` | 增量情报层 SQLite 完整路径 |
| `RAPIER_LLM_PROVIDER` / `RAPIER_LLM_MODEL` / `RAPIER_LLM_BASE_URL` / `RAPIER_LLM_PROXY` | LLM 接入 |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` | API key，通过 `.env` 或页面配置，不写入版本库 |
| `RAPIER_ALLOW_LOCAL` | 允许本机地址作为目标；自身端口永不放开 |
| `RAPIER_ALLOWED_HOSTS` | 反向代理访问时的允许域名 |
| `RAPIER_EXEC_BACKEND` / `RAPIER_DOCKER_IMAGE` / `RAPIER_DOCKER_NETWORK` | shell 执行后端 |
| `NVD_API_KEY` | 增量情报从 NVD 拉取时的 key |

## 3. 初始口令与密钥

首次启动由后端生成，落在可执行文件同目录，权限 0600：

| 文件 | 内容 | 用途 |
| :--- | :--- | :--- |
| `initial_password` | 18 位随机口令 | 出厂账号 `rapier` 的初始口令，bcrypt 后写 settings 表 |
| `jwt.key` | 32 字符签名密钥 | 会话 JWT（HS256）签名 |
| `rapier_secret.key` | 32 字节 base64 | AES-256-GCM 主密钥 |

首次登录口令仅在本机同源页面回显；远程部署需从程序目录的 `initial_password` 文件读取。改密后旧会话失效。

## 4. 启动与停止

```bash
./start.sh                          # 前台
nohup ./start.sh > rapier.log 2>&1 & # 后台
./scripts/start-bg                  # tmux 后台挂起
./scripts/stop                      # 优雅停止
```

`start.sh` 按退出码决定重拉：0 正常退出、75 请求重启、其他崩溃退避重拉。

## 5. 构建与换装

```bash
./scripts/build.sh                       # 当前 OS/ARCH
./scripts/build.sh --target linux/amd64  # 指定目标
./scripts/build.sh --release             # 全平台 + zip + SHA256SUMS
```

关键环境变量：`RAPIER_OUTPUT` / `RAPIER_OUTPUT_DIR`、`RAPIER_BUILD_VERSION`、`RAPIER_COMPRESS`、`RAPIER_SKIP_FRONTEND=1`、`RAPIER_SKIP_NPM_CI=1`。

编译核心：

```bash
CGO_ENABLED=0 go build -tags embedui -trimpath \
  -ldflags "-s -w -buildid= -X main.version=V1.0.1" -o rapier ./cmd/rapier
```

静态前端变更后需 `npm run build:static` + 同步 dist；二进制仍显示旧界面时 `touch pkg/server/webui_embed.go && go clean -cache` 后带 `-a` 重编。

## 6. 备份与恢复

```bash
rapier backup  --out DIR [--run-dir DIR] [--data-dir DIR] [--dsn DSN] [--skip-db]
rapier restore --from DIR --run-dir DIR --data-dir DIR [--dsn DSN] [--force]
rapier verify  --from DIR
```

备份内容：`database.dump`、`files.tar.zst`、`manifest.json`、`checksums.json`。恢复前逐项校验摘要。

配套工具：

- `scripts/reset-password.sh`：重置管理员口令
- `scripts/db-least-privilege.sql`：数据库最小权限
- `scripts/sync-evidence`：证据目录 SHA-256 校验

## 7. 排障

| 现象 | 先查什么 |
| :--- | :--- |
| `dial tcp 127.0.0.1:5432 refused` | Docker daemon 与 postgres 容器健康状态 |
| 页面 401 / 登录态全失效 | `jwt.key` 是否与二进制同目录 |
| 加密字段解密失败 | `rapier_secret.key` 是否与备份时一致 |
| 健康通过后端口很快清空 | 是否用了 `nohup` 直接拉起；改用 `scripts/start-bg` |
| SSE 一直转圈 | 反向代理是否关闭 buffering |
| 大库不可用 | `RAPIER_KB_BIG_DIR` 是否指向含 `rapier-big.db` 的目录 |
| 前端返回旧界面 | `go:embed` 命中旧快照，按第 5 节清缓存重编 |

## 8. 运维可见性

- `GET /api/health` 返回服务版本与健康状态。
- `system/logs`、`system/approvals`、`system/intercept` 汇总事件、待审批与规则状态。
- 侧栏顶部可切换工作台：渗透测试平台与代码审计平台。
