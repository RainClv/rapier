# 版本号管理规范

> 适用于 RAPIER 后续功能迭代、修复发布与文档同步。当前版本：V1.0.1。

## 1. 版本号规则

采用 SemVer 风格：`MAJOR.MINOR.PATCH`

| 类型 | 触发条件 | 示例 |
| :--- | :--- | :--- |
| PATCH | 修复缺陷、文档修正、构建脚本修正、无新增功能 | `1.0.1 → 1.0.2` |
| MINOR | 新增功能、模块能力扩展、界面新增入口、API 新增非破坏性字段 | `1.0.1 → 1.1.0` |
| MAJOR | 不兼容变更、数据模型破坏性调整、重大架构重构、工作台入口重构 | `1.0.1 → 2.0.0` |

版本号只从 `web/package.json` 的 `version` 字段读取；文档中的 `V1.0.1` 是展示形式。

## 2. 发布前同步清单

升版本时按顺序执行：

1. **更新版本号源**
   - 修改 `web/package.json` 的 `version`
   - 示例：`1.0.1` → `1.1.0`

2. **同步文档文本**
   - `README.md`：顶部标语、编译命令 `-ldflags -X main.version=Vx.y.z`、产品一览表「当前版本」
   - `docs/README.md`：版本行
   - `docs/product.md`：版本标注
   - `docs/version-history.md`：新增版本条目
   - 如截图含版本号，重新截图并替换 `docs/images/` 对应图片

3. **检查默认示例配置**
   - `.env.example` 只保留占位值：`POSTGRES_PASSWORD=change-me-please`
   - `config.example.json` 只保留占位 DSN：`postgres://user:pass@db.example.com:5432/rapier?sslmode=require`
   - 禁止写入真实数据库密码、API key、token、私钥、JWT key、HMAC key

4. **重建前端与二进制**
   ```bash
   cd web && npm ci && npm run build:static && cd ..
   mkdir -p pkg/server/webui/dist && rsync -a --delete web/out/ pkg/server/webui/dist/
   CGO_ENABLED=0 go build -tags embedui -trimpath \
     -ldflags "-s -w -buildid= -X main.version=<新版本>" -o rapier ./cmd/rapier
   ```

5. **验证**
   ```bash
   go build ./...
   go vet ./...
   npm --prefix web run check
   ./rapier -addr :8092 -proxy ""   # 可选：临时端口自检
   curl -s http://127.0.0.1:8092/api/health
   ```
   `/api/health` 必须返回新版本号。

6. **提交与标签**
   ```bash
   git add -A
   git commit -m "release: V<新版本>"
   git tag -a v<新版本> -m "RAPIER V<新版本>"
   git push origin main
   git push origin v<新版本>
   ```

## 3. 版本记录写法

`docs/version-history.md` 每个版本包含：

```markdown
## Vx.y.z

发布日期：YYYY-MM-DD
类型：PATCH / MINOR / MAJOR

### 变更
- 功能或修复条目

### 影响范围
- 后端 / 前端 / 文档 / 构建 / 配置

### 验证
- go build ./...
- go vet ./...
- npm --prefix web run check
- /api/health 返回 Vx.y.z
```

## 4. 禁止事项

- 禁止只改 `package.json` 不改文档与二进制。
- 禁止把真实凭据写入版本记录或示例配置。
- 禁止在未重新构建前端的情况下发布（会内嵌旧界面）。
- 禁止复用已推送的 tag。
- 禁止将临时缓存、日志、pid 文件、二进制备份加入提交。

## 5. 当前版本

| 字段 | 值 |
| :--- | :--- |
| 版本号 | V1.0.1 |
| Git tag | `v1.0.1` |
| 分支 | `main` |
| 远程 | `github.com/RainClv/rapier` |
