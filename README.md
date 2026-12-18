<div align="center">

# RAPIER

**LLM 多 Agent 驱动的自主渗透测试与代码审计工作台**

单二进制交付 · 双图记忆 · 四角色协作 · 证据派生验证 · **V1.0.1**

[登录与账号](#登录与账号) · [快速开始](#快速开始) · [核心能力](#核心能力) · [功能模块](#功能模块) · [文档](#文档) · [开发](#开发)

</div>

---

## 什么是 RAPIER

RAPIER 把安全测试拆成目标分解、规划、执行、人在环路操舵四类角色，用两张图组织全部上下文：

- **全局资产图**：跨任务真值库，保存资产、凭据与已验证事实。
- **每任务探索图**：记录 `goal → intent → fact → finding` 血缘链。

规划、执行、写回、再唤醒构成闭环。结论由工件支撑，验证等级从流量绑定、独立复测等工件派生，不采信模型自述。平台自保护、出站隔离与证据门控是代码层能力。

RAPIER 面向隔离环境中的技术验证与代码研究。

---

## 核心能力

- **双图架构**：全局资产图保存跨任务真值；每任务探索图保存完整执行血缘。
- **四角色协作**：`goals` 分解目标 → `planner` 唯一生成意图 → `worker ×N` 领单执行 → `mainagent` 操舵。
- **事件驱动闭环**：图变更唤醒规划，worker 以 CAS 领单，写回再次唤醒规划。
- **共享 todolist**：多步利用链跨轮次常驻，避免重复与错序。
- **证据门控与报告**：finding 必须带证据；支持 Markdown / CSV / DOCX / SARIF / ATT&CK 导出。
- **过程级复用**：worker 可检索同任务其他 worker 的执行过程，无需等正式 fact 落库。
- **模型池与旁路问答**：全局模型池轮换、熔断、配额恢复；`/btw` 不打断主流程。
- **工具与技能体系**：离线知识库、107 个技能目录、MCP 客户端、工具拦截与审计。
- **平台自保护与隔离**：平台自身地址、环回与云元数据默认拒绝；shell 路径唯一收口；可选 Docker 执行后端。
- **审计关联链**：默认关闭；开启后按 `task/intent` 关联号串起 run、模型调用、工具调用与审批。
- **跨任务继承**：来源任务可撤销，后续任务立即不可继承其 facts / hints / findings / 执行轨迹。
- **执行权限档位**：safe / scan / active / full 四档，与逐条拦截规则取交集。
- **代码审计工作台**：内置规则或 Semgrep 离线容器扫描；候选不直接升格 finding。

---

## 登录与账号

> 截图于 2026-12-18 从本机运行实例（V1.0.1）重新采集，统一采用「翡翠霓虹 · 浅色」主题。

**选择平台** —— 根路径 `/` 先落到这里。渗透测试与代码审计两个平台相互独立，主题、导航与配置各自一套；选择后记住工作模式。

![选择平台](docs/images/select_mode.png)

**登录** —— `/login`。用户名固定 `rapier`；凭据在本机校验，会话令牌不出本机。支持记住设备与使用须知确认。会话为 7 天 HS256 JWT，支持登录限流与会话吊销。

![登录](docs/images/login.png)

**初始化** —— `/setup`。从零部署时设置管理员口令（至少 8 位），需一次性 setup token。常规启动已播种随机初始口令，不走此页。

![初始化](docs/images/setup.png)

**修改初始密码** —— `/change-password`。使用出厂初始口令时强制跳转；口令 bcrypt 存储，改密后旧 token 立即失效。

![修改初始密码](docs/images/change_password.png)

**账号与安全** —— `/profile`。两个平台共用的账号页：账号信息、修改密码、退出登录。

![账号与安全](docs/images/profile.png)

---

## 功能模块

> 以下截图于 2026-12-18 从本机运行实例（V1.0.1）重新采集，视口 1680×1050，输出统一为 1600×1000。

### 指挥

**总览** —— 一屏呈现活跃任务、确认漏洞、资产节点、流量交互与 Token 用量；下方是 Token 趋势、活动流与最新发现。

![总览](docs/images/dashboard.png)

**任务** —— 多 Agent 协作执行单元。列表展示目标、状态、目标进度、漏洞分布与运行中 Worker 数量。

![任务列表](docs/images/tasks.png)

**任务详情 · 探索与目标** —— 展示任务描述、目标、授权凭证与任务活性。

![任务详情 · 探索与目标](docs/images/task_detail_explore.png)

**对话** —— 与 MainAgent 或其他 Agent 交流，支持流式转录、@提及、附件、`/btw` 旁路问答。

![对话](docs/images/chat_conv.png)

### 目标与证据

**资产** —— 跨任务共享真值库，按企业、域名、IP、子域名、应用、服务、接口分类，支持 Scope Lock 与 DSL 搜索。

![资产](docs/images/assets_sub.png)

**漏洞 · 全部漏洞** —— 跨任务发现汇总，默认平铺大表；按严重 / 高危 / 中危 / 低危分级，支持筛选、排序、复测与导出。

![漏洞 · 全部漏洞](docs/images/findings.png)

**漏洞 · 按任务分组** —— 同一列表切换为按任务折叠分组，每组展示任务状态、严重 / 中危分布与更新时间。

![漏洞 · 按任务分组](docs/images/findings_grouped.png)

**漏洞 · 按资产** —— 左侧资产树联动右侧漏洞表，点击资产节点过滤该资产下的发现。

![漏洞 · 按资产](docs/images/findings_asset.png)

**漏洞详情 · 概览** —— 证据与流量视图：按复现顺序组织请求与响应，可展开报文、绑定流量、查看验证等级。

![漏洞详情 · 概览](docs/images/finding_detail.png)

**漏洞详情 · 链路图** —— 从起点、意图到漏洞的血缘链，按派发 / 意图链 / 产出 / 证明着色。

![漏洞详情 · 链路图](docs/images/finding_lineage.png)

**漏洞详情 · 报告** —— 报告、复测与下载已合并进详情页第三个标签。

![漏洞详情 · 报告](docs/images/finding_report.png)

**流量** —— 内置 MITM 代理录制 HTTP 往来，支持按目标、关键词、路径、状态码与响应大小检索。

![流量](docs/images/traffic.png)

### 能力装配

**LLM 配置** —— 全局模型配置池：格式、密钥、限速、上下文窗口、价格与重试策略。

![LLM 配置](docs/images/llm.png)

**Agent** —— 内置角色与自定义 Agent，各自配置提示词、工具绑定与 Skill。

![Agent](docs/images/agents.png)

**工具** —— 工具目录、自定义工具与使用计量；每次调用经 guard 审计与 intercept 评估。

![工具](docs/images/tools.png)

**MCP** —— 外部 MCP 工具服务器按 Agent 授权可见。

![MCP](docs/images/mcp.png)

**技能** —— 107 个技能目录，图谱与管理双视图。

![技能](docs/images/skills.png)

**知识库** —— 查询 A 轨离线小库与 B 轨外部大库、维护增量情报。

![知识库](docs/images/knowledge.png)

**漏洞情报** —— CVE×CPE / OSV 离线大库查询与 NVD / OSV 增量更新；情报仅为线索。

![漏洞情报](docs/images/intel.png)

### 风控与运维

**审批中心** —— 拦截规则命中 ask 的待办审批，支持批准 / 拒绝 / 超时处理。

![审批中心](docs/images/approvals.png)

**风控与规则** —— intercept 规则按优先级匹配工具调用，含自治档位、规则版本与治理链校验。

![风控与规则](docs/images/intercept.png)

**通知推送** —— 钉钉 / 企业微信 / 飞书 / Telegram / 邮件 / Webhook 六渠道，支持过滤、渲染、脱敏与限流。

![通知推送](docs/images/notify.png)

**系统日志** —— planner / worker / 数据层事件实时汇总与历史检索。

![系统日志](docs/images/logs.png)

**系统配置** —— 外观主题、出网代理、Agent 行为、运行参数、上下文压缩、Worker 并发与调试数据保留窗口。

![系统配置](docs/images/settings.png)

### 代码审计平台

**发起审计** —— 用一句话描述源码目录与关注点，系统建任务、开扫描并串起后续流程；规则后端可选内置正则或 Semgrep 一次性容器。

![代码审计](docs/images/codeaudit.png)

---

## 快速开始

### 方式一：一键安装

```bash
git clone https://github.com/RainClv/rapier.git
cd rapier
./scripts/install.sh
# → http://localhost:8091
```

首次启动生成随机初始口令（程序目录 `initial_password`，权限 0600），首次登录强制改密。

### 方式二：Docker Compose

```bash
git clone https://github.com/RainClv/rapier.git
cd rapier
cp .env.example .env
# 编辑 .env 中的 POSTGRES_PASSWORD，示例默认值为 change-me-please
docker compose up -d
# → http://localhost:8091
```

`data/` 与 `skills/` 通过挂载持久化；升级时不要删除卷。

### 方式三：从源码编译

```bash
./scripts/build.sh
# 产物：dist/rapier-<平台>
```

手动编译：

```bash
cd web && npm ci && npm run build:static && cd ..
mkdir -p pkg/server/webui/dist && rsync -a --delete web/out/ pkg/server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -trimpath \
  -ldflags "-s -w -X main.version=V1.0.1" -o rapier ./cmd/rapier
```

启动：

```bash
./rapier                       # 默认 :8091，流量代理 127.0.0.1:8099
./rapier -addr :9000           # 改 HTTP 端口
./rapier -proxy ""             # 关闭流量代理
./rapier -data /srv/rapier/data
```

后台运行可用 `scripts/start-bg`，停止用 `scripts/stop`。

---

## 产品一览

| 项 | 说明 |
| :--- | :--- |
| 当前版本 | **V1.0.1** |
| 服务端口 | `8091`：Web UI + API + SSE |
| 流量代理 | `8099`：默认仅 `127.0.0.1`，可用 `-proxy ""` 关闭 |
| 健康检查 | `GET /api/health` |
| 后端 | Go 1.26.3，单二进制 |
| 前端 | Next.js 16 静态导出，`go:embed` 内嵌 |
| 业务库 | PostgreSQL，schema 启动幂等重放 |
| 旁路存储 | 本地 SQLite 与文件树 |
| 知识库 | A 轨 embed 小库 + B 轨 `rapier-big.db` + 增量 `intel.db` |
| 源码 | `github.com/RainClv/rapier` |

---

## 文档

分类文档地图见 [docs/README.md](docs/README.md)。

| 文档 | 文件 | 解决什么 |
| :--- | :--- | :--- |
| 概览 | [overview.md](docs/overview.md) | 产品定位、架构、安全边界 |
| 产品介绍 | [product.md](docs/product.md) | 对外介绍、目标用户、功能全景 |
| 指南 | [guide.md](docs/guide.md) | 安装部署、配置、运维排障 |
| 能力 | [capabilities.md](docs/capabilities.md) | 双图、四角色、知识库、审计、报告 |
| 参考 | [reference.md](docs/reference.md) | 包地图、API、环境变量、核对命令 |
| 版本记录 | [version-history.md](docs/version-history.md) | V1.0.1 版本内容与升版本同步清单 |
| 版本号管理 | [versioning.md](docs/versioning.md) | SemVer 规则、发布前同步清单与 tag 流程 |
| 任务流程图 | [task-flow-diagram.md](docs/task-flow-diagram.md) | 任务全生命周期流程图 |

---

## 开发

```bash
go build ./...                 # 全量编译
go vet ./...                   # 静态检查
npm --prefix web run check     # 前端检查（需先 npm ci）
./scripts/dev.sh               # 后端 + 前端开发模式
```

通过自定义域名反向代理访问时设置 `RAPIER_ALLOWED_HOSTS=your.domain.com`（多个用逗号分隔）。

---

## 许可

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）**，完整条款见 [LICENSE](LICENSE)。
