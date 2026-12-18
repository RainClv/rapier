<div align="center">

# RAPIER

**LLM 多 Agent 驱动的自主渗透测试与代码审计工作台**

单二进制交付 · 双图记忆 · 四角色协作 · 证据派生验证 · **V1.0.1**

[登录与账号](#登录与账号) · [快速开始](#快速开始) · [核心能力](#核心能力) · [功能模块](#功能模块) · [文档](#文档) · [开发](#开发)

</div>

---

## 什么是 RAPIER

RAPIER 把一支安全团队的协作方式搬进一个单二进制程序：一次测试拆成**目标分解、规划、执行、人在环路操舵**四类角色，用两张图组织全部上下文。

- **全局资产图**是跨任务真值库，保存资产、凭据（加密）与已验证事实；
- **每任务探索图**记录 `goal → intent → fact → finding` 的完整血缘链。

规划、执行、写回、再唤醒构成闭环。每一步都能追溯来源，每个结论都需要工件支撑——验证等级由流量绑定、独立复测等工件**派生**，不采信模型自述；平台自保护、出站隔离与证据门控是代码层能力，不依赖提示词自觉。

同一后端内置两个工作台，侧栏一键切换：**渗透测试平台**（黑盒任务闭环、资产、漏洞、流量取证）与**代码审计平台**（源码白盒扫描、候选复核、审计报告）。

> 仅用于个人学习、代码研究与本地隔离环境中的技术原理验证，不面向线上系统或未授权目标，详见[使用限制](#使用限制)。

---

## 为什么选择 RAPIER

| 常见难题 | RAPIER 的做法 |
| :--- | :--- |
| 长任务里代理「忘了前面做了什么」 | 双图记忆：跨任务真值 + 单任务探索链，图变更自动唤醒规划 |
| 规划与执行混在一起，容易重复或错序 | 四角色分工：`planner` 唯一生成意图，`worker` 以 CAS 方式领单执行，不自造方向 |
| 报告里的结论无法复核 | 证据门控：finding 写回必须带证据，验证等级从流量绑定、独立复测等工件派生 |
| 模型配置一出问题整条任务中断 | 全局池自动轮换、熔断与配额恢复，任务链可软降级到全局池 |
| 代理把平台自身或云元数据当成目标 | 目标准入、出站隔离、工具拦截、执行档位全部是代码层硬规则 |
| 越权动作没人拦、拦了没人批 | 拦截规则 allow/deny/ask + 审批中心 + 治理哈希链，默认行为不改变存量任务 |
| 白盒与黑盒两套系统、两套账号 | 同一后端同一账号，渗透测试台与代码审计台一键切换 |

完整产品介绍见 [产品介绍](docs/product.md)，能力与架构见 [概览](docs/overview.md)。

---

## 核心能力

- **双图架构**：全局资产图保存跨任务真值；每任务探索图保存 goal / intent / fact / finding 的血缘链，两图通过锚点相连。
- **四角色协作**：`goals` 分解目标 → `planner` 唯一生成意图 → `worker ×N` 领意图执行并写回 → `mainagent` 提供人在环路操舵。
- **事件驱动闭环**：图变更（debounce 800ms）唤醒 planner，planner 派意图，worker 以 CAS 领单执行，写回再次唤醒 planner。
- **共享 todolist**：规划待办按任务常驻，跨轮次推进有依赖的多步利用链，避免重复和错序。
- **证据门控与报告**：finding 必须带证据，流量、截图与复测工件可绑定；支持 Markdown / CSV / DOCX / SARIF / ATT&CK 导出与报告 lint 门禁。
- **过程级复用**：worker 可检索同任务其他 worker 的执行过程，不等正式 fact 落库也能复用观察。
- **模型池与旁路问答**：全局配置池支持轮换、熔断与配额恢复；`/btw` 可在不打断主流程的情况下做上下文感知追问。
- **工具与技能体系**：内置离线知识库、107 个技能目录与 MCP 客户端；工具调用有拦截、审计与失败归因。
- **平台自保护与隔离**：平台自身地址、环回与云元数据默认拒绝作为目标；shell 路径在 `startJob` 唯一收口，可选 Docker 后端把执行关进一次性容器。
- **来源可控的跨任务继承**：来源任务可一键撤销，后续任务的 facts / hints / findings / 执行轨迹立即不可继承；关系保留、恢复即重新可见，影响面直接列出下游。
- **执行权限档位**：任务可选只读评估 / 扫描评估 / 主动验证 / 完整模式四档，一次切换工具面，与逐条拦截规则取交集。
- **代码审计工作台**：内置规则或 Semgrep 离线容器扫描，只产候选不判定；候选复核后仍走证据闸门，支持审计报告导出。

---

## 登录与账号

> 首次访问从选择平台开始，到登录、初始化、强制改密，再到个人中心，构成完整的账号入口链路。截图同为「翡翠霓虹 · 浅色」主题。

**选择平台** —— 根路径 `/` 先落到这里。渗透测试与代码审计两个平台相互独立：主题、导航与配置各自一套；选择后记住工作模式，登录后直奔所选工作台，已登录用户可从侧栏顶部工作台切换器随时切换。

![选择平台](docs/images/select_mode.png)

**登录** —— `/login`。用户名固定 `rapier`；凭据在本机校验，会话令牌不出本机。支持「记住此设备」与「我已阅读并同意《使用须知》」；出厂默认口令首次登录会强制跳到改密页。会话为 7 天 HS256 JWT，存于 localStorage 并同步 cookie，支持按 IP 登录限流与会话吊销。

![登录](docs/images/login.png)

**初始化** —— `/setup`。从零部署时首次设置管理员口令（至少 8 位），完成后进入所选平台；此处需一次性 setup token，堵住「未初始化时被抢注接管」的窗口。正常启动已播种默认口令，常规路径不走此页。

![初始化](docs/images/setup.png)

**修改初始密码** —— `/change-password`。检测到当前使用出厂默认口令时强制跳转；当前口令 bcrypt 哈希存储、不明文落盘。改密后旧 token 立即失效并重新签发，`must_change` 标记自动消失。

![修改初始密码](docs/images/change_password.png)

**账号与安全** —— `/profile`。两个平台共用的唯一账号页：展示账号信息（用户名 `rapier` / 管理员 / 当前平台 / 版本）、修改密码（当前密码 + 新密码 + 确认，至少 8 位），以及退出登录。平台切换只在侧栏顶部进行，主题在各平台自己的配置页设置。

![账号与安全](docs/images/profile.png)

---

## 功能模块

> 以下 30 张截图于 2026-12-18 从本机运行实例（V1.0.1）重新采集，统一采用「翡翠霓虹 · 浅色」主题；视口 1680×1050，输出统一为 1600×1000。覆盖账号链路、指挥、目标与证据（含漏洞三视图与详情三标签）、能力装配、风控与运维、代码审计工作台。

### 指挥

**总览** —— 一屏呈现全局态势：活跃任务、确认漏洞、资产节点、流量交互与 Token 用量；下方是 LLM Token 消耗趋势、活动流与最新发现。

![总览](docs/images/dashboard.png)

**任务** —— 多 Agent 协作的执行单元。列表展示目标、状态、目标进度、漏洞分布与运行中 Worker 数量；新建后由四角色自动推进，可随时暂停或接管；支持分类、模板、归档与批量控制。

![任务列表](docs/images/tasks.png)

**任务详情 · 探索与目标** —— 详情页把创建时的「任务描述与目标」置顶，目标长文按段落结构化渲染并支持展开全文；「探索与目标」视图呈现授权凭证与任务活性。

![任务详情 · 探索与目标](docs/images/task_detail_explore.png)

**对话** —— 与 MainAgent 或其他 Agent 直接交流，支持流式转录、@提及、附件、`/btw` 旁路问答、目标板与审批焦点。

![对话](docs/images/chat_conv.png)

### 目标与证据

**资产** —— 跨任务共享的真值库，按企业、域名、IP、子域名、应用、服务、接口分类，支持 Scope Lock、资产树、DSL 搜索与新增资产。

![资产](docs/images/assets_sub.png)

**漏洞 · 全部漏洞** —— 跨任务发现汇总，默认平铺大表；按严重 / 高危 / 中危 / 低危分级，支持按状态、报告、类型、任务筛选与排序；每行可复测、深入、删除，右上角一键导出。统计只计活表漏洞，不含已归档任务的数据。

![漏洞 · 全部漏洞](docs/images/findings.png)

**漏洞 · 按任务分组** —— 同一列表切换为按任务折叠分组，每组展示任务状态、严重 / 中危分布与更新时间，适合按任务维度逐组复核。

![漏洞 · 按任务分组](docs/images/findings_grouped.png)

**漏洞 · 按资产** —— 左侧资产树（域名 / 子域）联动右侧漏洞表，点击资产节点即可过滤该资产下的发现；按资产视图按需加载，不轮询。

![漏洞 · 按资产](docs/images/findings_asset.png)

**漏洞详情 · 概览** —— 单条漏洞的证据与流量视图：按复现顺序组织请求与响应，可展开报文与截图、自动关联流量、绑定证据；右栏展示当前状态（严重级 / 处理状态 / 验证等级）与元信息（漏洞类型、涉及资产、摘要）。

![漏洞详情 · 概览](docs/images/finding_detail.png)

**漏洞详情 · 链路图** —— 从起点、意图到漏洞的完整血缘链，按派发 / 意图链 / 产出 / 证明着色，节点可缩放拖拽。

![漏洞详情 · 链路图](docs/images/finding_lineage.png)

**漏洞详情 · 报告** —— 报告、复测与下载已合并进详情页第三个标签：报告状态（未生成 / 已复现）、独立会话复测记录、报告生成与预览下载；旧的独立报告页路由会重定向到这里。

![漏洞详情 · 报告](docs/images/finding_report.png)

**流量** —— 内置 MITM 代理录制所有 HTTP 往来，支持按目标、关键词、路径、状态码与响应大小检索，可将记录关联到漏洞作为验证工件。

![流量](docs/images/traffic.png)

### 能力装配

**模型与 Agent · LLM 配置** —— 全局模型配置池：格式、密钥、限速、上下文窗口、价格、重试策略；支持轮换、熔断与配额恢复。

![LLM 配置](docs/images/llm.png)

**Agent** —— 管理内置四角色与自定义 Agent，各自配置提示词、工具绑定与 Skill。

![Agent](docs/images/agents.png)

**工具链 · 工具** —— 工具目录、自定义工具与使用计量；每次调用经 guard 审计、intercept 评估与失败归因。

![工具](docs/images/tools.png)

**工具链 · MCP** —— 外部 MCP 工具服务器按 Agent 授权可见，支持 Streamable HTTP 与旧版 SSE 传输。

![MCP](docs/images/mcp.png)

**工具链 · 技能** —— 107 个技能目录，图谱与管理双视图，覆盖 web / system / pwn / tradecraft / crypto / cloud / tooling / mobile / doctrine / ai。

![技能](docs/images/skills.png)

**知识与情报 · 知识库** —— 查询 A 轨离线小库与 B 轨外部大库、维护增量情报。

![知识库](docs/images/knowledge.png)

**知识与情报 · 漏洞情报** —— CVE×CPE / OSV 离线大库查询与 NVD / OSV 增量更新，情报仅为线索、不代表目标存在该漏洞。

![漏洞情报](docs/images/intel.png)

### 风控与运维

**审批中心** —— 拦截规则命中 ask 的待办审批，按任务与时间聚合，支持批准 / 拒绝 / 超时处理。当前实例无待审批项，展示实时队列状态。

![审批中心](docs/images/approvals.png)

**风控与规则** —— intercept 规则按优先级匹配工具调用（allow / deny / ask），含自治档位、规则版本与治理链校验。

![风控与规则](docs/images/intercept.png)

**通知推送** —— 钉钉 / 企业微信 / 飞书 / Telegram / 邮件 / Webhook 六渠道，事件快照、过滤、渲染、脱敏、令牌桶限流与重试退避。当前实例未配置渠道，展示全局设置空态。

![通知推送](docs/images/notify.png)

**系统日志** —— planner / worker / 数据层事件实时汇总与历史检索。

![系统日志](docs/images/logs.png)

**系统配置** —— 集中管理外观主题、出网代理、Agent 行为、运行参数、上下文压缩、Worker 并发与调试数据保留窗口；含版本更新卡片。详见 [指南 · 系统配置](docs/guide.md)。

![系统配置](docs/images/settings.png)

### 代码审计平台

**发起审计** —— 用一句话描述源码目录与关注点，系统建任务、开扫描并串起后续全流程；规则后端可选内置正则或 Semgrep 一次性容器。

![代码审计](docs/images/codeaudit.png)

---

## 快速开始

### 方式一：一键安装（推荐）

```bash
git clone https://github.com/RainClv/rapier.git
cd rapier
./scripts/install.sh
```

脚本引导选择「全部 Docker」或「本地编译运行」。完成后访问 `http://localhost:8091`。首次启动生成随机初始口令（落盘在程序目录 `initial_password`，权限 0600），首次登录后强制改密。

### 方式二：Docker Compose

```bash
git clone https://github.com/RainClv/rapier.git
cd rapier
cp .env.example .env          # 填写 POSTGRES_PASSWORD
docker compose up -d
# → http://localhost:8091
```

`data/` 与 `skills/` 通过挂载持久化；升级时不要删除卷。

### 方式三：从源码编译

用项目自带的构建脚本（它会构建前端静态产物并同步到 `pkg/server/webui/dist`，再编译内嵌单二进制）：

```bash
./scripts/build.sh
# 产物：dist/rapier-<平台>（或用 RAPIER_OUTPUT_DIR 指定）
```

手动编译等价于：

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
./rapier -data /srv/rapier/data  # 指定数据目录
```

后台运行可用 `scripts/start-bg`，停止用 `scripts/stop`。

> 前端本地开发请使用本地 `node_modules/.bin/next`，不要用 `npx next` 代替：缺包时 npx 可能拉取新版本并覆盖依赖目录。
> 若重新生成了前端但二进制仍返回旧界面，需 `touch pkg/server/webui_embed.go && go clean -cache` 后再带 `-a` 重编，避免 `go:embed` 命中旧快照。

---

## 产品一览

| 项 | 说明 |
| :--- | :--- |
| 当前版本 | **V1.0.1** |
| 服务端口 | `8091`：Web UI + API + SSE |
| 流量代理 | `8099`：默认仅 `127.0.0.1`，可用 `-proxy ""` 关闭 |
| 健康检查 | `GET /api/health` |
| 后端 | Go 1.26.3（`net/http` + JWT + SSE），单二进制 |
| 前端 | Next.js 16 静态导出，`go:embed` 内嵌（`pkg/server/webui/dist`） |
| 业务库 | PostgreSQL（pgx/v5），schema 启动幂等重放，86 张表 |
| 流量/转录 | 运行目录下的本地 SQLite 与文件树 |
| 知识库 | A 轨 embed 四小库 + B 轨 `rapier-big.db`（1.14GB 只读）+ 增量 `intel.db` |
| 规模 | Go 源文件 565 个 · HTTP 去重路径 285 条 · 技能 107 个 · 前端页面 43 个 · 测试文件 38 个 |
| 源码 | `github.com/RainClv/rapier` |

---

## 文档

分类文档地图见 [docs/README.md](docs/README.md)。文档按读者目的整理为六份：

| 文档 | 文件 | 适合谁 / 解决什么 |
| :--- | :--- | :--- |
| 概览 | [overview.md](docs/overview.md) | 快速认识：产品定位、核心能力、整体架构、双图模型、四角色闭环、双工作台、安全防线与边界 |
| 产品介绍 | [product.md](docs/product.md) | 对外介绍 / 售前 / 新人入门：一句话定位、痛点对照、目标用户、功能全景、差异化、技术规格 |
| 指南 | [guide.md](docs/guide.md) | 上手使用：安装部署、配置、启停、构建换装、备份恢复、密码重置与排障 |
| 能力 | [capabilities.md](docs/capabilities.md) | 能力专项：双图记忆、四角色协作、工具与技能、知识库双轨、后渗透工作台、代码审计、报告导出 |
| 参考 | [reference.md](docs/reference.md) | 工程参考：包地图、入口与链路、API 索引、环境变量、前端工程与核对命令 |
| 版本记录 | [version-history.md](docs/version-history.md) | 版本记录：当前版本 V1.0.1、版本标识口径与后续升版本同步清单 |

---

## 开发

```bash
go build ./...                 # 全量编译
go vet ./...                   # 静态检查
npm --prefix web run check     # 前端 biome 检查（需先 npm ci）
./scripts/dev.sh               # 后端 go run + 前端 next dev（:3000，/api 反代到 :8091）
```

通过自定义域名反向代理访问时设置 `RAPIER_ALLOWED_HOSTS=your.domain.com`（多个用逗号分隔，可带端口）；`localhost`、`127.0.0.1` 与 IP 字面量默认放行。初始口令只回显给本机同源页面，远程首次启动请从程序目录的 `initial_password` 文件读取。

---

## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）**，完整条款见 [LICENSE](LICENSE)。网络部署修改版需向用户提供对应完整源码。

### 使用限制

RAPIER 仅供个人学习、代码研究与本地隔离环境中的技术原理验证使用。

- 不用于对任何线上系统、网站或联网服务发起扫描、探测、利用或攻击；
- 不用于实际生产环境攻防、非法入侵、数据窃取、拒绝服务或其他破坏性活动；
- 使用者须自行遵守所在地法律法规，包括《网络安全法》《数据安全法》《个人信息保护法》等。

### 免责声明

本项目按「现状（AS IS）」提供，不附带任何明示或默示担保。作者及贡献者不对使用本工具造成的任何直接或间接损失承担责任。下载、安装或使用本项目，即表示已阅读并同意上述条款。
