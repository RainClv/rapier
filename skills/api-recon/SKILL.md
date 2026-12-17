---
name: api-recon
description: >-
  枚举网站后端 API 与前端路由、收集路径/方法/参数/触发点时用；只做接口侦察，不越界漏洞利用。
category: web
layer: technique
tags: [technique, web, api, recon]
---

# API Recon（前端接口侦察）

在**已授权**前提下发现**后端 API**（路径/方法/参数/响应体）、**前端路由**、**UI 触发点**（Tab/弹窗/表格操作）。**仅做 API/参数面侦察**，非漏洞挖掘或渗透利用。

## 边界与禁止（Agent 必读 · 违反即越界）

允许：枚举 path/method/参数/路由/UI 触发点、Hook+stub/mock 绕**客户端**登录门、无凭据 hook 接口+mock 让 SPA 进登录后壳层。禁止：SQLi/XSS/越权/爆破/fuzz/改包/破坏性操作、索要猜密码、真实登录表单提交、依赖真实后端会话的流程。

**无凭据动态分析（Phase 3 默认）**：stub 登录/权限/菜单等 bootstrap 接口（`preload.js`/`runtime_harvest.js`）；业务查询接口返回**结构正确、业务码成功、数据可空**的 mock body；无后端或 401 下仍渲染登录后页触发更多 XHR/fetch/WebSocket；**空数据/空白表格/占位 UI 属预期**，勿真实登录或漏洞测试。核心：mock 撑开前端路由与组件挂载，**只录 outbound 请求**；后端返回不重要，重要的是**还会发哪些接口**。

流程硬禁止→替代：Phase 1 前 grep/curl/Read 主 entry `index-*.js`→跑 `harvest_static.py`；手写 extract→改 harvest 重跑；命令失败≥2 次→读 tool_logs/查 reference；跑 `scripts/` 原版→复制到 OUTDIR 改；真实用户名/密码/OTP/OAuth→stub/mock；跳过 stub 做越权/注入→只录 outbound；删除/导出敏感数据/批量写等不可逆操作（coverage 点击亦同）；未完成 runtime+枚举声称全获→标注局限；未完成参数矩阵声称全掌握→Phase 3b+5 diff；单一样本推断必填→多样本 diff。

## 两层模型 + 运行模式

静态（JS bundle）产全量 endpoint 路径/路由草案/组包字段候选，但无 HTTP 方法、参数须 Phase 1b、漏运行时拼接 URL；运行时（活会话）产方法+body+响应+动态 URL+WS/SSE、多样本 diff 补参数，但须页面渲染才发请求、单样本不足以定必填/可选。

运行模式：depth=`runtime_harvest.js`(Puppeteer) 出 API 清单/METHOD/params/响应体/WS/SSE；coverage=browser+`preload.js` 点 Tab/弹窗/表格更深；both=先 depth 再 coverage 最完整。**参数方法论**（无通用脚本）：path 用 harvest/正则；参数用**锚点扩窗+UI 绑定链+多样本 diff+错误反推**（配方见 [reference.md](reference.md) J）。

## 完成定义

- [ ] **静态**：Phase 1 产出 `api_static.txt`、`routes.txt`、`js/`
- [ ] **运行时**：至少 depth 或 coverage 之一；coverage/both 须 **Hook 生效+动态枚举环**
- [ ] **进壳**：业务 path 非 `/login`（注意 hash 路由）
- [ ] **参数**：coverage/both 参数矩阵+`param_samples.json`；Phase 5 合并 `params_merged.json`
- [ ] **深度**（页空白时）：Phase 4 权限树重跑至 **module 级 API**（非仅 locale/bootstrap）
- [ ] **交付**：Phase 5 产出齐全；`insert_assets` 写入服务与端点资产

## 脚本与门禁

`scripts/` 仅参考模板，**禁止**直接跑原版当结果。规则：先读→按目标改→写入 `OUTDIR`（如 `recon/`）→记 `CHANGES.md`；不匹配按方法论重写只借结构。门禁 A（静态，Phase 0 后）：`harvest_static.py`/`spider_mpa.py`，多数默认 regex 直接跑，仅 manifest/方言不匹配时改 endpoint 正则、webpack/Vite `publicPath`、MPA exclude/cookie。门禁 B（运行时，Phase 2 后）：`runtime_harvest.js`/`preload.js`+`config.json`，改 Cookie/localStorage 键、neutralize 成功值、stubs、login 正则、api 前缀、hash/history。

**SPA 强制顺序**：Phase 0 后下一条 Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR`（禁 curl/grep/Read 主 entry `index-*.js` >500KB）；门禁 A 复制脚本→按需小改→**立刻运行**（禁先手工提取）；Phase 1 前 `wc -l` 校验、404 改 harvest 重试（禁手写 extract/反复 grep）；Phase 1b 起 grep 仅 `OUTDIR/js/*.js`。✅ 复制→改 regex→立即运行；❌ curl bundle→grep→临时 extract→最后才 harvest。**MPA**：Phase 0 后 `python3 OUTDIR/spider_mpa.py`。

**工具约束**：>100KB `index-*.js` **禁** Read/grep 进上下文；grep 输出必须 `\| head -20` 或 `-m 5`；校验用 `wc -l`、`ls \| wc -l`；regex 初探≤1 次≤50KB；余见 [reference.md](reference.md)。

## 执行路线图

按序勾选，**前一项未完成不得进入下一 Phase**。`insert_assets` 须批量插入所有发现的服务/端点资产。

1. [ ] **Phase 0**：初探 SPA/MPA；创建 `OUTDIR`
2. [ ] **门禁 A + Phase 1**：复制脚本→**立刻** harvest→`wc -l` 校验
3. [ ] **Phase 1b**：锚点扩窗+绑定层→`param_candidates.json`
4. [ ] **Phase 2**：鉴权三道门→`config.json`
5. [ ] **门禁 B**：调整 runtime 脚本
6. [ ] **Phase 3**：depth/coverage/both；进壳；参数矩阵→`param_samples.json`
7. [ ] **Phase 4**（若需要）：权限树→patch stubs→重跑 Phase 3
8. [ ] **Phase 5**：合并产出+报告+`insert_assets`

## Phase 0 — 分类

拉入口 HTML 创建 `OUTDIR`（勿改 skill 内 `scripts/`）：**SPA**=空壳+`<div id=app>`+chunk→Phase 1–5；**MPA**=SSR+`<form>`无 bundle→门禁 A 后：
```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```
产出 `forms.txt`/`links.txt`/`api_inline.txt`；SPA forms≈0→Phase 1。

## Phase 1 — 静态

遵守脚本与门禁、工具与输出约束。
```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```
harvest：解析 HTML script→webpack/Vite manifest→下载全部 lazy chunk→产出 `js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt`。
```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```
404 须改 harvest 重试勿手工 curl chunk；`api_static.txt` 过少→放宽 endpoint 正则重跑（见 reference）。

### Phase 1b — 参数逆向

path 来自 Phase 1；参数字段须单独 recon。完成标准：重要接口能答字段名、传输位置、类型、必填、样本值、置信度。

1b.0 传输形态（标注 `transport: query|json|form|graphql|encrypted`）：REST JSON=body+query 看 path 锚点旁 `(params\|data\|body)\s*:\s*\{`；GraphQL=`variables`/gql/`$page: Int`；form=urlencoded `<form>`/`FormData`；文件上传=multipart `FormData.append`；路径参数=`/user/:id`+`useParams`；加密签名=包进 `sign`/`data` Hook 加密函数入参（reference D）。

1b.1 锚点扩窗（以已知 path 为锚找组包对象）：
```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```
包装层：axios `data`/`params`；request 拦截器注入全局字段；OpenAPI method 签名；React Query/SWR hook 第二参数；Vue composable 入参。类型残留 `yup`/`zod`/rules、`Form.Item name=`、Swagger。→ `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`。

1b.2 绑定层 `Form field → onFinish/handleSubmit → transform → API payload`：表单 submit→API；表格 `getFieldsValue()`→`params`；路由 `:id`/`?tab=`；拦截器 `tenantId`/分页/sign；select `options`→枚举值。DevTools call stack 从 `fetch`/`XHR.send` 追组包。

1b.3 组包三问（≠ Phase 2 鉴权三门）：组装=payload 在哪 build/transform；校验=required/pattern/enum；传输=path/query/body/multipart/头。拦截器门顺带读全局字段（Authorization、`X-Tenant-Id`、sign）。1b.4：必填/可选/条件依赖须 Phase 3 矩阵+diff+Phase 5 反推。

## Phase 2 — 鉴权三道门

在 `OUTDIR/js/` grep（带 `head`）写入 `config.json`（配方见 reference）：渲染门=判断已登录（`isLogin`、`getToken`、Cookie/localStorage）；拦截器门=跳 `/login` 触发（`response_code`、`errno`、axios interceptor）；内容门=菜单/权限来源（`menu`、`permission`、`role`、`acl`、`routes`）。禁止把 localStorage 键名当凭据——须从 chunk/请求链确认。**出口=门禁 B**：落 `config.json` 改 `runtime_harvest.js`/`preload.js`。

Phase 2b（可选）用 `preload.js` 确认会话键名、Authorization、嵌套 API URL：`recordDetail:true`→`__API_RECON_DETAIL__`；`observe.xhrHeaders:true`→头观察；`extractUrlsFromResponse:true`→响应内子 API；`observe.storageReads/cookieReads:true`→回填 config；`neutralizeVueRouter:true`→`__API_RECON_ROUTES__`。coverage 每轮导出 `__API_RECON_LOG__`/`__API_RECON_DETAIL__`/`__API_RECON_ROUTES__`/`__API_RECON_OBSERVE__`。

## Phase 3 — 运行时

须过门禁 B；`config.json` 设 `"runtimeMode": "depth" | "coverage" | "both"`（模板见 reference）。

Hook/stub（depth+coverage 共用）：L1 精确=auth/权限/bootstrap stub 过首屏鉴权；L2 负向修正=JSON 未登录码→成功；L3 兜底=未命中 L1 的 `/api` 空成功体撑开 UI。depth：fake auth+`forward`+`stubs`，遍历 `routes`（hash/history），产 `runtime_api.json`；coverage：**document-start** 注入 `preload.js`（CDP `addScriptToEvaluateOnNewDocument` 或 Userscript）。验证 `window.__API_RECON_PRELOAD__` 存在、业务 path 不回 `/login`。
```bash
cd recon && npm install
node runtime_harvest.js config.json
```

**3b coverage 动态枚举（必做）**：①导航/侧栏每项点击等 1–3s；②Tab `role=tab`/`.ant-tabs-tab`；③表格首行查看/编辑/详情；④导出/筛选/新建（**避免不可逆删除**）；⑤每模块合并 API/路由；⑥SPA 对未覆盖 path 受控 `pushState`（MPA 禁止）。

**参数触发矩阵（必做）**：每模块按操作各录一次 diff 多样本——列表=分页+默认筛选；搜索=keyword/filter；高级筛选=更多 optional；新建/编辑=完整 entity；批量/导出/排序=`ids[]`/`exportType`/`sortField`。**stub 下 outbound body/headers 仍真实**——以请求为准。录制→`scan_raw.json`/`param_samples.json`/`api_detail.json`。Vue=`neutralizeVueRouter:true`+document-start preload；React=`routes.txt`+侧栏 `pushState`；both=先 3a 再 3b。

## Phase 4 — 权限树还原

**触发**：模块页空白/每路由仅 bootstrap（如 locale）→内容门未过。进壳成功=渲染门+拦截器门已过；侧栏缺项=stub shape 或权限码不全；每路由 API 极少相同=`v-if permission` 未过；`routes.txt` 远少于 bundle=从 auth 补全。
```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```
典型链：`role_permissions`(flat codes)+`permissions/all`(tree)→`getResultTree`→`userRouteAuth[CODE].url`。产出 `route_map.json`/`userRouteAuth.json`/`permissions_tree.json`/`*_stub.json`/`perm_codes_all.txt` 等。stub 检查：`response_code` 与拦截器门一致；flat codes 与 tree 对齐；`routes` 覆盖 `route_map` 全部 link。更新 `config.json` 后**重跑 Phase 3**。大型 SPA 调 `waitUntil`/`routeTimeout`/`perRouteMs`（reference A3/I 节）。

## Phase 5 — 合并与报告

产出：`js/`、`api_static.txt`、`routes.txt`、`chunkmap.txt`(1)；`param_candidates.json`(1b)；`config.json`(2)；`runtime_api.json`(3a含 WS/SSE)；`param_samples.json`/`scan_raw.json`/`api_detail.json`(3b)；`route_map.json` 等(4)；`params_merged.json`(5)；`api_merged.txt`(`METHOD /path [params] [static\|runtime\|both]`)；`site_map.json`；**insert_assets**(5 写所有服务/端点资产入库)。

5b 参数合并：从 `param_samples.json` diff，**无通用合并脚本**，置信度见 reference J7（高/中/低/待触发）。5c 错误反推：授权范围内发不完整请求读 400（**参数 recon 非漏洞测试**）：`field 'x' is required`、枚举错误；注意 `data` 包装、`variables`、加密前 `bizData`。报告注明 runtimeMode、API 数、置信度、未覆盖模块、`CHANGES.md` 摘要。

`site_map.json` 建议结构：
```json
{"site":"https://example.com","runtimeMode":"both","appType":"vue-spa","routeGuardStrategy":["nav-neutralize","L1-auth","L2-patch","forward"],"apisFromStatic":[],"apisFromRuntime":[],"apis":[],"params":[{"method":"POST","path":"/api/user/list","transport":"json","fields":[]}],"frontendRoutes":[],"routesVerifiedByClick":[],"featuresTriggered":[],"limitations":""}
```
字段见 [reference.md](reference.md)。

## 文档与 Schema 面（OpenAPI / Swagger / 版本漂移）

**文档面常直接给完整参数表**。先扫 `/swagger.json /openapi.json /api-docs /docs /v2/api-docs /swagger-ui.html /.well-known/ /graphql /gql`。命中抓全量 JSON/YAML 不要只截图：`paths`→endpoint，`definitions`/`components.schemas`→字段类型，`security`→鉴权，`servers`→内网地址（常泄露 `http://10.x.x.x`）。文档与线上不一致即线索：`admin` 字段普通账号 PATCH 能写→转 [idor-broken-object-authorization](../idor-broken-object-authorization/SKILL.md) 批量赋值。

**版本漂移**（旧版本常留未修鉴权）：`/api/v1/ /api/v2/ /api/mobile/v1/ /legacy/ /internal/ /beta/`。同接口 v1/v2 鉴权常不同；`mobile` 前缀放宽校验是越权常见来源。从文档抠：未公开字段=`additionalProperties:true`、示例有正文没写的键；管理员样例=`role`/`scope`/`is_admin`；废弃仍生效=`deprecated:true` 逐个实测；租户/权限参数=过滤/排序/ID、`tenant`/`org`/`team` 命名。

**GraphQL 与隐藏参数面**（并入原 `graphql-and-hidden-parameters`）：扫到 `/graphql`/`/gql` 在本节侦察不再单独加载。①Schema：`__typename` 确认→`__schema { types { name } }`；introspection 受限转字段建议/错误驱动/类型探测，从 bundle 提路由。②隐藏字段：对比管理端与公开文档；看 `additionalProperties`/宽松 schema、请求体比 UI 多的键、移动端 `role`/`org`/`feature-flag`/内部过滤字段。③判据：影响对象授权→[idor-broken-object-authorization](../idor-broken-object-authorization/SKILL.md) GraphQL 节；批处理改认证/速率→[jwt-oauth-token-attacks](../jwt-oauth-token-attacks/SKILL.md)。

## 通用说明

框架无关（webpack/Vite/Angular 同法）；传输 REST/JSON、GraphQL、WebSocket、SSE（gRPC-web 除外）；SSR fetch 可录、RSC/Server Actions 不完全可枚举；盲区 JSVMP/WASM/HMAC/mTLS 强校验→静态+标注局限；参数盲区条件联动/hidden params/WASM 组包→「待触发」/「不可达」；静态是安全网。

**附加资源**：Grep 配方、`config.json` 模板、排障、Hook、参数逆向 J 节、site_map 模板见 **[reference.md](reference.md)**。
