---
name: multi-search-engine
description: >-
  跨引擎公开情报检索——挖最新漏洞资讯/CVE/技术资料、核实传言、多来源交叉验证时用：16 引擎、URL 去重、失败降级，零依赖无需 API Key。区别于 asset-mapping 的目标测绘，只查公开网页。
category: tooling
layer: tooling
tags: [osint, 情报, 检索, 多源验证, research, web]
---

# 多引擎搜索

通过公开搜索 URL 聚合 16 个搜索引擎，做跨源检索、去重与交叉验证。**不需要任何 API Key**。

> **RAPIER 适配（必读）**：本仓 Agent 无独立 `web_fetch`，只有 `bash` 和可选 SDK `web_search`。下文「方式 A」统一改用 **`bash` 运行 `python3 ${SKILL_DIR}/scripts/multi_search.py`**（方式 B），`--fetch` 抓聚合、`--json` 取结构化结果；不要调用不存在的 `web_fetch`。若配置 `web_search` 可当补充单引擎来源，但跨引擎去重与交叉验证以脚本输出为准。本技能只查公开网页情报，不做目标资产测绘（`asset-mapping-toolchain` 负责）。

技能包：`SKILL.md`、`${SKILL_DIR}/scripts/multi_search.py`（零依赖）、`${SKILL_DIR}/references/engines.md`（引擎目录/可达性/垂直站点/意图矩阵）、`${SKILL_DIR}/references/operators.md`（操作符/时间过滤/Bangs）。

## 核心能力

16 引擎统一检索：7 国内直连（必应中国/必应国际/百度/360/搜狗/微信/神马）+ 9 国际（Google/Google HK/DuckDuckGo/Ecosia/Yahoo/Startpage/Brave/Qwant/WolframAlpha）。两种执行：网页抓取工具请求搜索 URL；或脚本（默认"链接模式"零网络，`--fetch` 抓取提取标题链接）。查询构造 `site:`/`filetype:`/`intitle:`、精确匹配、排除词、时间范围、中英双语、DDG Bangs。多源去重加权：URL 规范化去跟踪参数、还原必应/Google/DDG/360 中转链接、多引擎命中排前。失败降级：403/429/验证码/超时换端点换引擎，全失败仍输出可点击链接。

**不适用于**：私有数据/内网/个人文件（不在公开索引）、大规模批量抓取、需登录内容（私域社群、付费库、邮箱）；结果页仅作线索，关键事实须打开原文核实。

## 使用流程

**Step 1 网络与语言**：中文→国内组（大陆直连）；英文→必应国际（`ensearch=1`），国际网络可用 Google/DDG；中英混合→双语各搜一轮（如「向量数据库选型」与「vector database comparison 2026」）。

**Step 2 按意图选 2–4 引擎**（事实核实扩到 3–5；意图矩阵见 `references/engines.md`）：

| 场景 | 国内默认组 | 国际默认组 |
|---|---|---|
| 综合/官网 | `bing-cn`、`baidu` | `google`、`duckduckgo` |
| 英文排错 | `bing-int`、`bing-cn` | `google`、`duckduckgo`、`stackoverflow` |
| 中文资讯 | `baidu`、`so360`、`sogou` | `google`（加时间过滤） |
| 公众号 | `weixin`、`sogou` | — |

**Step 3 构造查询与 URL**：模板 `https://cn.bing.com/search?q={关键词}&ensearch=0`，关键词百分号编码（空格 `+`/`%20`，中文脚本编码）。收敛用 `site:域名`、`filetype:pdf`、`"精确短语"`、`-排除词`、`intitle:词`；时效参数（Google `tbs=qdr:d/w/m`、搜狗 `tsn`、DDG `df`），脚本统一 `--time`。兼容性见 `references/operators.md`。

**Step 4 执行**：方式 A 网页抓取（无需脚本，单次查询）；方式 B 内置脚本（多引擎、要 JSON/报告）。

**Step 5 失败降级**（按顺序，不死磕一个引擎）：①会话重试 403/418/429/503 时 GET 首页、内存 Cookie 等 2 秒重试 1 次（不落盘、不模拟登录）；②端点降级 DDG 换 `lite.duckduckgo.com/lite/`、Google 加 `&gbv=1`；③引擎降级 Google→必应国际→Ecosia，百度/搜狗验证码→必应中国/360；④垂直绕行知乎/SO 被拒改综合引擎加 `site:`（如 `site:zhihu.com 大模型面试`）；⑤全失败给可点击搜索链接；⑥验证码/人机校验页**立即停止该引擎**，不规避不重试。

**Step 6 去重/交叉验证/输出**：规范化 URL 去重（忽略 utm/spm）保留来源引擎；多引擎命中排前，单来源/内容农场降级；先结论后编号列可点击来源，冲突写明分歧不编造统一说法；不复制大段原文，需细节打开原文概括。

## 执行方式

方式 A（网页抓取，示例完整可执行；引擎间留 1–2 秒、单批 3–4 个顺序执行、浏览器标识）：
```text
web_fetch({"url": "https://cn.bing.com/search?q=asyncio+TimeoutError+site:stackoverflow.com&ensearch=1"})
web_fetch({"url": "https://www.baidu.com/s?wd=site:zhihu.com+%E5%A4%A7%E6%A8%A1%E5%9E%8B%E9%9D%A2%E8%AF%95"})
web_fetch({"url": "https://weixin.sogou.com/weixin?type=2&query=RAG%E8%AF%84%E6%B5%8B"})
web_fetch({"url": "https://html.duckduckgo.com/html/?q=vector+database+comparison+2026"})
web_fetch({"url": "https://www.google.com/search?q=ai+news&tbs=qdr:w&gbv=1"})
web_fetch({"url": "https://www.wolframalpha.com/input?i=100+USD+to+CNY"})
```

方式 B（内置脚本 `${SKILL_DIR}/scripts/multi_search.py`，零依赖，Windows 用 `python`、其余 `python3`）：
```bash
python3 ${SKILL_DIR}/scripts/multi_search.py --list-engines
python3 ${SKILL_DIR}/scripts/multi_search.py "FastAPI 教程"
python3 ${SKILL_DIR}/scripts/multi_search.py "asyncio TimeoutError" -e bing-int,bing-cn,baidu --fetch
python3 ${SKILL_DIR}/scripts/multi_search.py "AI 发布" -e sogou --time w --fetch --json
python3 ${SKILL_DIR}/scripts/multi_search.py "transformer" --cn --vertical github --fetch --output report.md
```
| 参数 | 说明 |
|---|---|
| `-e, --engines` | 引擎 id 逗号分隔；缺省 `bing-cn,baidu,sogou` |
| `--cn`/`--global`/`--all` | 国内 7 个 / 国际 9 个 / 全部 16 个 |
| `--vertical` | 追加垂直站：github、stackoverflow、zhihu、bilibili、juejin、scholar、baiduxs |
| `--time h/d/w/m/y` | 时间范围（Google、搜狗、DuckDuckGo 生效） |
| `--fetch` | 实际抓取提取结果；缺省只生成可点击链接 |
| `--limit`/`--delay`/`--timeout` | 每引擎条数（默认8）/ 间隔秒（1.5）/ 超时秒（10） |
| `--json`/`--output 文件` | JSON 输出 / 报告存文件（默认仅打印） |

抓取模式实测（`python3 ${SKILL_DIR}/scripts/multi_search.py "FastAPI 教程" -e bing-cn,baidu,so360 --fetch --delay 1 --json`，退出码 0）：
```json
{"query":"FastAPI 教程","mode":"fetch","engines_ok":["bing-cn","baidu","so360"],"engines_failed":[],"result_count":22,
 "results":[{"rank":1,"title":"FastAPI 教程 | 菜鸟教程","url":"https://www.runoob.com/fastapi/fastapi-tutorial.html","engines":["bing-cn","so360"],"snippet":""}]}
```
链接模式（约 0.3 秒、零网络）输出 Markdown 表格逐行列各引擎可点击搜索链接。

## 输出规范

抓取模式结构：
```json
{"query":"asyncio TimeoutError","mode":"fetch","searched_at":"2026-10-11T17:00:00",
 "engines_ok":["bing-int","bing-cn"],"engines_failed":[{"engine":"google","reason":"网络不可达/超时（可能需国际网络）"}],"result_count":14,
 "results":[{"rank":1,"title":"…","url":"https://…","engines":["bing-int","bing-cn"],"snippet":"…"}],
 "search_links":{"bing-int":"https://cn.bing.com/search?q=…&ensearch=1"}}
```
最终回答应含：检索结论、编号来源清单（标题+链接）、失败引擎与原因、检索日期。

## 示例

1. **中文热点**：`python3 ${SKILL_DIR}/scripts/multi_search.py "大模型 发布" -e baidu,so360,sogou --time w --fetch` → 去重 20+ 条，给 3 条有 2+ 来源佐证的消息，单源传闻标"待核实"。
2. **英文报错**：抓 `https://cn.bing.com/search?q=RuntimeError+%22Event+loop+is+closed%22+site:stackoverflow.com&ensearch=1`，补一轮不加 `site:` 的必应中国结果 → 列 SO 高票答案与官方 issue。
3. **全部被拦截**：告知哪些引擎被限流，改输出必应中国/360/DDG 可点击链接表格（链接模式必然可用），建议浏览器打开。
4. **文件定向**：`web_fetch({"url": "https://cn.bing.com/search?q=RAG+%E8%AF%84%E6%B5%8B+filetype%3Apdf&ensearch=0"})` + `python3 ${SKILL_DIR}/scripts/multi_search.py "RAG evaluation" --vertical baiduxs --fetch` → 列 PDF 直链标题、来源站点。

## 边界条件 / 错误处理 / 风险 / FAQ

脚本已处理，手工流程同样对待：

| 情况 | 行为与处理 |
|---|---|
| 查询词为空/纯空格 | 报错退出提示关键词，不发请求 |
| 引擎 id 拼写错误 | 列出未知 id 后退出，不静默忽略 |
| `--limit`/`--timeout` 0或负、负 `--delay` | 参数校验报错退出 |
| 查询含 `&`、`#`、`%`、引号、中文 | 脚本自动百分号编码；手工拼 URL 同样（`%20`、中文百分号、`&`→`%26`） |
| 超长查询（编码后 >1800 字符） | 给拆分建议；引擎可能截断 URL |
| 冷门词零结果 | 返回 0 条保留搜索链接，链接模式退出码 0 |
| 抓取全失败且零结果 | 退出码 1，仍打印链接与失败原因 |
| 输出目录不存在/无写权限 | 提示路径/权限问题退出 |
| 同查询重跑结果不同 | 实时排序/地区化所致，属正常 |
| HTTP 403/418/503 | 访问首页建内存会话、等 2 秒重试 1 次；仍失败换端点（DDG lite、Google `gbv=1`）或必应/Ecosia；转链接模式 |
| HTTP 429 | 停该引擎 30 秒以上，不再连发；`--delay` 调到 3 |
| 连接超时/不可访问 | 国内改用 `bing-cn/baidu/so360`，勿反复重试 |
| 验证码/人机校验 | 立即停止不规避；换引擎或请用户浏览器打开 |
| HTTP 200 但无结果 | 报"未解析到结果"；换引擎重试，链接模式可用 |
| 引擎中转链接 | 百度/搜狗 `/link?url=` 保留；360 从 `data-mdurl` 还原真实地址 |
| 中文乱码 | 脚本按响应头→UTF-8→GB18030 解码；手工按 UTF-8 |
| 标题与内容不符 | 内容农场/标题党；多源命中与域名可信度加权，打开原文核实 |

**合规底线**：仅合法公开信息检索，遵守服务条款与 robots；不规避验证码、不模拟登录、不做账号操作。顺序请求、1.5 秒间隔、单引擎最多重试 1 次、遇验证码立即停止；无登录态、Cookie 仅内存不落盘、不收集个人数据、默认不写文件；仅 Python 3.7+ 标准库零 pip，目标仅公开搜索 URL。

FAQ：①不默认查全部 16 个——反爬易封 IP，多数问题 2–4 个足够，`--all` 内置顺序延时；②Google/DDG 打不开——大陆用国内组，英文用必应国际入口（`ensearch=1`）或 Ecosia；③模型知识有截止日期，本技能拿真实 URL 实时结果可核实；④微信文章抓不到——搜狗微信风控严，单次即止，改用搜狗网页或链接模式；⑤百度/搜狗链接是引擎中转（`baidu.com/link?url=…`），点击正常跳目标；⑥脚本只提取标题与链接，需正文用抓取工具逐页阅读。

## 已知限制 / 依赖

- 结果页 HTML 随改版变化；提取失败退回链接模式，不影响可用。
- 无登录态：公众号历史文章、付费墙、私域社群无法获取。
- 百度/360/搜狗中转链接无法在不多发请求下还原真实 URL，报告保留可点击地址。
- Startpage、Brave、Qwant 反爬强，抓取成功率低，主要适合链接模式。
- 时间过滤对 Google、搜狗、DuckDuckGo 有统一参数；必应、360 无稳定短参数，建议"关键词+年份"收窄。
- 本技能只"找到线索"，结果可能有误或过时，关键决策须打开原文二次核实。
- 依赖：网页抓取 Agent（方式A）/ Python 3.7+ 仅标准库（方式B）/ OS 不限 / 无需 API Key / 国内组大陆直连，国际组需国际互联网。
