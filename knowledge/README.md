---
name: knowledge-index
description: 思维层知识库索引。这里不教「怎么打」（那是 skills/ 的事），也不记项目史（那是 docs/ 的事），只回答三个问题——我该具备什么能力、面对目标怎么想、往哪个方向投入。人和 Agent 都从这里起步。
audience: [human, agent]
kind: index
entrypoint: true
---

# 思维层知识库

> 一句话定位：**skills/ 是招式谱，这里是心法。**

## 这是什么

RAPIER 里有三类知识，各管一件事，不要混：

| 目录 | 回答的问题 | 读者 | 形态 |
|---|---|---|---|
| `skills/`（107 个） | 这一招怎么打 | Agent 为主 | 命令、payload、checklist |
| `docs/` | 这个项目怎么改过来的 | 开发史 | 蒸馏档案、修复记录 |
| **`knowledge/`（这里）** | **我该具备什么能力、怎么想、往哪打** | **人 + Agent** | **思路、判据、方向** |

一个具体例子说明三者差别——面对一个登录框：

- `skills/api-auth-and-jwt-abuse` 告诉你 JWT 有哪些具体攻击载荷；
- Git 提交历史告诉你 RAPIER 什么时候加的 `jwt` 审计；
- **这里**告诉你「认证永远是第一优先级功能，因为它的洞直接等于账户接管」——这是**方向**，跟具体 payload 无关，换个目标照样成立。

## 三类条目

- **capabilities/（能力地图）**：一个挖洞的人需要从哪些维度构建能力。回答「我还差哪一块」。
- **mindsets/（思路方法）**：面对目标时的思考框架和判据。回答「我现在该怎么想」。
- **directions/（方向罗盘）**：哪些目标、哪些功能、哪些时间点值得投入。回答「我的时间该花在哪」。

## 双读者契约（重要）

每个条目开头都有 YAML frontmatter，**两段话写给两种读者**：

```yaml
description: >-          # 给 Agent：这段会进工具发现/检索，写清「什么时候该读我」
human_summary: >-        # 给人：一段话概述，UI 卡片上直接显示
kind: mindset            # capability | mindset | direction
audience: [human, agent]
tags: [...]              # UI 筛选 + Agent 检索
```

正文结构统一为四段，人读起来是递进的，Agent 也能按小节定位：

1. **一句话主张** — 这条心法浓缩成一句可记住的话
2. **为什么成立** — 背后的原理，不是 memorize 而是理解
3. **怎么落地** — 面对目标时的具体动作/判据
4. **反例与边界** — 什么时候不适用（这一条最容易被忽略，但最防坑）

## ⚠️ 硬约束：不进 skill listing

技能目录现有 107 个 SKILL.md，清单预算上限 17000 字符。**本目录不注册为 skill**，因此：

- 不会挤占 listing 预算，不会让靠后技能降级为仅名字；
- Agent 读取方式是**按路径按需读**（planner/worker 判断需要思路层时读具体文件），不是全量注入；
- 新增条目只需写 markdown + frontmatter，无需 `go test ./internal/norma/skill/ -run TestListingFitsBudget`，但要保证 `description` 精炼。

## 索引：按「处境」查找，不按标题猜

每行的格式是 **何时读 · 一句话主张**。先匹配你的当前处境，再决定读哪条。

### 能力地图
- [资产测绘能力](./capabilities/asset-mapping.md) — **面对新目标不知从何开始、或自评能力缺口时** · 你能看见多少攻击面，决定你上限在哪
- [业务流程逐环节走查](./capabilities/business-flow-walkthrough.md) — **挖支付/订单/优惠券/积分等多步骤流程时** · 从选品走到售后逐环节问「服务端信了客户端什么」，附 12 环节清单
- [双账号差分测试](./capabilities/dual-account-differential.md) — **验证越权/IDOR/BOLA、需要证明影响其他用户时** · A 的凭据读 B 的资源，cross-account delta 才是证据
- [变更差分审计](./capabilities/change-diff-audit.md) — **目标防护完善、常规测试打不动时** · 从修复 diff 和同栈 CVE 反推当前反模式，高分命中率假设生成
- [模板指纹通杀](./capabilities/template-mass-hunting.md) — **单点出洞后想知道能否批量复现、或遇到多个界面雷同的换皮站时** · 翻源码提指纹 → Hunter/FOFA 捞同类站 → 同一功能点批量验证，把「一个洞」变成「一类洞」
- [半回显与无回显 SSRF](./capabilities/half-blind-ssrf.md) — **发现 SSRF 但只拿到状态码/部分响应头、或完全无回显时** · 用 DNSLog + AutoRepeater 把不可见变成可验证，截图/异步作业是隐藏高价值入口
- [JS 接口还原](./capabilities/js-interface-reconstruction.md) — **后台只有登录页、想从前端找隐藏 API 时** · 从 JS 抄出接口、用服务端报错补齐参数，还原出前端没暴露的功能
- [决定性参数差分](./capabilities/decisive-parameter-diff.md) — **Cookie/Header 一堆参数不知哪个真正起作用时** · 两组样本对比筛出不一致字段，逐个爆破定位决定性参数；附数值精度边界检查点
- [漏洞研究闭环](./capabilities/vulnerability-research-loop.md) — **要把外部资料、竞品能力或挖洞经验转成 Agent 能力时** · 一手精读 → 回码核验 → 三分法分流 → 四层载体落库，拦截重复造轮子
- [Java 源码审计能力](./capabilities/java-source-audit.md) — **白盒审 Java/JakartaEE 项目、或 codeaudit 扫出一批 Java 候选要辨真伪时** · 全局防护先行 + 危险 API 反向溯源到可控参数，用误报坑点把候选筛成结论；关键字/API 映射见 [速查表](./capabilities/java-audit-quickref.md)

### 思路方法
- [覆盖 > 巧妙](./mindsets/coverage-over-cleverness.md) — **想不出花式 payload、或大目标上无从下手时** · 高危多来自系统性覆盖，不是巧妙绕过
- [参数即故事](./mindsets/parameter-tells-a-story.md) — **看到一个陌生参数、不知道该测哪类漏洞时** · 参数名告诉你服务端拿它做了什么
- [跟随过滤器](./mindsets/follow-the-filter.md) — **输入被拦截、返回 403、报错、或前端不让填时** · 过滤点是「这里有功能」的路标
- [目标会反制你](./mindsets/adversarial-environment.md) — **一次「成功」来得过于顺利、或拿到明显不该拿到的数据时** · 判据是跨时间一致性：`frozen` 说明证据没有时间维度，不能单凭它升 L2
- [可逆性优先](./mindsets/reversibility-first.md) — **要基于计数/快照/单次观测做删除、定级、下结论等不可逆动作时** · 会变的指标只配支撑可逆动作；两次运行一致才算确定性，缺席如实呈现、单点信号不按 N 行放大
- [影响 > 类型](./mindsets/impact-over-class.md) — **判断一个发现值不值得报、该定什么级时** · 由「能否对真实用户造成当前伤害」决定，不由漏洞类型名字决定；附七问门与放弃清单
- [漏洞链思维](./mindsets/chain-thinking.md) — **发现单个低危、想知道能否升级成高危时** · A→B→C 信号法 + 典型链清单，低危组合成高危
- [开发者同理心](./mindsets/developer-empathy.md) — **目标防护完善、不知从哪生成假设时** · 从开发者会偷懒的地方反推：信任边界、授权不一致、新功能未审
- [知道何时停手](./mindsets/know-when-to-stop.md) — **卡住没进展、或在浅层侦察打转时** · 5 分钟 / 1 小时止损、深度优先、拒绝 recon 螺旋
- [认证绑定信任边界](./mindsets/auth-binding-trust.md) — **测登录、绑定/解绑、第三方授权回调，或响应包里出现身份字段时** · 身份由谁决定？响应包 userid 可改、自己的 code 发给别人能用，都是认证失效；请求和响应都要抓
- [跟随输出点](./mindsets/follow-the-output.md) — **XSS payload 没反应、内容"不见了"、或只得到 Self-XSS 时** · 列表没解析去看详情，找到输出点再找「谁能看到它」，别只换 payload 字典
- [最小证明纪律](./mindsets/minimal-proof-discipline.md) — **验证要碰资金、他人数据、生产业务，或不确定推进到哪步时** · 证明到能定级就停：L1 可读/L2 可改/L3 可获权益即收，不真实获利、不留存敏感数据
- [竞态窗口](./mindsets/race-window.md) — **看到"先检查后更新"的一次性资源、余额/库存/优惠券、多步骤流转时** · 漏洞不在单个请求，而在检查与更新之间可被并发挤进去的时间缝隙

### 方向罗盘
- [目标选择](./directions/target-selection.md) — **决定把时间投给哪个目标、哪类功能时** · 选对目标比技术更重要
- [低饱和攻击面](./directions/low-saturation-surfaces.md) — **决定投给哪类漏洞、或某类已被挖透时** · 转向缓存投毒/移动端/竞态/OAuth/CI-CD 等扫描器摸不到的面，附漏洞类 ROI 表

## 给 Agent 的读取纪律

1. **先匹配处境，再读条目**：上表每行开头是「何时读」，按它选，通常只读 **1 条**就够。
2. **不确定时读最接近的 1 条**，读完仍不够再补第 2 条——不要一次读完。
3. **不要批量读全部**：条目正文合计较大。问题具体时（"这个参数怎么想"）全读是纯浪费；只有"全局怎么打"这类开放问题才值得多读几条。
4. **读完在结论里注明依据**（例如"按 parameter-tells-a-story 的映射"），方便人判断你的推理来自哪套框架。
5. 条目正文是四段式（主张 / 为什么 / 怎么落地 / 反例边界）。**只看第四段「反例与边界」也能快速排除误用**。

---

_沉淀纪律：只追加、不重读；每条独立成文，改动只动本条。新增条目请同时更新本索引。_
