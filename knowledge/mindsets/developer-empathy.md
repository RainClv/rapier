---
name: developer-empathy
description: 面对一个看似「防护完善」的目标、或不知该从哪生成漏洞假设时读这条——从开发者的视角反推「哪里最可能偷懒」，用信任边界、授权不一致、新功能未审三条线索生成假设。
human_summary: 别把自己当攻击者猜 payload，把自己当开发者想「我会把校验放在哪、哪里会漏」。九个地方都查了权限，第十个没查——那个第十个就是洞。
kind: mindset
audience: [human, agent]
tags: [方法论, 假设生成, 开发者视角, 信任边界, 授权不一致]
related_skills: [business-logic-vulnerabilities, authbypass-authentication-flaws, api-recon]
sources:
  - https://skillmd.com/skills/gabrielmoreira/bug-bounty-2
  - https://ironimo.online/blog/bug-bounty-hunting-methodology-guide
---

# 开发者同理心

## 一句话主张

**漏洞不是随机的——它长在开发者最容易偷懒、最容易假设「这里已经安全」的地方。**

## 为什么成立

现代框架的默认安全能力已经很强，直接用工具扫 OWASP Top 10 越来越难出成果。真正拉开差距的是**假设生成能力**：在发包之前，先根据技术栈、功能、参数名推断「服务端大概率怎么实现、哪里会做错」。

三条被反复验证的高产线索：

1. **信任边界错位**：输入在哪里被当成「已经验证过」？内部服务之间、Web 与移动端之间、前端与 API 之间，最容易把「另一个入口已经校验」当假设。
2. **授权不一致**：九处检查了权限，第十处没检查——一处漏，往往一组漏。开发是同一个人写的，逻辑会复刻。
3. **新即未审**：近 30 天上线的新功能、新接口，安全成熟度最低，补丁率和评审覆盖都最差。

## 怎么落地

**三问生成假设**（对每个功能点执行）：

- **开发者走了什么捷径？** 校验放在 controller、middleware 还是 DB 层？放在最外层的，内部入口可能绕过。
- **信任边界在哪？** 画出「不可信输入 → 被认为可信」的跨越点（网关、内部 API、异步队列、Webhook）。
- **这里是新的还是旧的？** 新功能优先；旧功能查历史 CVE 与修复 commit。

**指纹 → 假设速查表**：

| 看到的线索 | 优先生成的假设 |
|---|---|
| `Server: nginx/1.18` | 路径穿越、alias 穿越 |
| `X-Powered-By: Express` | Node.js、原型链污染、eval 注入 |
| `X-Powered-By: PHP/8.1` | 类型杂耍（type juggling）、反序列化 |
| `X-Amz-Request-Id` | S3 托管 → 桶配置错误 |
| 参数名 `url / callback / webhook / next` | SSRF / 开放重定向 |
| 参数名 `id / user_id / org_id` | IDOR / BOLA |
| 移动端独有 API | 更旧、更弱、鉴权更松 |

**What Changed / CVE 种子审计**（从历史反推当前）：

1. 找同目标的公开报告 → 找修复 commit → 读 diff → 在当前代码 grep 同样的反模式；
2. 收集 5–10 个同技术栈的历史 CVE，复现旧模式，再在新代码里找同类问题；
3. 对比新旧 API 文档、Web vs Mobile、免费用户 vs 付费用户的响应差异——**diffs find bugs**。

**思维清单**（每次测试前过一遍）：crown jewel（只打穿一个点，打什么伤害最大）、follow the money（支付/账单/积分/退款）、API the mobile app uses、authorization inconsistency、new == unreviewed、think second-order。

## 反例与边界

- **假设必须变成实验**：每个推断都要落成一个具体的 HTTP 请求去验证，「我觉得这里可能有问题」不算发现。只有真实请求/响应差异才能把假设升级为发现。
- **别用开发者视角替代覆盖**：这只是假设生成器，不是穷举器。和 `coverage-over-cleverness` 配合——覆盖保证不漏，同理心保证优先打对地方。
- **对 4xx/5xx 保持敏感**：框架 trace 可能是链的入口，但也可能只是噪音，需回一手核实。
- **来源口径**：为公开实战文章（二手）的方法归纳；指纹→假设表用于生成测试假设，具体漏洞必须在目标上验证，不因「看到 Express」就预设存在原型链污染。
