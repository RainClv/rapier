---
name: change-diff-audit
description: 面对一个防护看起来很完善、常规测试打不动的目标时读这条——用「What Changed / CVE 种子审计」从历史修复和已知漏洞反推当前代码的同类反模式，是一种假设生成能力。
human_summary: 打不动的新目标，别硬刚。去看它最近改了什么、同技术栈出过什么 CVE、历史报告里的洞是怎么修的——修复 diff 会告诉你开发者惯用什么模式，而那个模式往往还在别处复刻。
kind: capability
audience: [human, agent]
tags: [能力地图, 假设生成, CVE, 变更审计, diff]
related_skills: [recon-and-methodology, insecure-source-code-management]
sources:
  - https://skillmd.com/skills/gabrielmoreira/bug-bounty-2
  - https://ironimo.online/blog/bug-bounty-hunting-methodology-guide
---

# 变更差分审计

## 一句话主张

**代码的历史比现状更会说话——修复过什么、改过什么、同栈出过什么 CVE，直接告诉你现在该往哪打。**

## 为什么成立

一个防护完善的目标，说明显性问题已被清理，随机扫很难出洞。但开发者改代码会留下**模式**：

- 修复一个越权时只改了那一个接口，同模块其他接口仍是同样写法 → 复刻的洞还在；
- 引入新框架/新功能时带来新的攻击面，评审往往滞后 → 「新即未审」；
- 同技术栈的历史 CVE，其利用模式在新代码里可能换皮重现。

所以最高效的问题不是「这里有什么洞」，而是「**这里最近变了什么、别人在同类代码上栽过什么**」。这比盲测命中率高得多，且是自动化扫描做不到的。

## 怎么落地

**What Changed 四步法**：

1. **找类似报告**：在 HackerOne / Bugcrowd / 厂商公告里找同目标或同技术栈的公开漏洞报告；
2. **找修复 commit**：定位该问题对应的修复提交（GitHub 公共仓库、CHANGELOG、版本发布说明）；
3. **读 diff**：看开发者怎么修的——改了哪一行、加了什么校验、放在哪一层；
4. **grep 反模式**：在当前代码/接口里搜同样的未修复写法，打到所有 sibling。

**CVE 种子审计**：

- 识别技术栈（响应头、JS bundle、招聘信息、GitHub 仓库、BuiltWith/Wappalyzer）；
- 收集该栈 5–10 个近一年高危 CVE（NVD / CNVD），理解每个的触发模式；
- 在当前应用中复现旧模式：试参数、试路径、试配置，看是否同类问题重现。

**指纹 → 具体假设**（不只看版本，要形成假设）：

| 线索 | 假设方向 |
|---|---|
| `X-Powered-By: Express` | 原型链污染、eval 注入 |
| `X-Powered-By: PHP/8.1` | 类型杂耍、反序列化 |
| `Server: nginx` | path traversal / alias 穿越 |
| Spring Boot 版本 | 查近一年 Spring 系高危 CVE |
| 前端依赖版本（npm audit） | 已知 CVE 组件 |
| 4xx/5xx 响应体里的框架 trace | 链的入口 / 路径泄露 |

**Diffs find bugs**：对比新旧 API 文档、Web vs Mobile、免费 vs 付费用户响应、测试环境 vs 生产配置——差异处就是校验不一致处。

## 反例与边界

- **版本存在 ≠ 漏洞存在**：看到某版本只能生成「去验证」的假设，不能直接当结论报。公开 EXP 要在授权范围内验证，避免打挂生产。
- **历史修复不等于当前安全**：修一处不代表修一类，这正是本方法要利用的缝隙；反过来，也别假设「修过了就一定是洞」，要实测。
- **一手优先**：优先读官方公告、补丁 diff、原始报告；二手拆解文章只作线索，关键事实打开原文核实——这与 [`knowledge/capabilities/vulnerability-research-loop.md`](vulnerability-research-loop.md) 的一手优先纪律一致。
- **来源口径**：方法来自公开实战文章（二手）的归纳；具体 CVE 与版本需回 NVD/CNVD 一手核验后才可作为定量结论。
