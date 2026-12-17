---
name: dual-account-differential
description: 需要验证越权/IDOR/BOLA/授权不一致、或想证明一个发现确实影响"其他用户"时读这条——用攻击者账号与受害者账号做跨账号差分，是证明越权类漏洞唯一可靠的实证方法。
human_summary: 测越权光看自己账号的请求没用——你必须注册两个账号，用 A 的凭据去读 B 的资源。差异（cross-account delta）才是证据，前端隐藏不算修复。
kind: capability
audience: [human, agent]
tags: [能力地图, 越权, IDOR, BOLA, 差分测试, 实证]
related_skills: [idor-broken-object-authorization, business-logic-vulnerabilities]
sources:
  - https://skillmd.com/skills/gabrielmoreira/bug-bounty-2
  - https://ironimo.online/blog/bug-bounty-hunting-methodology-guide
---

# 双账号差分测试

## 一句话主张

**越权类漏洞不可凭单个账号推断——必须用两个账号做对照，用「跨账号差异」当证据。**

## 为什么成立

越权的本质是「服务端没校验资源归属」。只看自己的请求，你无法区分：

- 服务端正确校验了归属，只是返回了你的数据；
- 服务端根本没校验，谁传 ID 就返回谁的数据。

唯一可靠的区分方法是**拿 B 的 ID，用 A 的凭据去访问**：如果返回了 B 的数据，归属校验缺失成立。这也是为什么匿名侦察会错过高价值漏洞——很多 IDOR、BOLA、AI agent 的数据串号只在登录后、且跨账号时才暴露。

## 怎么落地

**准备**：两个独立账号（attacker A / victim B），必要时两个手机号、两个邮箱。记录各自的：用户 ID、订单 ID、资源 ID、token。

**差分矩阵**（逐格验证）：

| 维度 | A 的操作 | 期望（安全） | 有洞的表现 |
|---|---|---|---|
| 水平越权 | A token 读 B 的 `user_id` 资源 | 403 / 404 | 返回 B 的数据 |
| 垂直越权 | 普通用户访问 `/admin/*` | 403 | 进入后台功能 |
| 数字 ID | `1234` → `1235`、`1236` | 只返回自己的 | 枚举到他人数据 |
| UUID ID | 先用 B 获取资源 ID，再用 A 访问 | 403 | 返回 B 的数据 |
| 角色参数 | `role=user` → `role=admin` | 服务端重算角色 | 提权成功 |
| 组织切换 | `org_id` 换成 B 的组织 | 403 | 跨租户读写 |
| 失效性 | 注销后继续用原 Cookie/Token | 401 | 仍能访问 |

**证据采集**：保存 A 用自己 token 的请求与响应、A 用自己 token 带 B 的 ID 的请求与响应——**两组对照**才是 cross-account delta。单贴一个响应包不算证明。

**重点接口**：用户中心、订单详情、数据查询/导出、后台管理、任何带 `id / user_id / uid / account_id / org_id / role` 的端点。

**判定要点**：

- 前端隐藏按钮、接口返回里去掉字段 —— 都不算修复，服务端仍要校验归属；
- 写操作（PUT/DELETE）比读操作严重一级；触达 admin endpoint 是 critical；
- 一个地方漏，同模块 sibling 大概率也漏——用 `chain-thinking` 横扫。

## 反例与边界

- **别碰真实用户数据**：差分只用自己的两个测试账号。用真实用户 ID 验证属于越界。
- **凭据纪律**：Cookie / Bearer token 不进日志、不进 Agent 记忆、不进 `repr()`；报告里对 token 打码。
- **不是所有 ID 可枚举都能报**：UUID 难猜本身不是防护，但需要先有合法途径拿到 B 的 ID；拿不到就换思路，别爆破。
- **ai-ml 场景**：LLM 读取其他用户数据/上下文同样按 IDOR 定级（High），用同样的双账号差分验证。
- **来源口径**：来自公开实战方法（二手）的归纳；具体参数与状态码以目标实现为准。
