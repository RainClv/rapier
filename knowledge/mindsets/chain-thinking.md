---
name: chain-thinking
description: 发现单个低危/无影响问题、想知道它能否升级成高危时读这条——漏洞链思维：把 A 当作 B 的前置条件，组合成有真实危害的链。给出 A→B→C 信号法、典型链清单、sibling 端点扩散法。
human_summary: 孤立的开放重定向没人收，但串上 OAuth 就是账户接管。低危不是没用，是还没找到它能打通的下一环。看一个发现时，多问一句「它能作为谁的入口」。
kind: mindset
audience: [human, agent]
tags: [方法论, 漏洞链, 链式挖掘, 影响升级]
related_skills: [src-acceptance-gate, business-logic-vulnerabilities]
sources:
  - https://skillmd.com/skills/gabrielmoreira/bug-bounty-2
  - https://ironimo.online/blog/bug-bounty-hunting-methodology-guide
---

# 漏洞链思维

## 一句话主张

**看到「单独影响有限」的问题，别急着判定低危——先问它能不能作为另一个高影响漏洞的前置条件。**

## 为什么成立

现代应用的安全控制层层叠加，单点突破越来越难，但**控制之间的缝隙**很多。一个在 A 点无害的行为，往往正好绕过 B 点的校验：

- 反射型 XSS 打自己没价值，但如果账户操作缺 CSRF，钓鱼就能打到管理员 → ATO；
- 开放重定向单独不收，但 OAuth 的 `state` 未校验 + redirect_uri 允许外部域 → 授权码窃取 → ATO；
- 盲 SSRF 只能 DNS 回显不收，但如果内网有暴露的管理 API → 变成内网读取；
- 存储型 XSS 打普通用户有限，但后台面板也渲染同一份数据 → admin XSS → RCE。

平台越来越倾向按「链条影响」定级，所以**会不会串链**是低危能否变现的分水岭。这也解释了为什么「覆盖 > 巧妙」里把 chaining 列为唯一需要切换到聪明模式的场景。

## 怎么落地

**A→B→C 信号法**（确认一个发现后按五步走）：

1. **确认 Bug A 真实存在**（不是理论）——先过 `impact-over-class` 的七问门；
2. **映射 sibling**：列出同控制器、同模块、同 API 组里的兄弟端点；
3. **同模式横扫**：把 A 的模式打到所有 sibling（一个地方漏鉴权，往往一组都漏）；
4. **跨类型组合**：若 sibling 命中不同漏洞类，尝试 A→B 串联；
5. **量化影响**：影响 N 个用户 / N 条记录 / 多少资金价值，**一个链写一份报告**，不拆成多份弱报告。

**典型链清单**（可直接对照排查）：

| 起点 | 串接 | 终局影响 |
|---|---|---|
| IDOR 读取 | PUT / DELETE 写操作 | 完整账户数据操控 |
| SSRF | 云 metadata → IAM 凭据外带 | RCE / 基础设施接管 |
| 存储型 XSS | session cookie 是否 HttpOnly | 会话劫持 → ATO |
| 开放重定向 | OAuth redirect_uri 外部域 | auth code 窃取 → ATO |
| S3 bucket 列举 | JS bundle 里的 secrets | OAuth 链 / 凭据泄露 |
| 限速绕过 | OTP 爆破 | ATO |
| GraphQL introspection | field-level 鉴权缺失 | 批量 PII |
| Debug 端点 | 环境变量 → 云凭据 | 基础设施访问 |
| CORS 反射 Origin | 带凭据请求 | 凭据化数据窃取 |
| Host 头注入 | 密码重置投毒 | ATO |

**第二序思维（second-order）**：输入不一定当场回显。关注「写入 A 处、在 B 面板渲染」的存储型 XSS，「先请求 URL、30 秒后异步发起」的二阶 SSRF——用 OOB（带外）通道确认，而不是盯即时响应。

## 反例与边界

- **不能靠假设串链**：「这个以后可能连上 X」不算链，必须把链实际搭出来、每一环都有证据。搭不出来就按起点本身的影响定级。
- **别把一个链拆成多份弱报告**：拆开每份都像 informational，合起来才是 critical。
- **链越长越要控制影响**：验证每一步都遵守授权边界，外带测试用自己控制的 OOB 域名，不碰真实用户数据、不做破坏性操作。
- **来源口径**：链清单为公开实战文章（二手）的归纳，用于生成测试假设；具体是否成立必须在目标上用真实请求/响应证明。
