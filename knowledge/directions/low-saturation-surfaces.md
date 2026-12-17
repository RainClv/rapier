---
name: low-saturation-surfaces
description: 决定把时间投给哪类漏洞、或发现某个漏洞类已被众人挖透时读这条——避开拥挤的红海漏洞类，转向扫描器覆盖不到、竞争小的低饱和攻击面，用同样的技术拿到更高产出。
human_summary: 反射型 XSS、缺失安全头这种人人都在扫的洞，奖励低、竞争烈。把时间花在缓存投毒、移动端 API、竞态、OAuth、CI/CD、业务逻辑这些扫描器摸不到的地方，性价比高一个量级。
kind: direction
audience: [human, agent]
tags: [方向, 低饱和, 漏洞类选择, 投入产出, ROI]
related_skills: [business-logic-vulnerabilities, api-recon]
sources:
  - https://skillmd.com/skills/gabrielmoreira/bug-bounty-2
  - https://ironimo.online/blog/bug-bounty-hunting-methodology-guide
---

# 低饱和攻击面

## 一句话主张

**同样的技术，投在人人都在扫的漏洞类上产出趋近于零；投在扫描器摸不到的面上，产出高一个量级。**

## 为什么成立

漏洞挖掘的期望收益 = 该类漏洞密度 × 你的覆盖能力 × 单洞奖励 − 竞争折损。反射型 XSS、安全头缺失这类：

- 自动化工具人人会跑，第一个发现者早已拿走奖励；
- 平台明确判 informational / out-of-scope，奖励为零；
- 竞争者密度最高，折损最大。

而低饱和攻击面普遍具备三个特征：**需要手工理解业务、扫描器覆盖不到、评审容易遗漏**。它们不是更难的洞，而是更少人愿意花时间理解的洞。

## 怎么落地

**漏洞类 ROI 参考**（来自公开方法论的定性排序，非定量 benchmark）：

| 漏洞类 | 严重性 | 可发现性 | ROI |
|---|---:|---:|---:|
| SSRF → 云 metadata | Critical | 中 | 极高 |
| IDOR 涉及敏感数据 | High–Critical | 高 | 极高 |
| 认证绕过 | Critical | 低 | 高 |
| 存储型 XSS → admin | High–Critical | 中 | 高 |
| SQLi | Critical | 低（现代应用少） | 发现即高 |
| 业务逻辑漏洞 | Medium–High | 中 | 高（独特、难重复） |
| 反射型 XSS | Medium | 高 | 中（拥挤） |
| 缺失安全头 | Informational | 极高 | 零（通常 out-of-scope） |

**优先投入的低饱和方向**：

- **缓存投毒 / 请求走私**：需要手工构造，扫描器基本不覆盖；
- **移动端与旧 API**：移动端 API 往往更旧、更弱、鉴权更松（见 `developer-empathy`）；
- **竞态条件（race）**：优惠券、积分、转账、一次性资源的并发滥用；
- **OAuth / OIDC / SAML**：redirect_uri、state、签名剥离、authorization code 流转；
- **CI/CD 与云配置**：流水线密钥、云桶策略、debug 端点；
- **业务逻辑**：支付、退款、积分、状态机（见 `business-flow-walkthrough`）。

**快速赢点（低成本先扫一遍）**：子域接管、`.git` / `.env` 暴露、默认口令后台、JS secrets、CORS 错误配置、云桶暴露、GraphQL introspection、Spring Actuator 等 debug surface、Firebase 开放读取。

**决策流程**：读 scope → 查历史公开报告看哪类真的付款 → 看技术栈定假设 → 选一个低饱和漏洞类 → 深度优先打透（见 `know-when-to-stop`）→ 串链升级（见 `chain-thinking`）→ 按影响定级（见 `impact-over-class`）。

## 反例与边界

- **低饱和不等于高价值**：冷门洞若不能证明真实伤害，仍是 informational。永远用 `impact-over-class` 复核。
- **不要完全放弃红海**：快速赢点仍需扫一遍（成本低），只是不在上面死磕。
- **ROI 排序是定性参考**：来自公开方法论文章的归纳，不同项目、不同时期差异大。选目标时以该项目历史公开报告的付款类型为准（见 `target-selection`）。
- **来源口径**：为二手方法论交叉验证结论，不作为奖励保证。
