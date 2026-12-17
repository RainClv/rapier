---
name: web-vuln-intel
description: Web 漏洞分类思路库——按本质结构→发现→验证→排误查用。系统找 Web 测点、判断低危异常能否升级，覆盖 desync/走私/缓存投毒/越权/业务逻辑/注入/客户端/SSRF/上传/AI 应用。用户说“这个站怎么测”“逻辑漏洞怎么找”“desync 怎么验证”时用；选读 1-2 个分类文件。
category: web
layer: technique
tags: [web, 漏洞挖掘, 分类思路, 验证, 误报排除]
agent_created: true
version: v1.0
updated: 2026-12-02
---

# Web 漏洞挖掘分类思路库

## 使用流程

1. **抽象功能**：先说清"谁的输入 → 流向哪里 → 谁执行 → 缺什么边界校验"，不要先列参数名。
2. **按分类索引选读**：只打开命中的 1–2 个分类文件，不一次载入全部。
3. **同构判断**：把当前功能与条目里的"本质结构"对照，判断因果链是否同类（不是比对字符串/Payload）。
4. **最小验证**：按条目的"最小验证步骤"设计一条可复现的 HTTP 请求；**发现 ≠ 漏洞，可复现的 PoE 才算**。
5. **未命中不硬套**：没有结构同构就按常规流程测，不为用知识而歪曲观察。

## 分类索引（按需读取）

| 类别 | 文件 | 什么时候读 | 核心结构一句话 |
|---|---|---|---|
| 1 · 协议边界 | [01-boundary-protocol.md](references/categories/01-boundary-protocol.md) | 见到 Header 注入、URL 编码换行、代理/CDN 链、缓存异常、400/501/505 扎堆 | 解码后的输入被重新序列化进 HTTP 报文 → 多跳对消息边界理解不一致 |
| 2 · 访问控制与业务逻辑 | [02-access-control-logic.md](references/categories/02-access-control-logic.md) | 见越权、支付/订单/优惠券、状态机、验证码、可枚举 ID、并发接口 | 鉴权绑定在可伪造/可预测/未校验的状态上，执行端只看表面状态 |
| 3 · 注入与代码执行 | [03-injection-execution.md](references/categories/03-injection-execution.md) | 见参数进查询/命令/模板/反序列化器，WAF 拦得奇怪 | 不可信输入进入解释器且未与代码/数据边界隔离 |
| 4 · 客户端与前端 | [04-client-side.md](references/categories/04-client-side.md) | 见净化器、富文本、Webmail、CSP、XSS 过滤、"渲染结果和预期不同" | 净化器判定口径与浏览器渲染口径不一致，跨信任边界 |
| 5 · 服务端请求与文件 | [05-server-request-file.md](references/categories/05-server-request-file.md) | 见抓取/预览/回调/上传/导出/路径参数 | 用户可控输入决定服务端动作目标，缺强约束或解析口径不一致 |
| 6 · AI 应用攻击面 | [06-ai-application-attacks.md](references/categories/06-ai-application-attacks.md) | 测 Agent 浏览器/邮件助手/文档摘要等 AI 应用 | 不可信内容沿读→解释→工具调用链抵达执行端，无信任边界 |

## 核心原则

- **思路优先，指纹靠后**：参数名、组件名、报错文案写进"辅助指纹"，只用于命中后的佐证。
- **发现 ≠ 漏洞**：任何条目都只是假设；必须落成一条可复现请求、并排除正常业务行为才算数。
- **跨组件同构**：同一因果结构在 Java/Node/PHP/.NET/网关上都可命中，手法差异写进"变体"而非拆新条目。
- **脱敏**：示例一律用占位符（`TARGET`、`PAYLOAD`），禁止真实域名/IP/账号/Cookie/token。
- **合法边界**：仅在授权资产、SRC/众测范围或自建靶场验证。
