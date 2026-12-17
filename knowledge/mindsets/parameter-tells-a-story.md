---
name: parameter-tells-a-story
description: 看到一个陌生参数不知道该测什么漏洞类型时读这条——参数名本身就是线索，它告诉你服务端拿它做了什么，从而直接指向对应的漏洞类。给出参数→漏洞类型的映射表与推理步骤。
human_summary: 别看到参数就无脑丢 payload 字典。先问「服务端拿这个参数干了什么」——答案往往直接告诉你该测 SQLi 还是 SSRF 还是路径穿越。
kind: mindset
audience: [human, agent]
tags: [方法论, 参数推理, 假设生成, 数据流]
related_skills: [recon-and-methodology, ssrf-server-side-request-forgery, sqli-sql-injection, ssti-server-side-template-injection]
---

# 参数即故事

## 一句话主张

**每个参数都在讲述服务端用它做了什么——听懂这个故事，你就知道该测哪类漏洞。**

## 为什么成立

漏洞不是凭空存在的，它依附于**服务端对输入的处理动作**。有处理，才有可能出错。

而参数的命名，恰恰暴露了这个处理动作：

- 一个叫 `filename` / `file` / `path` 的参数，服务端几乎必然要碰文件系统 → 那里可能有路径穿越或命令注入；
- 一个叫 `url` / `callback` / `webhook` 的参数，服务端几乎必然要发起 HTTP 请求 → 那里可能有 SSRF；
- 一个叫 `template` / `tpl` / `content` 的参数，服务端几乎必然要渲染 → 那里可能有 SSTI。

所以推理方向是**从参数反推处理动作，从处理动作反推漏洞类**，而不是反过来拿着 payload 字典挨个试。后者是在黑暗里乱射，前者是知道靶子在哪再瞄准。

## 怎么落地

拿到一个参数，执行三步：

**第一步：问它做什么。** 看参数名、看它所在的功能、看它出现在哪个请求里。

**第二步：查映射表。** 下面是高频的参数→处理动作→漏洞类型对应：

| 参数线索 | 服务端动作 | 优先测的漏洞类 |
|---|---|---|
| `filename` `file` `path` `download` | 文件系统交互 | 路径穿越 / 任意文件读 / CMDi |
| `url` `callback` `webhook` `feed` `image_url` | 发起 HTTP 请求 | SSRF |
| `template` `tpl` `content` `message` | 模板渲染 | SSTI |
| `xml` `data` (XML body) | XML 解析 | XXE |
| `id` `uid` `order_id` `user` | 数据库查询 / 对象引用 | SQLi / IDOR / BFLA |
| 任何被过滤的参数 | 有过滤规则 | WAF 绕过 / 编码绕过 |
| 用户可见内容 | 存储后展示 | 存储型 XSS |

**第三步：先看输出，再选 payload。** 你丢一个无害标记（`<h2>` 或一个唯一字符串），观察它最终出现在哪——响应体？HTTP 头？文件下载名？另一个页面的某处？**输出位置决定漏洞类型**，比参数名更可靠。

一个完整例子：参数 `avatar_url` → 服务端拉取该 URL 的图片 → 动作是「发 HTTP 请求」→ 优先测 SSRF，用内网地址 + 云元数据端点验证，而不是先试 XSS payload。

## 反例与边界

**映射表是假设生成器，不是结论。** 它告诉你「优先测什么」，不保证「一定有」。参数名可能误导——`url` 可能只是前端用来跳转，服务端根本不请求它。所以第三步的「观察输出」是必须的验证环节，跳过它就是在凭猜测下结论。

还有一类洞**不遵循这个映射**：纯业务逻辑漏洞（价格篡改、状态机绕过、并发竞争）。它们的参数名往往无害（`quantity`、`couponId`），故事不在参数里，而在**流程**里。这类要靠 `business-logic-vulnerabilities` 的建模思维，本条不适用。
