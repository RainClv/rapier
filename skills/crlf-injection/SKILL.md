---
name: crlf-injection
description: >-
  CRLF 注入——用户输入进入 HTTP 响应头时用。
category: web
layer: technique
tags: [technique, web, crlf, injection]
---

# 技能：CRLF 注入 —— 路由页

> **加载判据**：本目录保留技能名与核心判定；重复的检查清单、编码矩阵与升级链已并入相邻技能。
## 1. 核心判定

CRLF（`\r\n` / `%0D%0A`）是 HTTP 头的分隔符。用户输入未经净化进入响应头时：单个 CRLF 可生成新头，双 CRLF 结束头部并进入响应体。先确认反射位置（`Location` / `Set-Cookie` / 自定义头 / 日志字段），再判断升级方向。

## 2. 先读哪一份

| 情况 | 加载 |
|---|---|
| 通用响应头判据、编码绕过矩阵、会话固定、302 Location 劫持、日志注入 | [http host header attacks](../http-host-header-attacks/SKILL.md) 的「通用响应头注入（CRLF）判据」 |
| 响应可缓存且注入内容被 CDN/代理分发 | [web cache deception](../web-cache-deception/SKILL.md) §3「CRLF 响应拆分 → 缓存投毒」 |
| 请求边界/分帧不一致 | [request smuggling](../request-smuggling/SKILL.md) |
| 邮件头 sink 与 SPF/DKIM/DMARC | [email header injection](../email-header-injection/SKILL.md) |
| Java 服务在 WAF 层阻断 CRLF 编码 | [ghost-bits-cast-attack](../ghost-bits-cast-attack/SKILL.md) |

## 3. 收口顺序

1. 确认输入是否反射到响应头，以及反射在头名还是头值。
2. 按编码绕过矩阵验证单个/双 CRLF 是否生效；矩阵与易受攻击代码模式在 Host 头技能。
3. 命中后按升级方向收口：会话固定 / 重定向劫持 / 缓存投毒 / 邮件头注入 / 请求走私。
4. 响应体注入构成 XSS 时，再按 [xss cross site scripting](../xss-cross-site-scripting/SKILL.md) 的证据门槛收口。

## 4. 边界

- 仅用于授权评估。
- 本页不重复 payload、编码矩阵与检查清单；技能名和相对链接保持不变，不影响 playbook 与可见性配置。
