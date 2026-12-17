---
name: clickjacking
description: >-
  点击劫持——测试目标页面能否被 frame 嵌入时用。
category: web
layer: technique
tags: [technique, web, clickjacking]
---

# 技能：点击劫持 —— 路由页

> **加载判据**：点击劫持（UI 覆盖攻击）的判据、PoC 形态、反帧绕过与检查清单已并入 [csrf-cross-site-request-forgery §17](../csrf-cross-site-request-forgery/SKILL.md)。
## 1. 先判定是否属于本面

1. 目标状态变更页能否被 `<iframe>` 加载：检查 `X-Frame-Options`（DENY / SAMEORIGIN / 已弃用的 ALLOW-FROM）与 `Content-Security-Policy: frame-ancestors`；**frame-ancestors 优先**。两者皆缺失即可嵌入。
2. 页面有反帧脚本但无 `frame-ancestors` 时，通常仍可绕过。
3. 确认隐藏 iframe 内存在单次点击即可生效的高价值动作（如 OAuth 授权、账号删除、管理操作）。

## 2. 路由

| 场景 | 加载 |
|------|------|
| UI 覆盖触发同源状态变更、CSRF token 绕过、多步/拖放 PoC、sandbox 反帧绕过 | [csrf-cross-site-request-forgery §17](../csrf-cross-site-request-forgery/SKILL.md) |
| 通过 CSP 指令面绕过嵌入限制 | [csp-bypass-advanced](../csp-bypass-advanced/SKILL.md) |
| 与悬空标记注入串链 | [dangling-markup-injection](../dangling-markup-injection/SKILL.md) |

## 3. 不变量

- 技能名、清单描述与入站链接保持有效；正文归并后清单预算不受影响。
- 可被嵌入只是前置条件，必须完成实际状态变更验证才能记为发现。
