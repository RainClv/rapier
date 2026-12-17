---
name: saml-sso-assertion-attacks
description: >-
  SAML SSO 断言攻击——测试签名校验、断言包装、受众限制、ACS 处理、XML 信任边界与企业 SSO 缺陷时用。
category: web
layer: technique
tags: [technique, web, saml, sso, assertion]
---

# 技能：SAML SSO 与断言攻击 —— 路由页

> **加载判据**：本目录保留技能名与发现入口，正文已整合进主技能。
## 1. 何时加载

- 企业 SSO 使用 SAML 请求或响应，或看到 `SAMLRequest`、`SAMLResponse`、XML 断言、ACS 端点。
- 登录流程涉及外部 IdP 与浏览器 POST/redirect 绑定。

## 2. 先读哪一份

| 情况 | 加载 |
|---|---|
| 签名覆盖、audience / recipient / destination、签发方信任、重放新鲜度、账户映射 | [authbypass authentication flaws](../authbypass-authentication-flaws/SKILL.md) 的「SAML 断言信任边界」 |
| XML 解析器行为、类 XXE 的断言处理链 | [xxe xml external entity](../xxe-xml-external-entity/SKILL.md) 的「SAML XXE」 |
| OAuth / OIDC token 流程与非 SAML 的 SSO 替代方案 | [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md) |

## 3. 最小顺序

1. 先在 `authbypass` 完成断言信任边界检查。
2. 断言处理链落到 XML 解析器时再转 XXE。
3. 目标实际走 OAuth/OIDC 时转 JWT/OAuth，不在 SAML 页展开 token 流程。

本页只负责路由；技能名和相对链接保持不变，不影响 playbook 与可见性配置。
