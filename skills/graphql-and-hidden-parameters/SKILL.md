---
name: graphql-and-hidden-parameters
description: >-
  GraphQL 与隐藏参数——探查 introspection、批量请求、未公开字段、隐藏参数、schema 滥用、GraphQL 授权缺口时用。
category: web
layer: technique
tags: [technique, web, graphql, hidden, parameters]
---

# 技能：GraphQL 与隐藏参数 —— 路由页

> **加载判据**：本目录保留技能名与发现入口，正文已整合进三份主技能。
## 1. 何时加载

- 目标存在 GraphQL 端点（`/graphql`、`/gql`），或 REST 文档暗示有可选、已弃用、未公开字段。
- 批处理数组同时影响认证判定、对象授权或速率限制。

## 2. 先读哪一份

| 情况 | 加载 |
|---|---|
| schema 发现、introspection 受限、隐藏字段与前端请求体对比 | [api recon](../api-recon/SKILL.md) 的「文档与 Schema 面」 |
| 对象 ID、关联字段、仅管理员字段的越权验证 | [idor broken object authorization](../idor-broken-object-authorization/SKILL.md) 的「GraphQL 对象与批处理授权」 |
| 批处理改变认证或速率行为 | [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md) 的「认证边界上的速率限制与批量滥用」 |

## 3. 最小顺序

1. 先在 `api-recon` 完成端点与隐藏字段清单。
2. 涉及对象归属的字段再转 IDOR 做 A-B 对照。
3. 涉及登录/限流差异的转 JWT/OAuth 批量滥用小节。

本页只负责路由；技能名和相对链接保持不变，不影响 playbook 与可见性配置。
