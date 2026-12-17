---
name: insecure-source-code-management
description: >-
  源码管理不安全——侦察发现 VCS 路径时用。
category: cloud
layer: technique
tags: [technique, cloud, source, code, management]
---

# 技能：不安全的源代码管理 —— 路由页 + 恢复决策树

> **加载判据**：本目录保留技能名与恢复决策树。
## 1. 何时加载

- 侦察阶段已命中 VCS 元数据（`.git` / `.svn` / `.hg` / `.bzr`）、`.DS_Store`、`.env` 或备份产物。
- 需要按仓库类型选择恢复路径，而不是重新列探测清单。

## 2. 先读哪一份

| 情况 | 加载 |
|---|---|
| 完整探测清单、状态码判据、恢复工具入口 | [recon and methodology](../recon-and-methodology/SKILL.md) §13「信息泄露检测清单」 |
| 文件读取原语、编码绕过、403/404 与遍历链的关系 | [path traversal lfi](../path-traversal-lfi/SKILL.md) §0 |
| 在深入 VCS 测试前补端点/JS 面 | [api recon](../api-recon/SKILL.md) |

## 3. 恢复决策树

1. 探测 `/.git/HEAD` → 匹配 `ref: refs/heads/` → 用 Git 恢复工具转储；检查 `config` 与 `logs/HEAD` 中的机密。
2. 否则探测 `/.svn/wc.db` 或 `/.svn/entries` → 成功 → `svn-extractor` 或手工 `wc.db` + `pristine` 恢复。
3. 否则探测 `/.hg/requires` → 成功 → Mercurial dumper。
4. 否则探测 `/.bzr/README` → 用 Bazaar 工具或手工遍历路径。
5. 并行检查应用根目录及父路径的 `.DS_Store`、`.env` 与常见备份扩展名。
6. 目录 `403` + 具体文件 `200` 视为高优先级，逐文件提取；目录 `404` 先换命名惯例或父路径，不在同一路径反复换 payload。

## 4. 边界

- 先确定范围与请求速率，再做针对性恢复。
- 本页不重复 payload 清单、工具参数与备份字典；那些已归侦察技能。
- 技能名与相对链接保持不变，不影响 playbook 与可见性配置。
