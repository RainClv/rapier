# RAPIER 文档中心

> 面向 V1.0.1 · 基于源码核对 · 根仓库说明见 [README.md](../README.md)。

RAPIER 是 LLM 多 Agent 驱动的自主渗透测试与白盒审计工作台：单二进制交付，PostgreSQL 做唯一权威源，双图记忆 + 四角色协作把一次测试拆成目标分解、规划、执行、人在环路操舵的闭环。

## 文档地图

| 文档 | 文件 | 读者 / 解决什么 |
| :--- | :--- | :--- |
| 概览 | [overview.md](overview.md) | 产品定位、核心能力、整体架构、安全边界 |
| 产品介绍 | [product.md](product.md) | 对外介绍、目标用户、功能全景、差异化 |
| 指南 | [guide.md](guide.md) | 安装部署、配置、启停、备份恢复、排障 |
| 能力 | [capabilities.md](capabilities.md) | 双图记忆、四角色协作、工具与技能、知识库、代码审计、报告 |
| 参考 | [reference.md](reference.md) | 包地图、入口链路、API 索引、环境变量、核对命令 |
| 版本记录 | [version-history.md](version-history.md) | V1.0.1 版本内容与升版本同步清单 |
| 版本号管理 | [versioning.md](versioning.md) | SemVer 规则、发布前同步清单、tag 与验证流程 |
| 任务流程图 | [task-flow-diagram.md](task-flow-diagram.md) | 任务全生命周期流程图 |

## 文档约定

- **以代码为准**：结论来自源码与运行实例，不采信历史注释里的过时描述。
- **数字给核对口径**：规模数字随版本变化，正文给出核对命令。
- **不收录真实凭据**：配置示例只写占位值；真实密码、API key、token 与密钥不入库。
- **默认示例值**：`POSTGRES_PASSWORD=change-me-please`、DSN 示例 `postgres://user:pass@db.example.com:5432/rapier?sslmode=require`，仅用于说明格式。

## 规模口径（当前实测）

| 项 | 值 | 核对命令 |
| :--- | :--- | :--- |
| 版本 | V1.0.1 | `grep '"version"' web/package.json` |
| Go 源文件 | 565 个（含 38 个测试文件） | `find . -path ./web -prune -o -name '*.go' -print \| wc -l` |
| HTTP 去重路径 | 285 条 | 见 [参考 · API 索引](reference.md#4-api-索引) |
| 数据表 | 86 张 | `grep -oiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db/schema.sql \| sort -u \| wc -l` |
| 技能 | 107 个 | `ls skills \| wc -l` |
| 前端页面 | 43 个 | `find web/src/app -name 'page.tsx' \| wc -l` |
| 大知识库 | CVE×CPE 3,109,826 · CVE 参考 1,360,555 · OSV 1,724,935 行 | `cat data/kb/big/rapier-big.meta` |
