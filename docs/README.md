# RAPIER 文档中心

> 面向当前开发态 · 基于源码核对 · 根仓库说明见 [README.md](../README.md)。

RAPIER 是 LLM 多 Agent 驱动的自主渗透测试与白盒审计工作台：单二进制交付，PostgreSQL 做唯一权威源，双图记忆 + 四角色协作把一次测试拆成目标分解、规划、执行、人在环路操舵的闭环，每个结论都由可复核的工件支撑。

## 文档地图

按读者目的组织，不按时间堆砌：

| 文档 | 文件 | 读者 / 解决什么 |
| :--- | :--- | :--- |
| 概览 | [overview.md](overview.md) | 第一次接触：产品定位、核心能力、整体架构、四角色闭环、工作台与边界 |
| 产品介绍 | [product.md](product.md) | 产品宣讲 / 对外介绍：一句话定位、目标用户、功能全景、差异化、典型场景、技术规格 |
| 指南 | [guide.md](guide.md) | 上手使用：安装部署、配置、初始口令、启停、构建换装、备份恢复、排障 |
| 能力 | [capabilities.md](capabilities.md) | 能力专项：双图记忆、四角色协作、工具与技能、知识库双轨、后渗透工作台、代码审计、报告导出 |
| 参考 | [reference.md](reference.md) | 工程参考：包地图、入口与链路、API 索引、环境变量、前端工程、核对命令 |
| 版本记录 | [version-history.md](version-history.md) | 当前版本 V1.0.1、版本标识来源与升版本同步清单 |
| 任务流程图 | [task-flow-diagram.md](task-flow-diagram.md) | 任务全生命周期：创建 → 准入 → 引擎 → 规划/执行闭环 → 目标判定 → 终态（Mermaid 图 + 状态机 + 数值常量） |

## 文档约定

- **以代码为准**：结论来自源码与运行实例，不采信历史注释里的过时描述。
- **数字给核对口径**：API 路径数、表数、技能数随版本变化，文中给出核对命令，不写死为权威值。
- **不收录一次性产物**：审计草稿、被取代的设计稿、第三方原文不进产品文档；历史档案另存 `.audit/`。
- **测试代码**：仓库保留少量回归测试（磁盘 38 个 `*_test.go`，其中 4 个纳入版本跟踪），以隔离库为主；本文不涉及测试流程细节。

## 规模口径（当前实测）

| 项 | 值 | 核对命令 |
| :--- | :--- | :--- |
| 版本 | V1.0.1（前端 `package.json`；二进制版本由 `-ldflags -X main.version` 注入） | `grep '"version"' web/package.json` |
| Go 源文件 | 565 个（含 38 个测试文件） | `find . -path ./web -prune -o -name '*.go' -print \| wc -l` |
| HTTP 去重路径 | 285 条 | 见 [参考 · API 索引](reference.md#4-api-索引) |
| 数据表 | 86 张（schema.sql） | `grep -oiE 'CREATE TABLE (IF NOT EXISTS )?[a-z_]+' pkg/db/schema.sql \| sort -u \| wc -l` |
| 技能 | 107 个 | `ls skills \| wc -l` |
| 前端页面 | 43 个 | `find web/src/app -name 'page.tsx' \| wc -l` |
| 大知识库 | CVE×CPE 3,109,826 · CVE 参考 1,360,555 · OSV 1,724,935 行 | `cat data/kb/big/rapier-big.meta` |
