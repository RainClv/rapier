---
name: xslt-injection
description: >-
  XSLT 注入——用户可控 XSLT/样式表输入或转换端点在内时用。
category: web
layer: technique
tags: [technique, web, xslt, injection]
---

# 技能：XSLT 注入 —— 路由页

> **加载判据**：当用户能影响 XSLT、样式表或 XML→HTML 转换端点时，加载 [xxe-xml-external-entity §19](../xxe-xml-external-entity/SKILL.md) 获取完整判据与处理器路径。
## 1. 先判定是否属于 XSLT 面

1. **找汇聚点**：`xslt`、`stylesheet`、`transform`、`template` 参数、SOAP 样式表、报表生成器、XML→HTML 转换器。
2. **确认样式表被执行**：注入无害标记 `<xsl:value-of select="'XSLT_PROBE_OK'"/>`，看输出是否变化。
3. **指纹识别处理器**：`system-property('xsl:vendor')` / `('xsl:version')` / `('xsl:vendor-url')`，据引擎家族选后续路径。

加固解析器禁用外部 DTD 只否掉实体向量，不能否掉 `document()`；扩展函数被禁用时，回到文件读取 / SSRF 面继续验证。

## 2. 路由

| 场景 | 加载 |
|------|------|
| XSLT 端点、处理器家族、`document()` / EXSLT / PHP / Java / .NET 路径 | [xxe-xml-external-entity §19](../xxe-xml-external-entity/SKILL.md) |
| 通用 XML 解析（不流经 XSLT）的 DTD / 实体 / OOB 判据 | [xxe-xml-external-entity](../xxe-xml-external-entity/SKILL.md) §1–§18 |
| `document(http:…)` 或实体 URL 触发的服务端请求 | [ssrf-server-side-request-forgery](../ssrf-server-side-request-forgery/SKILL.md) |

## 3. 不变量

- 技能名、清单描述与 playbook 中的同向手法名保持不变；正文归并后清单预算不受影响。
- 没有单一通用扫描器能替代与目标同引擎、同版本的行为验证。
