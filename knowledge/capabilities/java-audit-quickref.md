---
name: java-audit-quickref
description: >-
  java-source-audit 的配套速查表——Java 漏洞类的审计关键字/危险 API 精确映射、审计要素三问、
  与误报坑点全清单。当已经确定要审某个 Java 漏洞类、需要"具体搜什么关键字、看到哪些 API 要回溯、
  什么情况该主动不报"时读这条。
human_summary: >-
  一张按漏洞类排好的表：每类给要搜的关键字、要回溯的危险 API、判定要素，以及专门防误报的坑点。
  agent 白盒扫描时按图索骥，人复核时对照排除。
kind: capability
audience: [human, agent]
tags: [能力地图, 白盒审计, Java, 速查表, 关键字, 误报]
related_skills: [java-source-audit]
sources:
  - 安恒信息《JAVA源代码安全审计指南》Ver1.0（文档编号 AH-SH-BZ-L001，2020-09-04）
---

# Java 审计速查表

> 配套主线见 [`java-source-audit.md`](java-source-audit.md)。下表均为**候选锚点**：命中不等于漏洞，
> 须回溯到可控参数、核对全局防护、并经 proof/复测确认。审计要素通用三问：参数是否可控 / 是否有
> 有效全局防护 / 是否用了安全 API。

## 一、漏洞类 → 关键字 / 危险 API / 审计要素

### 输入输出校验缺陷

| 漏洞类 | 审计关键字（全局搜） | 危险 API / 拼接形态 | 判定要素 |
|---|---|---|---|
| SQL 注入 | `select` `from` `where`、`${` | `Statement`、`createStatement`、JDBC `+`/`append()`/`Concat`；拼接侧 MyBatis `${}`、iBatis `$param$` | 全局 SQL 过滤器是否覆盖；是否预编译（`prepareStatement`/`#{}`/`:id`/`?`）；是否拼接；参数是否可控 |
| XSS | `out.print` | `@ResponseBody return`、未编码输出点 | 全局过滤器；输出编码(HTML/JS)；前端框架防护范围；富文本单独审 |
| XPath 注入 | `XPathExpression` | `xpath.compile(... + 变量 + ...)` | 参数可控 / 全局过滤 / XPath 语句拼接 |
| XML 注入 | `DocumentBuilder` | `DocumentBuilder.parse`、`Transformer` | 参数可控 / 全局过滤 / 服务端数据条目限制 / REST XML 格式 |
| XXE | `DocumentBuilder` `xml` | `javax.xml.parsers.DocumentBuilder`、`XMLStreamReader`、`org.jdom.input.SAXBuilder`、`org.jdom2.input.SAXBuilder`、`SAXParser`、`org.dom4j.io.SAXReader`、`org.xml.sax.XMLReader`、`SAXSource`、`TransformerFactory`、`SAXTransformerFactory`、`SchemaFactory`、`javax.xml.bind.Unmarshaller`、`javax.xml.xpath.XpathExpression`、`DocumentHelper.parseText` | 参数可控 / 是否禁用外部实体 / REST XML / 白名单策略 / 中间件相关性 |
| 命令注入 | `Runtime` `exec` | `Runtime.getRuntime().exec()`、`ProcessBuilder.start()`、`GroovyShell.evaluate()` | 参数可控 / 全局过滤 / 命令参数是否白名单 |
| CRLF 注入 | `logger` `Header` | 写入 header/log 的可控参数 | 参数可控 / 全局过滤 `\r\n` |
| 不安全的重定向 | `location` `redirect` | `response.sendRedirect(...)` | 客户端可控 URL / 信任域名列表 / 是否检查；可构造成绝对 URL 且无防护才成立 |
| SSRF | `URL` `HttpClient` `HttpURLConnection` | `HttpClient.execute`、`HttpClient.executeMethod`、`HttpURLConnection.connect`/`getInputStream`、`URL.openStream`、`Socket`、`ImageIO` | 参数可控 / 是否限制 IP+端口范围 / 是否限制协议 |
| 文件包含 | `include` `c:import` | `<jsp:include page="${...}"/>` | 模板参数是否可控（`include` 限本应用，`c:import` 可跨应用但只显示字符串） |

### 访问与控制

| 漏洞类 | 审计关键字 | 判定要素 |
|---|---|---|
| 水平越权 | `getParameter("userId")` 等以客户端 ID 查数据 | 参数可控 / 是否鉴权；数据身份标识应从 session/redis 取，不由客户端传 |
| 垂直越权 | 管理接口 URL | 是否设置权限控制（多角色项目先查全局过滤器鉴权逻辑） |
| CSRF | `token` `csrftoken` | 是否有 CSRF 防护机制；最终提交页面是否使用防护（Referer 不算防护；移动端一般不考虑） |

### 文件操作

| 漏洞类 | 审计关键字 | 判定要素 |
|---|---|---|
| 任意文件上传 | `MultipartFile` `文件上传` | 文件类型检查 / 上传路径限制 / 重命名或 `\u0000` 过滤 / 大小限制 / 路径是否可猜或直接返回；能传 webshell 判高危 |
| 路径遍历 | 下载：`Content-Disposition`、`attachment;filename=`、`ResponseEntity`、`download`、`getFile`、`getWriter`；读取：`new File`；删除：`File.delete` | 参数可控 / 是否过滤 `../`、`%` / 是否校验下载权限或路径 |

### 其余类

| 漏洞类 | 审计关键字 | 判定要素 |
|---|---|---|
| 错误异常处理不当 | `@ExceptionHandler`、`e.printStackTrace()` | 异常是否抛出到客户端 / 是否有全局异常处理器 / 是否配置自定义错误页（异常未进日志=不安全；catch 未进日志=低危提醒） |
| Session 安全 | `session` `session-timeout` `invalidate` | 登录/注销是否更新 session / 认证时长是否过长 / sessionid 是否经 URL 泄露 / session 值注入 |
| Cookie 安全 | `Cookie` `setMaxAge` | 有效期是否过长 / 是否设 httponly、secure / 是否存敏感信息 |
| 敏感信息传输存储 | 密码、身份证号、电话号码、银行卡号 | 登录密码是否加密 / 注册改密是否 hash / 输出是否脱敏 / 内存明文是否及时清空 / 是否明文硬编码或写在配置文件 |
| 加密算法安全 | `Des` `Rc4` `Aes` `Md5` `Sha-1` | 弱算法 / AES 位数<128 / 无盐 / 非 CBC/GCM 模式 / 密钥硬编码 / MD5 自实现或无盐 / SHA-1 位数不足 / 数据重要性 |
| 资源未释放 | `InputStream` `OutputStream` `BufferedReader` | 声明的流对象是否都 `.close()` |
| 不安全第三方组件 | dependency-check 扫描 | 组件版本是否有已知漏洞（对 CNVD / snyk.io/vuln 比对）；如 fastjson 反序列化、Struts2 RCE |
| 登录暴力破解 | `登录` `login` | 是否有验证码机制 / 账户锁定机制 |
| 验证码安全 | `code` | 一次有效 / 伪随机且位数足够 / 服务端校验 / 重要验证码不返回前端 |
| 短信邮件炸弹 | `邮件` `mail` `短信` `smscode` | 是否有防轰炸强机制（时间戳/序列号/可靠验证码） |
| 参数合法性校验 | 金额、数量、比率、价格 | 范围与合理性判断（金额>0、数量>0 且≤库存、利率在区间）；正则误用见坑点 |
| 业务流程跳跃/绕过 | 分步骤接口、身份校验接口 | 是否前端控制流程 / 后端功能是否分离 / 后续步骤是否关联前序身份与校验结果 |

## 二、SQL 预编译 vs 拼接（Java 各框架对照）

| 框架 | 安全（预编译/占位符） | 危险（拼接） |
|---|---|---|
| JDBC | `prepareStatement` + `?` | `+` / `append()` / `Concat` |
| MyBatis | `#{}` | `${}` |
| iBatis | `#param#` | `$param$` |
| Hibernate | `:id` 一类占位符 | `+` / `append()` / `Concat` |

判据：表名、字段名、排序关键字等动态部分不能预编译，修复用**白名单**；只要存在字符串拼接，即便同处用了预编译仍有注入风险。参数不可控的拼接只作不规范编码提示，不定漏洞。

## 三、误报坑点全清单（14 条）

| # | 漏洞类 | 坑点 → 正确判定 |
|---|---|---|
| 1 | XSS | `<c:out>` 默认做 HTML 编码，避免误报 |
| 2 | XXE | 与中间件也有关，避免误报；先确认中间件行为 |
| 3 | 命令注入 | `exec` 非 shell：首命令不是 `cmd.exe`/`/bin/bash`，一般不构成严重任意命令执行 |
| 4 | CRLF | 高版本中间件已修复 → 先确认版本，已修复判低风险 |
| 5 | CRLF | 现代浏览器已修复 header CRLF → 实际存在概率极低 |
| 6 | SSRF | `HttpURLConnection`/`HttpClient`/`Request`/`okhttp` 只支持 http/https，威胁较低；`URLConnection`/`URL` 支持 `file:`，可任意文件读 |
| 7 | CSRF | Referer 不作为防护手段；移动端服务器不建议考虑 CSRF |
| 8 | 文件上传 | JDK 1.7_40+ 对 `\u0000` 原生防护，白盒注意误报 |
| 9 | 参数合法性 | `m.matches()` 自带 `^$`（全串匹配）；`m.find()` 无边界；`m.lookingAt()` 只从头匹配——`1.2asdf` 在 lookingAt 下返回 true，别按"缺边界"误报 |
| 10 | 常规 | 静态命中一律是候选；源码位置本身不升格漏洞等级，须 proof 流量绑定或独立复测 |
| 11 | 常规 | 修复建议查《Java 安全编码规范》，定级查 Web 渗透测试规范，不由本表决定 |
| 12 | 全局 | 全局过滤器/拦截器/装饰器/切面若覆盖所有入口，可整类否掉；判定前先画全局防护地图 |
| 13 | 项目 | `web.xml` 缺失正常（注解替代），去 `.java` 找注解，别当配置缺失报 |
| 14 | 时效 | 坑点里"已修复"依赖具体版本，指南成文于 2020，落地必须读目标实际版本 |

## 四、审计范围备忘

- **白盒**：自动化工具 + 人工读源码，理解结构与类依赖，按业务模块读码找安全缺陷。
- **灰盒**：白盒 + 黑盒结合——黑盒验证白盒发现的缺陷是否真实存在，黑盒发现的风险反向定位到代码。
- **正向**：业务功能/数据流 → 逐环节查业务安全控制 → 数据流分析归类威胁。
- **反向**：漏洞特征定位风险代码 → 反向回溯数据流到 HTTP 输入 → 结合框架提方案。
- **混合**：掌握关键代码全貌后结合两者，精力集中在小范围代码段，更快更准（默认姿态）。
