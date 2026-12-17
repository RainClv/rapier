---
name: java-source-audit
description: >-
  面对 Java/JakartaEE 项目的白盒源码审计、或 codeaudit 扫出一批 Java 候选不知道哪些是真洞时读这条——
  先画全局防护地图，再从危险 API 反向回溯到可控参数，用误报坑点把候选筛成结论。给出三种审计方法、
  七步流程、审计要素三问与关键字溯源法；完整 API 映射与误报清单见 java-audit-quickref.md。
human_summary: >-
  白盒审计 Java 不要一上来就找某类洞。先摸清技术栈和全局过滤器——它一句话就能否掉你一半的发现；
  再拿危险 API 当锚点，顺着数据流倒着走到 HTTP 输入。扫出来的每一条都只是候选，指南里那十几个坑点
  专门告诉你哪些"命中"其实是框架、中间件或浏览器早就堵死的假阳性。
kind: capability
audience: [human, agent]
tags: [能力地图, 白盒审计, Java, 源码审计, 数据流, 误报治理]
related_skills: [xxe-xml-external-entity, deserialization-insecure, sqli-sql-injection, cmdi-command-injection, ssrf-server-side-request-forgery, idor-broken-object-authorization, csrf-cross-site-request-forgery, insecure-source-code-management]
sources:
  - 安恒信息《JAVA源代码安全审计指南》Ver1.0（文档编号 AH-SH-BZ-L001，2020-09-04）
---

# Java 源码审计能力

## 一句话主张

**全局防护先于漏洞点，危险 API 先于 payload——白盒审计是从 API 倒着走回输入的溯源游戏，每一步都要问"这真是洞，还是框架已经堵死的假阳性"。**

## 为什么成立

黑盒心法（参数即故事、跟随过滤器）面对的是运行中的应用；白盒多了一层源码，也因此多了三种黑盒没有的打法：

- **正向审计**：从业务功能和数据流出发，逐环节问"服务端在这里信了客户端什么"，从业务角度归类威胁。适合摸清一个新项目。
- **反向审计**：从特定漏洞的特征（SQLi、XSS、XXE、SSRF、反序列化）直接定位风险代码，再反向回溯数据流到 HTTP 输入。适合带明确目标快速出结论。
- **混合审计**：在掌握关键代码全貌后结合两者——用代码示例缩小范围、用数据流确认风险，把精力压到小段代码上。指南明确说这是**更快更准**的打法，也是 RAPIER 的默认姿态。

白盒能这么打，是因为源码里有两个黑盒看不到的免费路标：**全局防护**（过滤器、拦截器、切面、request 装饰器）和**危险 API 的精确位置**。前者决定"这个洞类是否整体失效"，后者让你可以从 sink 反向走到 source，而不是从 source 盲猜 sink。

但源码也制造了黑盒没有的陷阱：框架默认行为、中间件版本、JDK 版本、浏览器修复都会让"静态命中"变成假阳性。所以白盒的第一纪律不是"多报"，而是**报准**——这和 RAPIER codeaudit 的立场一致：`semgrep`/内置规则命中一律是候选，须人工核对上下文并经 proof 流量绑定或独立复测才能升格，源码位置本身不升格漏洞等级。

## 怎么落地

**七步流程**（项目级，来自指南"常规审计流程"）：① 按需求估算代码行数 → ② 拿源码、配审计环境（大项目给足内存，工具会把整棵 AST 拉进内存）→ ③ 读需求/索 API 手册、需要黑盒验证时要运行环境和测试账号 → ④ 导入 IDE 看结构、分辨项目类型 → ⑤ dependency-check 查第三方依赖已知漏洞 → ⑥ Fortify/CheckMarx/FindSecBugs 做初扫 → ⑦ 按时间和客户要求做人工审计。机器扫在人工之前，人只复核机器给不了判断的候选。

**第一步永远是画全局地图，不是找洞。** 先落这几类事实，后面每个洞的判定都要引用它们：

| 要看什么 | 具体标志 |
|---|---|
| 构建与框架 | `pom.xml` / `build.gradle`；SSH(Struts2+Spring+Hibernate) / SSM(SpringMVC+Spring+MyBatis) / SSI / SSJ；是否前后端分离；是否用模板引擎（jsp/freemarker/thymeleaf） |
| 全局防护点 | `implements Filter` / `implements HandlerInterceptor` / `extends HandlerInterceptorAdapter` / `extends HttpServletRequestWrapper`(request 装饰器) / `@Aspect` 切面 |
| 关键配置 | `web.xml`、Spring/MyBatis/Hibernate 配置、`@Configuration`；`web.xml` 缺失是正常现象（注解替代），去 `.java` 里找注解 |
| 会话/异常全局策略 | `session-config` 生命周期、全局异常处理器、自定义错误页 / SpringBoot 500 页 |

**审计要素三问**（每个洞类都套这三问，来自指南的"审计要素"模板）：① 参数是否用户可控？② 是否有全局防护，规则是否符合安全要求、是否覆盖所有入口？③ 是否用了安全 API（预编译、参数化、白名单）？三问里有任一问是"否/有缺口"，才进入数据流确认。

**反向溯源法**：拿危险 API 当锚点（映射见 [`java-audit-quickref.md`](java-audit-quickref.md)）→ 全局搜关键字定位代码行 → 沿数据流逐步向上回溯到用户可控参数（HTTP 请求体、Header、Cookie、数据库回读值）→ 判断可控性与防护覆盖 → 只对"可控 + 无有效防护"的命中下结论。SQL 注入在代码里搜 `select`/`from`/`where`；XXE 搜 `DocumentBuilder`；文件上传搜 `MultipartFile`。参数不可控但写法危险时，只作不规范编码的风险提示，不定漏洞。

**SQL 注入的 Java 特化**（预编译判定，最容易误判的一类）：预编译是 `prepareStatement`；MyBatis 用 `#{}`、iBatis 用 `#param#`、Hibernate 用 `:id`、JDBC 用 `?` 占位符——这些是安全侧。拼接侧是 MyBatis `${}`、iBatis `$param$`、Hibernate/JDBC 的 `+`/`append()`/`Concat`。关键判据：**字段、表名、关键字这类动态部分本就不能预编译，修复要用白名单**；而且只要存在字符串拼接，即使同处用了预编译，仍有注入风险。

## 反例与边界

**误报坑点（完整 14 条见 [`java-audit-quickref.md`](java-audit-quickref.md)）——最容易把假阳性当洞报的几条：**

- **命令执行**：Java 的 `Runtime.exec` 不是 shell。如果首命令不是 `cmd.exe` / `/bin/bash` 这类支持命令链的语法，一般不会构成严重任意命令执行。报之前先看第一个参数是什么。
- **XSS**：`<c:out>` 默认就做 HTML 编码；React/Vue/Angular 在其防护范围内的输出点不算；富文本编辑器不走全局过滤器，要单独审。这些不排除，就会批量误报。
- **CRLF 注入**：高版本中间件和现代浏览器都已修复该问题——纯白盒要先跟研发确认中间件版本，已修复的判低风险。
- **SSRF**：`HttpURLConnection`/`HttpClient`/`Request`/`okhttp` 只支持 http/https，威胁有限；只有 `URLConnection`/`URL` 支持 `file:` 协议，才可能任意文件读。同一个"可控 URL"，用的 API 不同，结论不同。
- **文件上传**：JDK 1.7_40 及以上对 `\u0000` 截断有原生防护，别再按老版本报空字节绕过。
- **参数合法性**：Java 正则 `matches()` 默认全串匹配（自带 `^$`）、`find()` 无边界、`lookingAt()` 只从头匹配——审计时先分清用的是哪个，别按"缺 `^$`"误报。

**边界：**

- **静态命中 ≠ 可利用**。这是本条目反复强调的第一纪律：所有 API 映射和关键字只是假设生成器，结论必须由数据流可达性 + 防护覆盖 + proof/复测共同支撑。
- **版本与时效**。指南成文于 2020 年，坑点里"中间件/浏览器/JDK 已修复"的判断依赖具体版本，落地时必须读目标实际版本，不能拿 2020 年的默认值套今天的栈。
- **只覆盖 Java/JakartaEE Web 栈**。指南以 SSH/SSM/SpringBoot/JSP 为主；纯反序列化 gadget、JNDI 注入等深水区另有 `deserialization-insecure`、`jndi-injection` 等 skill，本条目只负责"怎么审、怎么判"，不替代具体利用链知识。
- **不替你定级**。修复建议参照《Java 安全编码规范》，风险评级参照 Web 渗透测试规范；本条目给的是发现与去伪的判断框架，定级按项目自己的标准。
