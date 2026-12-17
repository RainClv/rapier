# WAF 产品绕过矩阵

> **加载判据**：当你已识别出具体的 WAF 产品、需要针对该产品的绕过技术时加载本文档。
## 1. Cloudflare WAF

### 识别

- `cf-ray` 头、`Server: cloudflare`、拦截页面中提及 "Cloudflare"
- Cookie：`__cfduid`、`__cf_bm`

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| Unicode 规范化 | Cloudflare 的 Unicode 规范化方式与后端不同 —— `＜script＞`（全角）可能通过 WAF，但最终被渲染为 `<script>` |
| 分块传输体 | 把载荷拆分到多个 HTTP 分块中；Cloudflare 可能在检测前未完成重组 |
| 载荷变形（SQLi） | `/*!50000UniOn*/SeLeCt` —— MySQL 版本注释可绕过关键字匹配 |
| 载荷变形（XSS） | `<svg/onload=alert&#40;1&#41;>`、`<details open ontoggle=alert(1)>` |
| 直连源站 | 通过 DNS 历史记录、Shodan `ssl.cert.subject.cn:target.com`、邮件头等方式找到源站 IP |
| JSON 请求体 | 从 form-urlencoded 改为 JSON —— 解析器不同，规则更弱 |
| 超长参数名 | 参数名超过 128 字符可能导致 Cloudflare 跳过检测 |

### Cloudflare 专项说明

- Cloudflare 有多种 WAF 模式："Managed Rules"（Cloudflare 自研）与 "OWASP ModSecurity Core Rule Set"。两者的绕过面不同。
- Cloudflare 免费版 WAF 的规则数量显著少于 Business/Enterprise。
- Browser Integrity Check 与 Bot Management 与 WAF 是两回事 —— 不要混淆。
## 2. AWS WAF

### 识别

- `x-amzn-requestid` 头，通常部署在 ALB/CloudFront/API Gateway 之前
- 拦截响应常返回 403，并带 JSON 体或自定义错误页

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 正则复杂度 | AWS WAF 的正则规则有执行时间上限 —— 复杂输入可使正则超时 → 请求被放行 |
| 大小限制 | AWS WAF 只检测请求体的前 8KB（CloudFront 为 16KB）。该边界之后的内容不检测 |
| 自定义规则缺口 | 默认的 AWS Managed Rules 会遗漏很多边缘情况；自定义规则常有逻辑错误 |
| JSON 深度 | 深层嵌套的 JSON 对象可能超出解析器深度限制 |
| 参数中的 Base64 | AWS WAF 不会自动解码参数值中的 Base64（除非配置了自定义转换） |
| URI 与请求体规则 | 规则可能只覆盖 URI 不覆盖请求体，或相反 —— 两者都要测试 |

### AWS WAF 专项说明

- AWS WAF v2（WAFV2）有 `SizeConstraintStatement` —— 超出大小限制的请求体按配置被阻断或放行。若配置为"超限时放行"，把载荷填充到 8KB 以上即可。
- AWS Managed Rule Groups 会定期更新，但总是滞后于新出现的攻击模式。
- IP 信誉列表可能过期 —— 云厂商的新 IP 往往不在列表中。
## 3. ModSecurity + OWASP CRS

### 识别

- `Server: Apache` 或 `nginx` 且加载了 ModSecurity 模块
- 拦截页面：提及 "ModSecurity"，或返回通用 403
- 错误信息中包含规则 ID（如 `id:942100`）

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 偏执级别（PL）缺口 | PL1（默认）规则最少；PL2-4 逐级严格。多数部署运行在 PL1-2，会漏掉大量攻击模式 |
| 针对特定规则 ID 绕过 | 每条规则针对特定模式 —— 从报错中确定拦截规则 ID，专门针对该正则构造绕过 |
| SQL 注释注入 | `/*! ... */` MySQL 条件注释可绕过许多 CRS 的 SQLi 规则 |
| PL1 中的 Unicode | PL1 不检查 Unicode 编码的载荷：用 `%u0027` 表示 `'` |
| 转换顺序 | CRS 会应用 `t:urlDecodeUni,t:htmlEntityDecode`，但并非所有规则都应用全部转换 |
| Multipart 解析器 | 畸形的 boundary 可使 CRS 的 multipart 解析产生混乱 |
| 请求体大小限制 | `SecRequestBodyLimit` 默认为 13MB —— 但 `SecRequestBodyNoFilesLimit` 只有 128KB（可修改）。若只强制执行了 `NoFiles` 限制，文件上传字段中的载荷可绕过请求体规则 |

### CRS 专项说明

- CRS v4（2023+）相比 v3 显著提升了覆盖率。要确认目标的 CRS 版本。
- 异常评分模式：每条规则的违规都会累加分数，只有总分超过阈值才会拦截。让单项违规都低于检测阈值，但累积出效果。
- 配置中的 `SecRuleRemoveById` 指令可能禁用了某些规则 —— 要测试这些空洞。
## 4. Akamai（Kona Site Defender / App & API Protector）

### 识别

- `Server: AkamaiGHost`、`x-akamai-*` 头
- 拦截页面中包含错误参考编号

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 请求头注入 | Akamai 对某些请求头的处理方式不同；注入 `X-Forwarded-Host` 可扰乱路由 |
| 编码链 | 三重编码或混合编码（URL + Unicode + HTML） |
| JSON 体绕过 | Akamai 的 JSON 解析器可能不检测深层嵌套对象 |
| Slow POST | Akamai 有基于超时的防护；慢速投递可能导致检测不完整 |
| HTTP/2 push | H2 服务器推送的响应可能绕过 WAF 检测 |
| IP 轮换 | Akamai 按 IP 限速；轮换源 IP 可避开行为封禁 |

### Akamai 专项说明

- Akamai 有 "Adaptive Security Engine" —— 它会学习应用行为。不符合已学习行为的新攻击模式在初期可能绕过。
- 惩罚机制：触发 Akamai WAF 后，你的 IP 可能被限速数分钟。每次测试请使用新 IP。
- Akamai 的 Pragma 头（`Pragma: akamai-x-check-cacheable`）可能泄露有助于理解部署结构的内部路由信息。
## 5. Imperva / Incapsula

### 识别

- `X-CDN: Imperva`、`Set-Cookie: incap_ses_*`、`visid_incap_*`
- 拦截页面："Powered by Incapsula" 或 Imperva 品牌标识

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 参数污染 | 重复参数：Imperva 检测其中一处，应用处理另一处 |
| JSON 深层嵌套 | `{"a":{"b":{"c":{"d":"payload"}}}}` —— 深层嵌套 JSON 超出解析器深度 |
| Multipart 滥用 | 畸形的 multipart boundary 会扰乱 Imperva 的解析器 |
| UTF-8 BOM 注入 | 请求体开头的 `\xEF\xBB\xBF` 可能使解析器对齐发生偏移 |
| 超长 Cookie 头 | 极长的 Cookie 头可能导致检测被截断 |
| WebSocket 升级 | WebSocket 升级完成后的流量可能绕过 WAF 检测 |

### Imperva 专项说明

- Imperva 有 "Client Classification" —— 浏览器指纹识别。无头浏览器可能在 WAF 规则生效前就被阻断。请使用真实浏览器的指纹。
- Imperva 的 API 安全模块与 Web WAF 是分离的 —— API 端点的防护可能更弱。
- Imperva 的自定义规则使用 "IncapRule" 语法 —— 配置错误很常见。
## 6. F5 BIG-IP ASM / Advanced WAF

### 识别

- `Server: BigIP`、`BIGipServer` cookie、`TS` cookie 前缀
- 拦截页面："The requested URL was rejected" 并附带 support ID

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 序列化格式绕过 | ASM 对序列化数据（Java、PHP、.NET 序列化）的检测较弱 |
| JSON/XML 内容类型切换 | 在 JSON 与 XML 之间切换 —— ASM 对不同内容类型可能有不同规则集 |
| 参数元字符 | ASM 的"元字符强制检查"可用双重编码绕过 |
| Cookie 操纵 | ASM 会设置跟踪 cookie；篡改它会导致会话跟踪异常，从而影响规则应用 |
| 规避技术 | ASM 对目录遍历、多重编码等有明确的"规避检测"。但多种技术的组合仍可能绕过 |
| 学习模式利用 | 若 ASM 处于"透明"（学习）模式，则不会拦截 —— 先用明显恶意载荷测试 |

### F5 专项说明

- BIG-IP ASM 区分"攻击签名"与"违规"。签名基于模式；违规是结构性的（参数长度、数据类型）。两者都必须绕过。
- ASM 的 "Bot Defense" 模块是独立的，可通过注入 JavaScript 挑战来识别。
- `TS` cookie 中包含会话数据 —— 篡改它会让 ASM 把请求当作新会话处理。
## 7. Sucuri WAF

### 识别

- `Server: Sucuri/Cloudproxy`、`X-Sucuri-ID` 头
- 拦截页面："Access Denied - Sucuri Website Firewall"

### 已知绕过技术

| 类别 | 技术 |
|---|---|
| 标签/事件组合 | Sucuri 会拦截常见 XSS 标签，但可能漏掉：`<svg/onload>`、`<details/ontoggle>`、`<marquee onstart>` |
| SQL 函数替代 | 用 `MID()` 替代 `SUBSTRING()`，用 `CONV()` 做十六进制转换 |
| 路径遍历编码 | 用 `..%252f..%252f`（双重 URL 编码）实现目录遍历 |
| 直连源站 | Sucuri 是反向代理；找到源站 IP 即可完全绕过 |
| HTTP 方法切换 | Sucuri 对 GET、POST、PUT 的规则可能不同 |
| 空字节注入 | 参数值中的 `%00` 可能截断 Sucuri 的检测 |

### Sucuri 专项说明

- Sucuri 常见于 WordPress 站点 —— 可与 WordPress 特有的攻击向量结合使用。
- Sucuri 的 "Hardening" 功能（禁止在 uploads 中执行 PHP 等）与 WAF 规则是分开的。
- Sucuri 免费版的 WAF 规则明显弱于付费版。
## 8. 快速参考 —— 按 WAF 分类的绕过速查表

| WAF | 首要绕过向量 | 大小限制 | 关键弱点 |
|---|---|---|---|
| Cloudflare | Unicode 规范化 + 直连源站 IP | 128KB | 全角字符、免费版规则缺口 |
| AWS WAF | 请求体大于 8KB | 8KB（请求体） | 大小限制绕过、正则超时 |
| ModSecurity CRS | PL1 缺口 + MySQL 注释 | 可配置 | 偏执级别默认过低 |
| Akamai | 编码链 + Slow POST | 视配置而定 | 自适应引擎存在学习延迟 |
| Imperva | HPP + JSON 嵌套 | 未知 | 参数污染 |
| F5 BIG-IP | 序列化数据 + 学习模式 | 可配置 | 序列化检测薄弱 |
| Sucuri | 源站 IP + 替代标签 | 未知 | 规则以 WordPress 为中心 |
