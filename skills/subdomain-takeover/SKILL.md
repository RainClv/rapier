---
name: subdomain-takeover
description: >-
  子域名接管——目标存在指向已下线云资源的悬空 CNAME/NS/MX 记录时用。
category: web
layer: technique
tags: [technique, web, subdomain, takeover]
---

# 技能：子域名接管 —— 检测与利用剧本

> **加载判据**：涵盖 CNAME/NS/MX 接管、按服务商的指纹匹配、认领流程以及防御监控。

## 1. 核心概念

子域名接管发生在以下情况：

1. `sub.target.com` 有一条指向外部服务的 DNS 记录（CNAME、NS、A）
2. 该外部资源**已不再配置**（S3 bucket 被删除、Heroku app 被移除等）
3. 攻击者可以在服务商处**注册/认领**那个确切的资源名
4. 攻击者从而控制 `sub.target.com` 下提供的内容

**影响**：cookie 窃取（父域 cookie）、OAuth token 截获、在可信域名下钓鱼、CORS 绕过、通过白名单子域名实现 CSP 绕过。
## 2. 检测方法论

### 2.1 CNAME 枚举

```
1. 收集子域名（amass、subfinder、assetfinder、crt.sh、SecurityTrails）
2. 对每个域名解析 DNS：
   dig CNAME sub.target.com +short
3. 对每个 CNAME → 检查 CNAME 目标是否返回 NXDOMAIN 或服务商错误
4. 将错误响应与指纹表比对（第 3 节）
```

### 2.2 关键信号

| 信号 | 含义 |
|---|---|
| CNAME → `xxx.s3.amazonaws.com` + HTTP 404 "NoSuchBucket" | S3 bucket 已删除，可认领 |
| CNAME → `xxx.herokuapp.com` + "No such app" | Heroku app 已删除 |
| CNAME → `xxx.github.io` + 404 "There isn't a GitHub Pages site here" | GitHub Pages 无人认领 |
| CNAME 目标域名本身返回 NXDOMAIN | 目标域名已过期或从未存在 |
| CNAME → 服务商但 HTTP 200 显示默认停车页 | 可能可认领也可能不可 —— 需验证 |

### 2.3 自动化工具

| 工具 | 用途 |
|---|---|
| `subjack` | 自动检查 CNAME 接管 |
| `nuclei -t takeovers/` | Nuclei 接管检测模板 |
| `can-i-take-over-xyz`（GitHub） | 哪些服务存在漏洞的参考资料 |
| `dnsreaper` | 多服务商接管扫描器 |
| `subzy` | 快速子域名接管验证 |
## 3. 服务商指纹表

| 服务商 | CNAME 模式 | 指纹（HTTP 响应） | 可否认领？ |
|---|---|---|---|
| **AWS S3** | `*.s3.amazonaws.com` / `*.s3-website-*.amazonaws.com` | `NoSuchBucket`（404） | 是 —— 创建同名 bucket |
| **GitHub Pages** | `*.github.io` | `There isn't a GitHub Pages site here`（404） | 是 —— 创建仓库 + 启用 Pages |
| **Heroku** | `*.herokuapp.com` / `*.herokudns.com` | `No such app` | 是 —— 创建同名 app |
| **Azure** | `*.azurewebsites.net` / `*.cloudapp.azure.com` / `*.trafficmanager.net` | 各种默认页面、NXDOMAIN | 是 —— 注册对应资源 |
| **Shopify** | `*.myshopify.com` | `Sorry, this shop is currently unavailable` | 是 —— 创建店铺，添加自定义域名 |
| **Fastly** | 指向 Fastly 边缘的 CNAME | `Fastly error: unknown domain` | 是 —— 把域名加入 Fastly 服务 |
| **Pantheon** | `*.pantheonsite.io` | `404 Site Not Found`（带 Pantheon 标识） | 是 |
| **Tumblr** | `*.tumblr.com`（自定义域名 CNAME） | `There's nothing here` / `Whatever you were looking for doesn't exist` | 是 |
| **WordPress.com** | 指向 `*.wordpress.com` 的 CNAME | `Do you want to register` | 是 —— 在 WP.com 认领域名 |
| **Zendesk** | `*.zendesk.com` | `Help Center Closed` / 错误页带 Zendesk 标识 | 是 —— 创建对应子域名 |
| **Unbounce** | `*.unbouncepages.com` | `The requested URL was not found` | 是 |
| **Ghost** | `*.ghost.io` | Ghost 的 `404 Not Found` | 是 |
| **Surge.sh** | `*.surge.sh` | `project not found` | 是 |
| **Fly.io** | 指向 `*.fly.dev` 的 CNAME | Fly.io 默认 404 | 是 |
## 4. 接管流程 —— 常见服务商

### 4.1 AWS S3

```
1. 确认：curl -s http://sub.target.com → "NoSuchBucket"
2. 从 CNAME 中提取 bucket 名（例如 sub.target.com.s3.amazonaws.com → bucket = "sub.target.com"）
3. aws s3 mb s3://sub.target.com --region <region>
4. 上传 index.html 证明控制权
5. 启用静态网站托管
```

### 4.2 GitHub Pages

```
1. 确认：curl -s https://sub.target.com → "There isn't a GitHub Pages site here"
2. 创建 GitHub 仓库（任意名称）
3. 添加包含 "sub.target.com" 的 CNAME 文件
4. 在仓库设置中启用 GitHub Pages
5. 等待 DNS 传播（GitHub 会验证 CNAME 匹配）
```

### 4.3 Heroku

```
1. 确认：curl -s http://sub.target.com → "No such app"
2. heroku create <app-name-from-cname>
3. heroku domains:add sub.target.com
4. 部署概念验证页面
```## 5. NS 接管 —— 高危

NS 接管比 CNAME 接管**危险得多**：你控制该区域的**全部 DNS 解析**。

### 如何发生

```
target.com NS → ns1.expireddomain.com
                 ↓
攻击者注册 expireddomain.com
                 ↓
攻击者现在控制 target.com 的全部 DNS
（A 记录、MX 记录、TXT 记录 —— 一切）
```

### 检测

```
1. 枚举 NS 记录：dig NS target.com +short
2. 检查每个 NS 域名：whois ns1.example.com → 域名是否已过期或可注册？
3. 另需检查：dig A ns1.example.com → NXDOMAIN/SERVFAIL？
4. 子委派区域：专门检查 sub.target.com 的 NS
```

### 影响

- 完整接管域名（提供任意内容、拦截邮件、通过 DNS-01 签发 TLS 证书）
- 利用 DNS challenge 从任意 CA 签发 DV 证书
- 修改 SPF/DKIM/DMARC → 以目标身份发送经过认证的邮件
## 6. MX 接管 —— 邮件截获

当 MX 记录指向已停用的邮件服务时：

```
target.com MX → mail.deadservice.com（服务已停用）
```

如果攻击者能认领 `mail.deadservice.com` 或该邮件租户：
- 接收密码重置邮件
- 截获敏感通信
- 有可能重置那些使用邮件认证的账号

### 常见场景

过期的 Google Workspace / Microsoft 365 租户 → MX 仍指向 Google/Microsoft → 攻击者创建新租户并认领该域名。
## 7. 通配符 DNS 风险

如果 `*.target.com` 有一条指向可认领服务的通配符 CNAME：
- **每一个**未定义的子域名都存在漏洞
- `anything.target.com` 都可能被接管
- 极大扩展了攻击面

检测：`dig A random1234567.target.com` —— 若能解析，说明存在通配符。
## 8. 检测与利用决策树

```
发现子域名（sub.target.com）？
├── 解析 DNS 记录
│   ├── 有 CNAME → 外部服务？
│   │   ├── HTTP 响应匹配已知指纹？（第 3 节）
│   │   │   ├── 是 → 在服务商处尝试认领（第 4 节）
│   │   │   │   ├── 认领成功 → 确认接管
│   │   │   │   └── 认领受阻（名称保留、区域锁定）→ 记录，尝试变体
│   │   │   └── 否 → 服务仍在运行，无法接管
│   │   └── CNAME 目标 NXDOMAIN？
│   │       ├── 目标是可注册域名？→ 注册它 → 完全控制
│   │       └── 目标是仍在运营服务商的子域名 → 查看服务商认领流程
│   │
│   ├── 有 NS 记录 → 外部 nameserver？
│   │   ├── NS 域名已过期/可注册？→ 注册 → 完全接管区域
│   │   └── NS 域名仍在运营 → 无法接管
│   │
│   ├── 有 MX → 外部邮件服务？
│   │   ├── 邮件服务已停用/可认领？→ 认领租户 → 邮件截获
│   │   └── 邮件服务仍在运营 → 无法接管
│   │
│   └── 有 A 记录 → IP 地址？
│       ├── IP 属于弹性云（AWS EIP、Azure、GCP）？
│       │   ├── IP 未分配？→ 认领 IP → 提供内容
│       │   └── IP 已分配给其他客户 → 无法接管
│       └── IP 属于独立服务器 → 无法接管
│
└── 接管后的影响评估
    ├── 与父域共享 cookie？→ 会话劫持
    ├── CORS 信任 *.target.com？→ 跨域数据窃取
    ├── CSP 白名单包含 *.target.com？→ 通过被接管子域名实施 XSS
    ├── OAuth redirect_uri 允许 sub.target.com？→ token 窃取
    └── 能为 sub.target.com 签发 TLS 证书？→ 完整 MITM
```## 9. 防御与修复

| 措施 | 优先级 |
|---|---|
| 停用云资源时删除 DNS 记录 | 严重 |
| 监控 CNAME 目标的 NXDOMAIN 响应 | 高 |
| 使用 DNS 监控工具（SecurityTrails、DNSHistory） | 高 |
| 删除 DNS 记录前先认领/预留资源名 | 高 |
| 审计 NS 委派 —— 确保 NS 域名归我方所有且已续费 | 严重 |
| 避免指向第三方服务的通配符 CNAME | 中 |
| 实施 Certificate Transparency 监控 | 中 |
## 10. 技巧笔记 —— AI 模型常忽略的点

1. **CNAME ≠ 可接管**：指向 S3 但返回 403 的 CNAME（bucket 存在但私有）没有漏洞。只有 `NoSuchBucket`（404）才是。
2. **S3 的区域很关键**：bucket 名是全局的，但网站端点是区域性的。尝试使用 CNAME 中对应的区域。
3. **GitHub Pages 验证机制**：GitHub 增加了域名验证 —— 组织已验证的域名无法被他人认领。检查目标是否使用了该机制。
4. **边界情况**：某些服务商（例如 Cloudfront）要求特定的 distribution 配置，而不只是认领域名。
5. **二阶接管**：`sub.target.com CNAME → other.target.com CNAME → dead-service.com` —— 必须完整跟踪整条链。
6. **SPF 子域名接管**：如果 SPF 包含 `include:sub.target.com` 而你接管了 `sub.target.com`，就可以修改它的 SPF TXT 记录来授权你的邮件服务器 → 以 `target.com` 身份发送伪造邮件。
