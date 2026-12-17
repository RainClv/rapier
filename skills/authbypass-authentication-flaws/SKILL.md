---
name: authbypass-authentication-flaws
description: >-
  认证绕过——评估登录流程、密码重置逻辑、账号找回、MFA 绕过、token 可预测性、抗爆破、会话边界缺陷。
category: web
layer: technique
tags: [technique, web, authbypass, authentication, flaws]
---

# 技能：认证绕过 — 专家攻击剧本

> **AI 加载指令**：认证绕过专家技术——SQLi登录绕过、密码重置缺陷、token可预测、账户枚举、爆破绕过、MFA绕过。聚焦登录机制本身；JWT/OAuth见 ../jwt-oauth-token-attacks/SKILL.md。

## 0. 授权凭据测试规划（默认凭据、用户名变体、端口聚焦、字典规模）

服务凭据集（用户名/密码）：phpMyAdmin `root`,`admin` / 空,`root`,`phpmyadmin`,`admin`；FTP `ftp`,`admin`,`test` / 空,`ftp`,`admin`,`123456`；SSH `root`,`admin`,服务账户名 / `root`,`admin`,季节性变体；MySQL `root`,`mysql` / 空,`root`,`mysql`；Tomcat/Java管理后台 `tomcat`,`admin`,`manager` / `tomcat`,`admin`,`s3cret`；WebLogic `weblogic`,`admin` / `weblogic`,`welcome1`,`admin`。

用户名类别：通用管理员 `admin`/`administrator`/`root`/`test`/`guest`；支持运维 `dev`/`ops`/`sysadmin`/`service`/`backup`；基于姓名 `firstname`/`lastname`/`f.lastname`/`first.last`；邮件派生（企业邮箱左侧部分）；基于产品 `tomcat`/`weblogic`/`jenkins`/`gitlab`。

字典规模：默认后台5-50密码；已知产品内部服务用厂商专用小集合；控制薄弱消费者登录Top20/Top100；有速率限制用极小字典+请求头/轮换；离线哈希破解用大型字典。

端口面：80/443/8080/8443管理后台、22 SSH、21 FTP、3306/5432/6379/27017数据或管理服务。

## 1. SQL INJECTION 登录绕过（遗留系统、自研 ORM、原生查询）

```
Username: admin'-- / Password: anything → SELECT * FROM users WHERE user='admin'--' AND pass='anything'
Username: ' OR '1'='1'-- / Password: anything → SELECT * FROM users WHERE user='' OR '1'='1'--' AND pass='anything'
盲测：' OR 1=1-- / admin' OR 'a'='a / 1' OR '1'='1'/* / 1 or 1=1
```
逐个字段分别测试——可能只有一个字段存在漏洞。

## 2. 密码重置漏洞

- **可预测 token**：时间戳 token=1691234567890（Unix 时间）；顺序递增 token=1001,1002,1003；MD5(email)=`echo -n "user@example.com" | md5sum`；MD5(用户名+时间戳)可逆；短 token(4-6位)可爆破。测试：连续请求 3 封重置邮件，对比 token 模式。
- **token 不过期**：1.请求重置→邮件获取 token 2.等待48小时以上 3.使用旧 token→是否仍有效？
- **token 可重复使用**：1.请求重置→获得 T1 2.用 T1 完成重置 3.再次使用 T1→是否还能成功？
- **Host 头注入**（应用用 Host 生成重置 URL）：
  ```
  POST /forgot-password HTTP/1.1
  Host: attacker.com
  Content-Type: application/x-www-form-urlencoded

  email=victim@target.com
  ```
  → 重置邮件链接指向 `attacker.com/reset?token=VICTIM_TOKEN` → 受害者点击 → token 被捕获。测试：修改 `Host:` 后检查邮件重置链接指向。
- **Referer 泄露**：1.请求重置→打开带 token 的 URL 2.重置页加载第三方资源（分析、字体）→ Referer 头泄露 `https://target.com/reset?token=TOKEN` → 第三方日志收到 token
- **修改密码无需当前密码**：`PUT /api/user/password {"new_password": "hacked"}` → 不需要 current_password？结合 CSRF 账户接管

## 3. 账户枚举

- 错误消息差异：无效用户名→"User not found"；有效用户名+错密码→"Incorrect password" → 可枚举
- 响应时间差异：无效用户名→快速（不查库）；有效→稍慢（查库+哈希比对）→ timing oracle
- 重置流程：`POST /forgot-password {"email": "nonexistent@example.com"}` → "If this email exists, we sent a reset link"（正确）vs "This email is not registered"（可枚举）
- 注册端点：`POST /register {"email": "victim@example.com"}` → "Email already registered"→确认存在 vs 两者都返回 "Verification email sent"→不可枚举

## 4. 暴力破解绕过

- **N 次后锁定再重置**：锁定阈值10次→先错9次→锁定→等重置周期（30分钟/1小时）→再试9次→重复，永不永久锁定
- **基于 IP 锁定绕过**：`X-Forwarded-For: 1.1.1.1`（每次更换）/ `X-Real-IP: 2.2.2.2`，在请求头轮换 IP
- **用户名循环 vs 密码循环**：常规爆破对一用户试大量密码→锁定；反向爆破对大量用户试同一密码→用 "password123" 试所有用户→找出弱密码用户，无单一账户锁定
- **凭据填充**（HaveIBeenPwned 泄露凭据）：
  ```bash
  job_start(command='hydra -C credentials.txt https-post-form://target.com/login:"username=^USER^&password=^PASS^":"error message"', name="form-brute", timeout=300)   # RAPIER: 后台爆破；简单登录优先 session_login
  ```

## 5. 多因素认证绕过

- **2FA 完成前下发 Session Cookie**：登录（密码正确）→跳转 2FA 页→输入验证码；密码验证通过后已设 session cookie 但未检查 2FA→用 cookie 直接访问 /dashboard 跳过 2FA
- **2FA 代码爆破**：4-6 位 TOTP=最多 1,000,000 种；无锁定时暴力破解全部代码（Burp Intruder 顺序枚举）；TOTP 30 秒窗口，有些实现接受上一/下一窗口
- **关键操作有 2FA 而登录没有**：登录不需 2FA，但 DELETE /account 或 POST /transfer 需要→检查是否真校验还是只在登录校验→若只在登录校验：登录一次→后续操作无需再验证
- **备用代码滥用**：生成备用代码（8-10个，单次使用）→是否有速率限制？能否多次使用？代码很短（6-8字符）无速率限制时可爆破
- **2FA 代码重用**：TOTP 应仅一次有效→同一代码用两次→第二次是否仍有效？服务端不记录已用代码=重放攻击

## 6. OAuth / SSO 账户接管模式

- **Email Claim 信任**：1.攻击者可控 OAuth 服务商处建账户 2.设 email claim=victim@target.com 3.绑定/登录→服务端不经验证就信任 email claim→账户合并/接管
- **SSO 绑定后密码不适用**：1.绑定 Google SSO 2.忘记密码（仅 SSO 账户无密码）3."忘记密码"流程→仅 SSO 账户是否也能重置密码？→能设密码→绕过 SSO 直接登录
- **SAML 断言信任边界**（原 `saml-sso-assertion-attacks` 正文）：目标走 SAML SSO 时 token 流程不适用，在认证层检查断言：签名覆盖范围（是否必须签名、是否覆盖关键节点、是否存在签名包装）；audience/recipient/destination（是否与本 SP、ACS 端点匹配）；签发方信任（是否接受错误 IdP，或多租户签发方混淆）；重放与新鲜度（`InResponseTo`、`NotBefore`/`NotOnOrAfter` 是否校验）；账户映射（是否仅按 email 绑定、大小写折叠、信任未验证属性）；XML 解析器行为（断言处理链是否落到不安全 XML 解析面→转 XXE 技能）。

分诊顺序：①抓完整登录往返 ②确认哪些 XML 节点被签名、哪些属性驱动账户绑定 ③对比 SP 发起与 IdP 发起流程 ④测重放、属性篡改、断言位置混淆。分工：签名/受众/账户映射留本节；XML 解析器面转 [xxe xml external entity](../xxe-xml-external-entity/SKILL.md)；OAuth/OIDC token 流程转 [jwt oauth token attacks](../jwt-oauth-token-attacks/SKILL.md)。

## 7. 用户名 / 密码字段操纵

- **长密码 DoS→绕过**：bcrypt 有 72 字节限制，超过被忽略→用密码 "A"*100 注册→用 "A"*72 登录→哈希相同成功→用 "A"*71+"totally different" 登录→若发生截断前 72 字符相同则哈希一致
- **用户名空字节**：`username=admin%00` vs `username=admin`→某些字符串比较发生空字节截断→C 字符串比较中 "admin\0attacker" = "admin"
- **Unicode 规范化**："ⓢcott"→规范化为 "scott"→冒充 "scott"；"admin"（字母 a,d,m,i,n 的各种 Unicode 同形异义字）

## 8. 会话管理缺陷

- **退出登录时会话未失效**：1.登录→捕获 session cookie 2.退出登录 3.重放捕获的 cookie→是否仍有效？→服务端未使会话失效
- **权限变更时会话未重新生成**：1.低权限登录→获取 session cookie 2.管理员提升角色 3.旧 cookie 现在是否有管理员权限？→会话未重新生成，旧 token 继承新权限
- **可预测会话 token**：`base64(userid+timestamp)`→可逆；顺序递增整数→session_id 加减小数字；短随机数（32位熵）→可爆破

## 9. 认证测试清单

```
□ 在登录字段尝试 SQL injection（' OR 1=1--）
□ 测试密码重置：预测 token、Host 头注入、Referer 泄露
□ 通过错误消息 / 响应时间测试账户枚举
□ 检查 2FA：跳过步骤（直接访问 URL）、爆破代码、重用代码
□ 测试暴力破解防护：X-Forwarded-For 绕过、反向爆破
□ 检查退出登录时会话是否失效
□ 检查权限变更后会话是否重新生成
□ 测试修改密码是否要求当前密码
□ 测试超长密码（bcrypt 72 字节截断）
□ OAuth/SSO：测试 email claim 信任、SSO 后设置密码
□ 检查 remember_me token：有效期多久、是否可撤销、是否可预测？
```

## 10. 密码重置攻击矩阵（22 种模式）

1 可预测token（时间戳/ID/顺序）· 2 token未绑定用户 · 3 token出现在响应体 · 4 token在URL参数→Referer泄露 · 5 token无过期 · 6 token可复用 · 7 4-6位无速率限制 · 8 `Host: attacker.com`→链接指向攻击者域名 · 9 注册覆盖已有账户 · 10 URL直跳"设置新密码" · 11 响应篡改 `{"status":"fail"}`→`{"status":"success"}` · 12 验证码在响应中 · 13 并行会话重置 · 14 `email=victim@x.com&email=attacker@x.com` · 15 Unicode规范化 `admin@target.com`/`ADMIN@target.com`/同形异义字 · 16 重置中SQLi · 17 重置端点IDOR（改用户ID）· 18 跨协议重置 · 19 默认密保问题 · 20 token生成竞态 · 21 退出登录不使重置失效 · 22 重置链接被CDN/代理缓存

## 11. CAPTCHA/验证绕过模式（20 种方法）

1 移除captcha参数 · 2 空captcha `captcha=`/`captcha=null` · 3 重用旧captcha · 4 captcha未与会话绑定 · 5 缺服务端校验 · 6 响应篡改 · 7 POST→GET · 8 JSON content-type · 9 OCR（tesseract/ML）· 10 音频验证码弱点 · 11 SMS代码在响应中 · 12 SMS代码可预测（顺序/时间）· 13 无速率限制（爆破4-6位）· 14 代码未与手机/邮箱绑定 · 15 代码不过期 · 16 `+1234567890%00`（绕过去重仍投递同号码）· 17 `Admin@X.com`/`admin@x.com`（大小写）· 18 `user@x.com`/`user@x.com `（尾部空格）· 19 并发请求 · 20 第三方captcha绕过（reCAPTCHA site key配错）

## 12. 不安全随机性 — token 预测

- **UUID v1**（基于时间，可预测）：格式 timestamp-clock_seq-node(MAC)；MAC 地址常通过其他端点泄露；时间戳是自 1582-10-15 起以 100ns 为间隔的计数；工具 guidtool（据已知时间范围重建可能 UUID）
- **MongoDB ObjectId**：4字节时间戳+5字节随机数+3字节计数器；前4字节=Unix 时间戳→泄露创建时间；计数器顺序递增→相邻 ObjectId 可预测；知道一个即可算出附近值
- **PHP uniqid()**：`uniqid() = hex(microtime)`，输出 `5f3e7a4c1d2b3`，完全基于当前微秒级时间戳，知道大致服务器时间即可预测
- **PHP mt_rand() 恢复**：使用 Mersenne Twister；观测约 624 个输出后可恢复完整内部状态；工具 openwall/php_mt_seed；输入已知输出→恢复种子→预测所有未来值

工具：guidtool(UUID v1重建)、AethliosIK/reset-tolkien(重置token预测)、openwall/php_mt_seed(mt_rand种子恢复)、sandwich(token时间戳分析)
