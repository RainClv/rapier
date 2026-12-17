---
name: business-logic-vulnerabilities
description: >-
  业务逻辑漏洞——工作流、竞态条件、价格操纵、优惠券滥用、状态机、多步授权缺口。
category: web
layer: technique
tags: [technique, web, business, logic]
---

# 技能：业务逻辑漏洞 — 专家攻击剧本

> **加载判据**：业务逻辑缺陷对扫描器不可见，漏洞赏金回报极高。

## 1. 价格与数值操纵

- 负数量/负价（校验 `amount>0` 常忽略货币）：`Add to cart with quantity: -1`；`Update quantity to: -100`；`{"quantity": -5, "price": -99.99}` → 余额入账/免费到手/反向转账。
- 小数"0元购"：`{"id": 114016, "skuQty": 0.02}`（¥500→¥10）；`FoodNum=0.01`（68→0.68元）。拦截提交改 `skuQty`/`FoodNum`=`0.02` → 结算（`unit_price*quantity` 未强制整数）。
- 丢弃必填字段：`{"prizeIdList": ["6264e6948fe587000113e2d9"], ...}` → 删数组 → `{"prizeIdList": [], ...}` → `{"ok": true, "payType": "free"}`。修复：字段必传+服务端校验内容。
- 整数溢出：`quantity: 2147483648`（INT_MAX+1→负）；`price: 9999999999999`（→0）；`amount=999999999` → 应付 `0`。测试前协调，可能崩支付。
- 舍入：`Item price: $0.001`；`Order 1000 items → each rounds down → total = $0.00`；`¥0.019` → 扣 `¥0.01`/入账 `¥0.02`，净赚 `¥0.01`/轮。
- 汇率滞后：`Deposit at rate X` → `Rate changes` → `Withdraw at new rate → profit`。促销叠加：`FREE50 → 5折`；`REFER10 → 额外10%`；`loyalty points`；`Total: -$5（免费+返利）`。

## 2. 竞态条件

**判据**：检查-更新非原子时，并发请求在写入前均通过检查。`POST /api/use-coupon`（并行20）/ `POST /api/redeem-gift`（同码并行）/ `POST /api/withdraw-funds`（同余额并行）。`Thread 1: check(balance >= 100) → TRUE`；`Thread 2: check(balance >= 100) → TRUE（线程1扣款前）`；各 `balance -= 100` → 双重支付。

- Burp：`Send to Repeater → duplicate 20+ → "Send group in parallel" (Burp 2023+) → 检查重复是否成功`。
- Turbo Intruder 绕频率限制（"该号码短时间内申请发送短信次数过多，拒绝发送"）：
```python
def queueRequests(target, wordlists):
    engine = RequestEngine(
        endpoint=target.endpoint, concurrentConnections=30, requestsPerConnection=10, pipeline=False
    )
    for i in range(30):
        engine.queue(target.req, target.baseInput, gate="race1")
    engine.openGate("race1")
```
- 多设备并发开VIP：`设备A/B/C 进入支付页锁定资格 → 依次支付 → 各 VIP+1月（优惠价）`。同手法适用"补差价升级会员"。
- `Register same email simultaneously → 创建两个账户 → 数据隔离破坏`；`Password reset token race → 同一 token 用两次`；`Email verification race → 验证多个邮箱`。`"Claim once" discounts/freebies: → 并行 10 个 POST /claim → 写入前通过"是否已领取?"检查`。

## 3. 工作流 / 步骤跳过绕过

- 支付跳过：正常流程 `Add to cart → shipping → payment → confirm → order`；`POST /api/orders/confirm {"cart_id": "1234", "payment_status": "paid"}`。判据：服务端是否信任 `payment_status`？
- 多步跳过：正常 `Enter email → Receive token → Enter token → Set new password`；`POST /reset/password {"email": "victim@x.com", "token": "invalid", "new_pass": "hacked"}`。判据：token 已验证？旧/过期 token 是否仍接受？
- 2FA 绕过：`username+password → success → 2FA code → logged in`；步骤1后直接 `/dashboard`：session 是否在 2FA 前创建？`/dashboard` 只查 "authenticated" 还是要求"2FA 已完成"？
- 过滤器截断 `..//` 与 `;`（Servlet Filter 用 URI 字符串判断登录）：`http://target/FilterDemo/index.jsp → 302 /login; http://target/FilterDemo/../../index.jsp → 200`；`http://target/admin/doLogin.action → 302 /login; http://target/;/admin/doLogin.action → 200`。`;` 后当路径参数，`getRequestURI()` 见 `/;/admin/doLogin.action` 与 `/admin/` 不匹配 → 放行，分发器仍路由真实处理器。修复：`request.getServletPath()`：
```java
String uri = request.getRequestURI();   // /;/admin/doLogin.action  (Vulnerable)
String path = request.getServletPath(); // /admin/doLogin.action      (Safe)
```
审计：搜 `getRequestURI()` 与 `Filter`/`startsWith`/`indexOf("/admin")`。
- 实名认证重放重置：`Submit real-name auth with wrong cardNumber → 返回 "code:200, msg:success, ok:true" 但显示"驳回" → 标记 "rejected" 未锁定 → UI 回到 "edit identity" → 重提另一 identity → 实名绑定无限重复，绕过防沉迷`。防御：驳回后锁定账号。
- 未支付即发货：`Apply 100% discount code → 没有实际支付流程 → 商品发货`。

## 4. 优惠券与推荐返利滥用

`Can you apply multiple coupon codes?`；`"SAVE20" + promo stack to >100%?`；`Apply coupon, remove item, keep discount, add different item`。

- 推荐返利循环：`Create Account_A → Register Account_B with A's referral code（双方返利）→ Create Account_C with B's code → ad infinitum with throwaway emails → 无限返利`。
- `Coupon: -$5 off any order`；`Buy item worth $3, use -$5 coupon → 净额 -$2（余额入账）`。

## 5. 账户 / 权限逻辑缺陷

- 邮箱验证绕过：`Register email A (verified) → Change to B (unverified) → Use as verified — re-verification enforced?`；改受害者邮箱 → 无需验证 → 账号被抢占。
- 密码重置 token 绑定：`Request reset → token → Change email → Reuse old token — 对旧邮箱仍有效?`；`Request reset for victim@target.com` → URL 是否泄露可预测 token pattern。
- OAuth 关联滥用：`Have victim's email (not password) → Register with victim's email → Link OAuth (Google/GitHub) → Victim logs in with Google → 邮箱匹配 → 合并到你的账号`。
- Cookie 替换 —— 水平/垂直提权：`Login as super-admin → capture Cookie (JSESSIONID/Token) → Logout, login as plain user → capture same endpoint → Replay with admin's token → admin-only data → 垂直提权; another-user's data → 水平提权`。`/oa/emp/list` 无 cookie → 302 /login；任意 cookie → 200 + 全数据。只查"是否登录"不查"是否有权"。
- 数据库权限残留（`user:list` 已撤销但 API 可用）：
```sql
SELECT * FROM sys_menu WHERE role_id = 2;
SELECT menu_id, COUNT(*) FROM sys_menu GROUP BY menu_id, role_id HAVING COUNT(*) > 1;
```
判据：UI 显示撤销但 API 可用 → 查 RBAC 重复行/孤立授权。
- 弱随机重置 token（Windows PHP `rand()` 的 `RAND_MAX=32768`，`/resetpassword.php?id=md5(rand())`）：
```php
$a = 0;
for ($a = 0; $a <= 32768; $a++) {
    echo md5($a) . "\r\n";
}
```
字典代入 `/resetpassword.php?id=<hash>` 命中即改密码。审计 `rand()`/`mt_rand()`（未设种子）/`Random()`（C# 默认种子）。

## 6. API 业务逻辑缺陷

- 对象状态操纵：`order.status = "pending"` → `PUT /api/orders/1234 {"status": "refunded"}`（自触发退款）；`PUT /api/orders/1234 {"status": "shipped"}`（未发货标记已发货）。
- 交易复用：`Initiate payment → transaction_id → Complete → POST /api/checkout {"transaction_id": "USED_TX", "cart": "new_cart"}`。
- 限额计数：`Daily transfer limit = $1000`；`Transfer $999, cancel, transfer $999（取消时限额未更新）`；`Parallel transfers（限额检查竞态）`；`不同支付类型不共享限额计数器`。
- Java Web 无 Filter/无 Spring Security（无 `spring-boot-starter-security`、无 `Filter` 类 → controller 对 guest 开放）：
```bash
find . -name "*.java" -exec grep -l "Filter" {} \;
find . -name "*.java" -exec grep -l "@PreAuthorize\|@Secured" {} \;
```
两者为空 → 几乎每个 API 未授权：
```java
public Result score(@RequestParam("userId") Integer userId) {
    Score score = scoreService.selectScoreByUserId(userId);
    return Result.success(score);
}
```
未校验 `userId` 与 session 一致性 → 水平 IDOR；不带 Cookie 也能访问。
- Spring Security `antMatchers` 缺口：`.antMatchers("/system/user/info").authenticated()`；`.antMatchers("/system/menu/**").hasRole("admin")`。规则过窄（`/system/user/info` 保护但 `/system/user/list` 没有；`/system/menu/**` 限 admin 但 `/system/dept/treeData` 开放）。交叉核对 `@PreAuthorize("@ss.hasPermi('system:user:list')")`。

## 7. 订阅 / 套餐混淆

`Free tier: cannot access feature X; Paid tier: can access`。`Sign up for paid trial → enable feature X → downgrade to free → 功能X是否被禁用/继续使用?`；`Inspect premium endpoint list from JS bundle → Directly call premium endpoints with free account token → 服务端只在 UI 检查订阅?`。

- 媒体 URL 泄露 —— VIP 绕过：`GET /gerudo/v2/liveCourse/625020ce8f002700010554c1/detail HTTP/1.1` 返回 `{"previewPullUrl": "http://app-live.../live/app-live_625020ce8f002700010554c2_Preview.flv" ...}`。关键字 `.flv .m3u8 .mp4 .mp3 videoUrl downloadUrl streamUrl previewPullUrl`，匿名重放（curl、VLC、`https://bilibili.github.io/flv.js/demo/`）→ 无需 session 可播。防御：短时效签名 URL。
- 资源 ID 替换 —— 免费变付费：免费课程 `{"id": "60caa21e853f5c1651b27c1b", ...}`；换 URL 的 ID 为付费课程 ID，若含可播 URL → IDOR。防御：每次校验归属。

## 8. 文件上传业务逻辑

另见 [upload insecure files](../upload-insecure-files/SKILL.md)。`Upload size limit: 10MB → 上传→压缩→解压→炸弹（1KB zip → 1GB DoS）`；`Upload type restriction → 上传 .csv → 公式注入 =SYSTEM("calc")（Excel CSV 注入）; 上传头像 → 攻击转换器（ImageMagick、FFmpeg CVE）`；`Storage path prediction: /uploads/USER_ID/filename → 知他人 ID+文件名能否覆盖?`。

## 9. 测试方法

5 阶段工作流与 `Q1 ~ Q7`：**[METHODOLOGY.md](./METHODOLOGY.md)**。问：`skip step N?` / `negative/zero/MAX?` / `repeat twice?（幂等）` / `A then B vs B then A?` / `two users simultaneously?` / `modify 'trusted' status fields?` / `financial impact → highest bounty`。

## 10. 检查清单（合并去重）

逐模块完整清单（含 `why`/`verify`）与三元组加载 **[CHECKLIST.md](./CHECKLIST.md)**。

### 登录 / 认证
```
□ Username enumeration via response diff / SMS-send response（msg/状态码/时序）
□ Brute force without lockout
□ Default / weak credentials (admin/admin, root/123456) on backend & infra
□ 2FA bypass via direct URL after password step / replay 2FA token
□ Client-trusted login flag（status=success、is_login=true）
□ Third-party / SSO callback IDOR（改回调 uid 接管账号）
□ Biometric liveness bypass（重放静态照片/视频）
□ Open redirect in login/register（return_url、redirect、callback）
□ Hardware-key signature replay / forgery (USB-Key, PKI cert)
□ Email verification bypass（验证后改邮箱）
□ Filter bypass: ../../path traversal truncation, ;path-parameter truncation
```

### 注册
```
□ Username / phone / email enumeration via "already exists" 响应
□ Password strength only enforced client-side（服务端设为 123456）
□ Skip multi-step registration（直接 POST 最后一步）
□ Verification code not enforced（空值/随机值/固定值均可通过）
□ SMS / email code replay（同一验证码用两次或跨用户）
□ Register with existing unverified email
□ Re-register same username after logout（继承旧数据/权限）
□ Anti-fraud bypass via N similar virtual accounts（同设备不同邮箱）
□ Mass-register replay-protection missing（步骤没有 nonce）
```

### 密码找回 / 重置
```
□ Reset target tampering（uid / email / phone）
□ Reset token predictable（时间戳派生、弱哈希、短随机数）
□ Weak random reset token: md5(rand()) on Windows PHP, predictable seed
□ Cross-user token reuse（A 的 reset_token 改 B 的密码）/ after email change
□ Old-password check missing on logged-in change-password endpoint
□ Skip code-verify step, hit final reset endpoint directly
□ Reset link / answer / token leaked in HTML or JS source
□ Reset token has no expiry / not invalidated after use
□ Reset code base64-only "obfuscated" in response
□ Inconsistent identity across multi-step flow（第2步 reset_token 第4步复用）
□ Old session not revoked after email/phone re-bind
```

### Session / Token
```
□ Session fixation: pre-login session id remains valid after login
□ Token not bound to user/IP/device（盗取 cookie 到处可用）
□ Forged token: md5(username + timestamp) 弱算法，无服务端 salt
□ Stale token still accepted after logout / expiry（无黑名单）
□ Cookie tampering / replacement（uid/role/is_admin 被信任；admin→user / user→another）
□ State-machine replay（重放"领红包" → 重复领取）
□ Anti-replay missing on one-time tokens（CSRF token、OTP、nonce）
□ Sensitive credentials hardcoded in front-end JS（token、answer、key）
□ Privileged session created from public Session ID without re-auth
□ Token works cross-environment（不同 IP、UA，无校验）
```

### 支付 / 订单
```
□ Amount tampering: amount = 0.01 / 0 / negative / 0.001
□ Quantity tampering: quantity = -1 / 0.01 / 1.5 / 999999999 (skuQty=0.02, FoodNum=0.01)
□ Integer overflow: amount=999999999, quantity * price wraps to 0 or negative
□ Floating-point precision exploit（多位小数、累积舍入）
□ Currency code swap（CNY → JPY/RUB，数值不变）
□ Coupon / discount field forge（coupon_id、discount=、free_shipping=true）
□ Apply multiple conflicting coupons via array params
□ Item ID swap（product_id 换更便宜 SKU）
□ Signature / sign-field bypass（丢 sign、用过期 sign）
□ Payment-callback forgery（POST status=paid）
□ Server-trusted client status fields (payment_status=paid, success:true)
□ Replay paid request → 多次发货/多次入账
□ Race / concurrency: oversell, double-spend gift card, double redeem coupon
□ Skip payment step to order confirmation / Refund without merchandise
□ VIP duration tampering（days=999、months=120、period=-1）
□ Receiver-account redirect（提现替换 merchant_id / receiver_account）
□ Negative shipping / fee fields decreasing total（shipping_fee = -500）
□ Concurrent topup-then-refund draining（竞态窗口退款 > 充值）
□ Pricing rule transition window（T 时刻改价，T-ε 用旧规则重放）
□ Currency rounding micro-arbitrage（扣 0.019 → 入账 0.02）
□ Multi-channel inconsistency（线上 vs 货到付款 vs 余额支付）
```

### IDOR / 授权
```
□ Horizontal IDOR: uid / order_id / resource_id swap to victim's
□ Vertical IDOR: role / type / level field set to admin in request
□ Hidden field tampering（data-user-id）
□ Email / phone re-bind without verifying old binding
□ UID vs session-token consistency missing（token 属于 A，uid 传 B）
□ Predictable / sequential resource IDs（礼包 ID、分享链接 ID）
□ Resource enumeration on order / coupon / share / trip-detail endpoint
□ Multi-entry inconsistency: web blocks, mobile API doesn't
□ State-machine illegal transition（未付款就领奖 / 支付前就发货）
□ Hidden / undocumented admin endpoint accessible without admin auth
□ Cross-role function call（user 调 merchant API、rider API）
□ Privilege via concurrent action（角色提升竞态）
□ Server-side RBAC residue（sys_menu duplicate rows）
□ Java Web no-Filter / Spring Security antMatchers gap
```

### CAPTCHA / 验证码
```
□ Code returned in plaintext in HTTP response（body / header / JS var）
□ Receiver tampering: change phone / email to attacker-controlled
□ Empty / fixed code accepted（000000、空白、"test"）
□ Drop the code field entirely → 请求仍成功
□ Cross-account reuse（A 的有效码在 B 流程被接受）
□ One-time enforcement missing（同一码过期前可重复用）
□ Brute force 4-6 digit code（无限次、无锁定）
□ SMS / email bombing（无按 IP/手机号限速、无图形 CAPTCHA）
□ Front-end-only "send-success" status（服务端失败前端成功）
□ Code not bound to session（A 的码用在 B 的 session）
□ Real-name verification "故意填错" replay-to-reset
```

### 文件上传
```
□ Content-Type bypass（image/jpeg，body 是 PHP）
□ Extension trick: double ext (.php.jpg), case mix (.Php), null byte, ;path
□ Filename path traversal（filename=../../webshell.php）
□ File-content polyglot（图片中嵌入 PHP / shell）
□ Office XML repack（解压 docx → 注入 XML → 重打包 → 上传）
□ XXE via .xml / .dtd upload endpoint
□ Backend-only upload（admin 登录 → 上传 → 执行）
□ Upload race: upload + parallel access before AV scan / cleanup
□ ZIP bomb（1KB → 1GB，解压 DoS）
□ CSV formula injection（=SYSTEM("calc")、=cmd|'/c calc'!A1）
□ Storage path predictable / overwritable（/uploads/UID/file）
□ Image converter / parser CVE（ImageMagick、FFmpeg、pillow）
```

### CSRF / SSRF / XXE
```
□ XXE file read（<!ENTITY x SYSTEM "file:///etc/passwd">）
□ XXE blind via OOB（参数实体 → DNSLog / Collaborator）
□ SSRF via image-import / webhook / preview URL（file://、http://127.0.0.1）
□ SSRF via FTP / gopher / jar / php-wrapper / dict protocols
□ XML parser dangerous wrappers enabled（php://expect、expect://）
□ Out-of-band detection for blind injection（DNSLog 确认命中）
□ CSRF on state-changing endpoint（无 token、无 SameSite、无 origin 检查）
□ Payment / withdrawal CSRF via auto-submitting hidden form
□ Login CSRF（强制受害者登录攻击者账号）
□ JSONP / JSONP-callback exploitation as CSRF read primitive
```

### 订阅 / 限额 / 资源
```
□ Access premium features after downgrade
□ Exceed rate/usage limits via parallel requests (Turbo Intruder)
□ Referral loop for infinite credits
□ Free trial ≠ time-limited (no enforcement after trial)
□ Direct API call to premium endpoint without subscription check
□ Free-course ID swap to paid-course ID (IDOR on resource)
□ Direct media URL exposure in JSON (.flv / .m3u8 / .mp4 in response)
```

用法：逐 `□` 标记（不适用/非漏洞/漏洞/需复查）→ 记录端点+参数+payload 使报告可复现 → 意外项用 `METHODOLOGY.md` Q1~Q7 交叉参考 → 深度 payload/截图见 `CHECKLIST.md` 与 `SCENARIOS.md`。
