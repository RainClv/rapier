# Business Logic Vulnerability Testing Methodology / 业务逻辑漏洞测试方法论

> 配套 [SKILL.md](./SKILL.md)、[CHECKLIST.md](./CHECKLIST.md)。逻辑漏洞无签名、扫描器无效，依赖业务理解；本文给可重复工程化流程。

**核心**：5 阶段 + 1 索引表；黑盒扫描器无效，须结合代码审计与业务理解；单个 200/302/`success:true` 不算数。

## 1. 五阶段工作流
1. **业务建模**：角色（admin/user/vip/guest/内部接口调用方）、资源（订单/余额/优惠券/积分/VIP/个人资料）、状态字段（paid/unpaid/refunded/shipped/received）、钱权流向（谁付钱、谁拿钱、谁能撤销）。
2. **状态机与数据流**：happy path 走通；抓全跳转请求+响应；标"前端传的"vs"服务端回写的"；找跨步骤复用的 token/order_id/coupon_id/status。
3. **攻击面分类**：用 `5×N` 矩阵（参数篡改/流程跳跃/重放/并发/替换身份）× N 模块。
4. **清单驱动测试**：按 CHECKLIST.md 逐条复测，每条带"为什么出问题+如何复测"。
5. **人工判断与报告**：服务端是否真接受？业务上是不是真"占便宜"？

## 2. 业务建模

### 2.1 列清角色
不止 UI 可见：**审计代码/抓包响应/错误回显**中出现过的都列：
```
guest               不登录可走到哪一步
user (普通)         绑定手机后能做什么
vip / paid          付费用户特权接口
admin / super       管理员功能与 admin URL 路径
internal / cron     /api/internal/* 这种"按理不该外网可达"路径
third-party caller  webhook、回调、签约方调起的接口
```
要点：Java Web 常仅靠 `if (user.role == "admin")` 跳页面，无 Filter/Spring Security 全局拦截 → guest 可直接 GET `/teacher/*`；非登录页默认未授权。

### 2.2 列清资产
列出所有涉及钱/积分/库存/VIP 时长/优惠券/邀请码/隐私的字段：
```
amount / total / price / discount_amount / shipping_fee
balance / points / coupon_balance / gift_card_balance
quantity / stock / max_per_user
vip_level / vip_expire_at / membership_status
real_name / id_card / phone / email / avatar
```
**前端可见且请求体可改**的资产字段 = P0。

### 2.3 画清钱权流向
```
支付：user → pay → order     退款：order → refund → user（能否让钱回流同时不退货？）
VIP： user → pay → vip(time) 邀请：inviter ← reward ← invitee_register（能否自己注册自己刷返佣？）
```
支付攻击面：订单（改价/负数/库存冲突/零库存购买/改金额）、结算（券复用/改金额/改支付方式/伪造刷单）、支付（伪造第三方确认/窃取付款信息）、退货（绕过限制）、收货（绕过客户确认）。

## 3. Phase 2: State Machine and Data Flow / 状态机分析

### 3.1 三步法
```
1 明确流程     真实账号 happy path 走一遍,全程 Burp 抓包
2 找可操控环节 每步问：状态是前端传的还是服务端独立判定的
3 改参重放对比 只改一个变量,与原始包对比响应差异
```

### 3.2 Server-side vs client-side fields
| 字段类型 | 例子 | 风险 |
|---|---|---|
| 服务端必须强校验 | `price`, `amount`, `quantity`, `user_id`, `vip_level`, `payment_status` | P0：前端可改即漏洞 |
| 服务端二次计算 | `total = sum(items.price * items.qty)` | 看后端是否信任前端 total |
| 服务端只用作 hint | `currency_display`, `ui_theme` | 一般不构成漏洞 |
| 客户端伪状态 | `success:true`、`error_code:1`、`is_paid:1` | P0：响应包改了能影响后续业务 |

案例：`{"error_msg":"旧密码错误","error_code":99999,"success":false}` 改成 `{"success":true,"error_code":1}` 即绕过换绑；根因是前端信任响应状态字段。

### 3.3 跨步骤数据追踪
找出**跨步骤复用**标识符：
```
order_id     下单→支付→发货→售后是否同一个？可否替换？
coupon_id    应用券、提交订单、支付时每步是否重新校验？
auth token   找回密码/邮箱验证/邀请 token 有效期？一次性？绑会话？
session_id   登录前后是否换发？改邮箱/密码后是否吊销
nonce        防重放参数？服务端是否真拒绝重复 nonce？
```
经典：`resetpassword.php?id=MD5` 用 Windows 老 PHP `rand()`（max 32768）生成 md5 → 本地遍历 0~32768 建字典，机制等同失效：
```php
$a=0; for ($a=0;$a<=32768;$a++){ $b=md5($a); echo "\r\n"; echo $b; }
```

## 4. Phase 3: Attack Surface Matrix / 攻击面 5×N 矩阵
攻击面 = "操作 × 业务模块"二维表，每格固定套路：

| | 注册 | 登录 | 找回密码 | 支付/充值 | 优惠/积分 | 订单 | VIP/会员 | 验证码 | 隐私/资料 | 第三方/回调 |
|---|------|------|---------|----------|----------|------|---------|--------|-----------|-------------|
| **参数篡改** | 改 token | 改 user_id | 改邮箱/手机号 | 改金额/数量 | 改面值/复用 | 改总价 | 改等级 | 删验证码字段 | 改 user_id | 改回调 url |
| **流程跳跃** | 跳过验证码 | 跳 2FA | 跳验证步到改密 | 跳支付到确认 | 跳活动时间窗 | 跳收货 | 跳付费直接开通 | 跳人机验证 | 跳所有人审 | 跳签名校验 |
| **重放** | 重放注册 | 重放登录 | 重放重置 token | 重放支付回调 | 重放领券 | 重放下单 | 重放充值 | 重放短信触发 | 重放修改 | 重放回调 |
| **并发** | 同邮箱并发注册 | 撞库爆破 | 抢 token 窗口 | 双花/并发付款 | 优惠券双开 | 超卖 | 多端并发升级 | 验证码并发触发 | 并发改资料 | 回调并发触发 |
| **替换身份** | 改 cookie 注册他人 | 越权登录 | 改手机号收他人验证码 | 替换收款人 | 替换领券人 | 替换订单归属 | 替换 vip user | 改手机号收码 | 改 user_id 越权 | 替换商户号 |

**用法**：每项目至少过一遍矩阵，有测试用例就在 CHECKLIST.md 打钩。

## 5. Phase 4: Checklist-Driven Testing / 按 CHECKLIST 复测
打开 [CHECKLIST.md](./CHECKLIST.md) 按模块从上到下走，每条问：① 为什么（前端校验、状态机缺失、并发竞态、签名缺失…）；② 如何复测（Burp 步骤/payload/期望响应）。

### 5.1 工具栈
- 抓包/重放 Burp Suite Repeater；并发竞态 Turbo Intruder / Repeater Group "Send in parallel"；撞库爆破 Burp Intruder + 字典（4 位纯数字码 5 分钟枚举完）
- Host 碰撞 `python3 host_scan.py -d target.com -t 100`（github.com/AlphaSec/host_scan）；OCR 验证码 tesseract
- Java 代码审计 IntelliJ IDEA + Find in Path 搜 `Filter`、`@PreAuthorize`、`request.getRequestURI`
- PHP sink 反查 ripgrep 搜 `system`/`exec`/`shell_exec`/`file_put_contents`/`move_uploaded_file`/`include` → 回溯参数可控性（命中只是候选：先证明用户可控值到达参数）
- 数据库一致性 Navicat（"前端删了库里还在"）；自动化签名爆破 本地 PHP/Python `for $i=0..32768: md5($i)`

## 6. Phase 5: Human Judgement / 人脑判断要点

**看到 200 不等于打到漏洞。**

### 6.1 三个关键追问
1. **业务真占便宜吗？** `success:true` 但个人中心没订单、抢到券被二次校验拒 → 不算。须见"会员时长真增加/钱真扣别人/数据真返不该返的"。
2. **技术还是业务成功？** 0.019 充值实扣 0.01 钱包真增 0.02 → 业务成功（page_00013）；flv 直链带 token/Referer 校验 VLC 播不开 → 仅技术成功。
3. **可复现吗？** 并发复测 5 次至少 3 次成功；整数溢出可能致崩溃，**必须书面授权**才打（page_00008）。

### 6.2 别误把功能当漏洞
> "判断是否为有效漏洞的标准是：最终获得的权益价值 > 正常单独购买所需成本。"

### 6.3 法律边界与合规
法律红线：
- 《网络安全法》第 22 条：禁止网络入侵、干扰、窃密及工具/方法提供
- 《网络安全法》第 38 条：严禁非法获取、出售或提供公民个人信息
- 《刑法》第 285 条 + 修正案 7：非法控制/获数情节严重可判七年；提供入侵工具或明知犯罪仍支持按共犯论处

合规 checklist（书面授权；不接触/存储/传输个人信息；工具非专为入侵设计；溢出/资源耗尽前二次确认）：
```
□ 未涉及未授权系统访问或数据提取
  why: 违反网安法 22 条及刑法 285 条可能构成犯罪
  verify: 检查授权书范围 / 目标系统清单 / 数据采集日志
□ 测试工具非专为入侵或非法控制设计
  why: 刑法 285 条修正案禁止提供专门用于侵入的工具
  verify: 审查工具来源 / 用途 / 是否被公开列为恶意软件
□ 不接触、存储或传输任何公民个人信息
  why: 网安法 38 条禁止非法获取或提供个人信息
  verify: 审计测试数据样本 / 数据库查询记录 / 导出文件
```

## 7. Quick Reference: A One-Page Decision Tree / 单页决策树
```text
Q1 关键状态字段（金额/身份/订单状态/权限）走前端？
  └ 有 → 改一下,参数篡改 P0 → 成功看 6.1 三追问写报告;否 → Q2
Q2 能跳过这步到下一步？
  └ 后端无 Filter/中间件全局校验 → 直接打下一 URL（Java Web 仅靠 Servlet 跳页面）
  └ 有 → 试 ../ 或 ; 分号截断（getRequestURI 不规范化）→ 都不行 → Q3
Q3 能并发突破限制？
  └ 限频 → Turbo Intruder concurrentConnections=30
  └ 限单 → 双花、双领券、双签约 → 都不行 → Q4
Q4 能改身份？
  └ Cookie 替换：低权拿不到 admin 拿到 → 越权
  └ user_id 替换：改 uid 拿他人数据 → 水平越权
  └ 替换收款方：改 username 让他人扣款 → 用户替换攻击 (checklist.pdf page_00017) → 都不行 → Q5
Q5 能重放？
  └ 支付回调无签名 → 重复发货；重置 token 非一次性 → 重复改密 → 都不行 → Q6
Q6 能改响应？
  └ 客户端只看 success/error_code → Burp 改 success:false→true 看放行 → 都不行 → 暂判可信
Q7 没思路 → 回 PHASE 1 对着没读懂的业务再读代码
  └ Find in Path: Filter / @PreAuthorize / request.getRequestURI / sessionAttribute
  └ 找数据库一致性问题（如 sys_menu 重复行致权限取消未生效）
```

## 8. References / 参考索引
- [SKILL.md](./SKILL.md) — 攻击剧本
- [SCENARIOS.md](./SCENARIOS.md) — 细化场景
- [CHECKLIST.md](./CHECKLIST.md) — 可勾选检查项
