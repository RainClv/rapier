---
name: business-risk-profiling
description: >-
  业务画像与风险假设——任务开始或打开新攻击面时用：从目标/资产/端点推断真实业务，先推高风险假设，再选通用手法；覆盖电商/金融/后台/多租户 SaaS/文件服务/考试/抽奖。
category: doctrine
layer: doctrine
tags: [doctrine, business, risk, profiling]
---

# 技能：业务画像 → 风险假设

> **加载指令**：手法清单（sqli / idor / 上传…）回答的是「这一面能测什么」，不回答「这门业务最怕什么」。
> 本技能把后者补上：从**已观测到的**目标信息推断业务类型，列出该业务固有的高风险点，
> 并写成可直接派给 worker 验证的假设。画像不是结论，每条假设必须落到**可观测的业务状态变化**上。

## 一、什么时候用

- **任务开局**（图里还没有 fact、或只有侦察类 fact）：在派第一批意图之前先画像一次。
- **出现新功能面**：新域名 / 新端点组 / 新参数面，原有方向都不贴时，重新画一次。
- **方向枯竭**：通用手法打了一圈只有 L1 结论，需要换业务视角找新假设时。

不要每轮都画：已有画像且未被推翻时直接沿用，重复分析是浪费且会产出同义意图。

## 二、输入信号（只用已观测的，不靠域名脑补）

| 信号 | 从哪拿 | 能推出什么 |
|---|---|---|
| 任务目标 / 描述原文 | 态势 `task` | 用户明说的业务意图（「测商城」「测支付后台」）——最高优先级信号 |
| 主机名 / 路径命名 | `list_assets`、态势 `endpoints` | `shop/cart/order/pay/admin/api/edu/exam/file/upload` 等功能语义 |
| 参数名 / 请求体字段 | `observed_endpoints.params`、`req_ct` | `price/amount/coupon/quantity/orderId/role/tenantId/status/callback` 等业务对象 |
| 响应体特征 | worker 已写回的 fact、`node_detail` | 金额、余额、订单状态、审批流、用户角色等业务数据形态 |
| 技术指纹 | 已有 fact | 只用于判断「怎么打」，**不能当业务类型**（「Spring Boot」不是业务） |

置信度规则：目标原文 / 业务字段命名 = 高；仅路径猜测 = 低，低置信度画像要先派一条只读侦察意图确认，不能据此直接下结论。

## 三、业务类型 → 固有高风险点

命中一类就展开一类；跨类（如「带支付的商城后台」）取交集里最值钱的 2–4 条，不要全列。

| 业务类型 | 识别信号 | 固有高风险点 | 建议 phase |
|---|---|---|---|
| 电商 / 交易 | cart/order/sku/pay/refund、price/quantity/discount | 价格与数量篡改（负数、小数、溢出）、优惠券重复核销、订单状态机倒退、支付回调伪造、库存并发超卖 | business-logic, race-condition, auth-bypass |
| 金融 / 钱包 / 借贷 | balance/account/transfer/withdraw、金额精度字段 | 越权查他人账户、交易重放、限额与精度绕过、对账单越权导出、绑卡/解绑流程跳过 | idor, business-logic, session-abuse |
| 后台管理 / OA / ERP | admin/manage/console、approval/audit/export | 越权与角色提升、审批流绕过、导入导出任意文件、弱口令与默认账号、敏感操作无二次校验 | auth-bypass, idor, file-upload |
| 多租户 SaaS | tenant/org/workspace、tenantId、共享实例 | 跨租户 IDOR、租户级权限提升、API Key 泄露后跨租户复用、成员邀请流程越权 | idor, auth-bypass, api-auth |
| 内容 / 社区 / 表单 | post/comment/message/resume、富文本 | 存储型 XSS、CSRF、私信与草稿越权、审核状态绕过、附件下载越权 | xss, csrf, idor |
| 文件 / 网盘 / 文档 | file/doc/download/share、attachment/filename | 路径穿越与任意文件读、分享链接越权、文件覆盖、未鉴权直链、上传解析 | path-traversal, file-upload, idor |
| 考试 / 招聘 / 答题 | exam/question/answer/score、quiz | 答案泄露接口、考试状态机跳过、成绩篡改、批量刷题接口越权 | business-logic, idor, api-abuse |
| 抽奖 / 积分 / 游戏 | lottery/draw/points/gift、概率与库存字段 | 重放、负数积分、并发多领、概率参数客户端可控、排行榜数据越权 | race-condition, business-logic, idor |
| 医疗 / 政务 / 隐私数据 | patient/citizen/record、批量导出 | 隐私数据越权、批量导出、日志泄露、脱敏绕过 | idor, api-abuse, auth-bypass |
| 开放平台 / API 网关 | openapi/gateway/signature、ak/sk/nonce/timestamp | 签名校验绕过、请求重放、scope 越权、密钥泄露后的横向 | api-auth, auth-bypass, race-condition |
| IoT / 设备后台 | device/camera/router、固件上传 | 默认口令、未鉴权管理接口、固件上传落地、诊断命令注入 | weak-cred, unauthorized-access, cmdi |
| 搜索 / 报表 / 数据分析 | search/query/report/export、SQL 或模板参数 | SQL 注入、模板注入、导出参数越权、慢查询型 DoS | sqli, ssti, idor |

## 四、输出规范：把画像写成可派的假设

画像的**唯一合法产物**是 2–4 条业务风险假设，每条写进意图的 `hypothesis`，并让 `summary` 点明业务动作（写「订单金额可被客户端改写」，不写「测一下 /order 接口」）。每条包含四个要素：

1. **业务动作**：谁在什么流程里做什么（「普通用户提交订单时传入 price」）。
2. **信任边界**：服务端本该校验却没校验的东西（「价格应以 SKU 表为准，不该信客户端」）。
3. **可观测量**：哪个业务状态会被非法改变（「实付金额 < SKU 定价」「他人订单出现在我的列表」）。
4. **成功判据**：做成=什么（「复现一次 0.02 元下单且订单状态为已支付」），同时填 `success_criteria`。

`phase` 从表里的建议列挑，但必须取自态势 `catalog.phases` 的实际 id；表里是便于理解的中文类别名时，按 catalog 对照取 id。

**画像要持久化**：开局派出的第一条意图里要求 worker 把画像（业务类型 + 关键字段 + 风险假设）用 `record_fact` 记成 fact，后续轮次从 `recent_facts` 读取即可，不要每轮重画。

## 五、反模式（看到就停）

- **把技术栈当业务**：「目标是 Spring Boot / Nginx」不构成画像，继续找业务信号。
- **一次列 10+ 假设**：派不完、全是噪声；只留 2–4 条最值钱的。
- **把假设当结论上报**：画像只是假设，没有业务状态被非法改变的证据就不能 `report_finding`，用 `record_fact` 记 inferred。
- **凭域名脑补**：目标只有 `example.com` 没有任何功能信号时，直接说明「业务不明」，先派侦察意图，不要硬套一个业务类型。
- **只看通用手法清单**：probe.phases 回答「哪里有测点」，画像回答「该业务最怕什么」；两者冲突时业务假设优先，但假设没有测点时要先派侦察去访问那个功能面。
