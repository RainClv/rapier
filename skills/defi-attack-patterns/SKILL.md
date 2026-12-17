---
name: defi-attack-patterns
description: >-
  分析 DeFi 合约与闪电贷攻击时用：价格操纵、重入、预言机与治理/清算组合面。
category: cloud
layer: technique
tags: [technique, cloud, defi, patterns]
---

# 技能：DeFi 攻击模式 —— 专家攻击剧本

> **AI 加载指令**：DeFi 利用技术——闪电贷机制、预言机操纵（现货 vs TWAP）、MEV（三明治/JIT/清算）、精度损失、治理利用、跨链桥漏洞、代币标准陷阱。常忽略闪电贷的单笔交易原子性约束及现货与 TWAP 操纵的区别。

## 0. 相关路由
- [smart-contract-vulnerabilities](../smart-contract-vulnerabilities/SKILL.md)：底层 Solidity 漏洞模式（重入、整数溢出、delegatecall）
- [deserialization-insecure](../deserialization-insecure/SKILL.md)：目标是链下跨链桥中继器或索引器基础设施时

## 1. 闪电贷攻击
单笔交易内无抵押借入，借入→使用→偿还必须原子化；偿还失败整笔回滚。
| 提供方 | 最大金额 | 费用 |
|---|---|---|
| Aave V3 | 每种资产的资金池流动性 | 0.05%（获批借款人可为 0） |
| dYdX | 资金池流动性 | 0（使用内部余额操纵） |
| Uniswap V3 | 每个交易对的池流动性 | 0.3%（swap 手续费档位） |
| Balancer | 资金池流动性 | 协议可配置 |

价格预言机操纵：1. 闪电借入 100,000 WETH 2. 在 AMM_A 上兑换为 TOKEN→现货价格飙升 3. 在读取 AMM_A 现货价格的 Lending_Protocol 存入少量 TOKEN 抵押（虚高计价）→借出大量 WETH 4. 换回 WETH 恢复价格 5. 偿还闪电贷(本金+费用) 6. 留下借出的 WETH 减去抵押成本。
关键：把 AMM 现货储备(`getReserves()`)当价格预言机的协议脆弱；必须用 TWAP 或外部预言机(Chainlink)。

通过重入清空流动性池：闪电借入→存入池→回调中触发重入→提取超过存入额资产→偿还贷款（闪电贷资金与池记账逻辑的重入组合）。

治理闪电借入：1. 借入治理代币 2. 创建/投票恶意提案（无快照或时间锁） 3. 提案立即通过 4. 执行提案（耗尽金库、改管理员） 5. 归还。防御：快照投票(Compound Governor Bravo)、时间锁、最短提案周期。

## 2. 价格预言机操纵
| 预言机类型 | 操纵成本 | 时间窗口 |
|---|---|---|
| 现货价格(`getReserves()`) | 单次大额 swap（可用闪电贷） | 同一交易 |
| TWAP | 持续跨多区块操纵 | 多个区块（昂贵） |
| Chainlink 聚合器 | 攻陷≥多数预言机节点 | 实际不可行 |

AMM 操纵：正常池 1000 ETH + 1,000,000 USDC = 1000 USDC/ETH；将 9000 ETH 兑入→池 10000 ETH + 100,000 USDC（恒定乘积）→现货 10 USDC/ETH（跌100倍）；依赖合约读取此价格→错误价格清算/廉价借入；反向兑换恢复 ~1000 USDC/ETH；净利润=提取价值-滑点-费用。

Chainlink 陈旧性：
```solidity
(, int price, , uint updatedAt, ) = priceFeed.latestRoundData();
// 缺少检查：1. price > 0  2. updatedAt != 0  3. block.timestamp - updatedAt < HEARTBEAT  4. answeredInRound >= roundId
```
数据陈旧（网络拥堵、L2 排序器宕机）→价格数小时前→针对陈旧价格套利。L2 排序器宕机→Chainlink 价格冻结，恢复时跳变→大规模错误价格清算。

## 3. MEV（最大可提取价值）
- 三明治：内存池见受害者 swap TOKEN_A→TOKEN_B（滑点1%）→抢跑买 TOKEN_B 抬价→受害者以更差价执行（仍在滑点内）→回跑卖 TOKEN_B；利润=受害者价格影响-gas×2。
- JIT 流动性：观察大额待处理 swap→在精确价格区间提供集中流动性(Uniswap V3 tick)→受害者 swap 执行，JIT LP 赚大部分手续费→立即撤出；利润=手续费-gas-无常损失(单区块极小)。
- 清算 MEV：监控接近清算阈值仓位→预言机更新使仓位可清算→抢先执行清算→获清算奖励(抵押品5-15%)→卖出抵押品。

| 机制 | 工作原理 |
|---|---|
| Flashbots Protect | 交易发送到私有内存池；只有区块构建者可见 |
| MEV Blocker | MEV 感知中继器路由的 RPC 端点 |
| Cow Protocol（批量拍卖） | 批量撮合消除排序优势 |
| 加密内存池 | 门限加密；仅区块构建时解密 |
| MEV-Share | 用户捕获从其交易提取的部分 MEV |

## 4. 精度损失利用
Solidity 无浮点，整数除法截断：`shares = depositAmount * totalShares / totalAssets`。若 `totalAssets` 相对 `depositAmount * totalShares` 非常大→舍入为 0→存款人拿不到份额，池子留下存款。

首个存款人/金库通胀：1. 存 1 wei→得 1 份额 2. 直接捐赠 1,000,000 代币（不经 deposit） 3. 金库 1,000,001 代币/1 份额 4. 受害者存 999,999：`shares=999,999*1/1,000,001=0`（截断） 5. 受害者得 0 份额，攻击者拥有 100%（2,000,000 代币） 6. 全部提走。
防御：首次存款铸造死份额(OpenZeppelin ERC4626 offset)、最低初始存款额、带虚拟偏移的内部记账。
粉尘攻击：反复小额操作每次截断损失 1 wei，数千次累积成可观损失。

## 5. 治理攻击
- 闪电贷治理：借入治理代币→投票→归还；仅当投票前不对余额快照时有效。
- 时间锁绕过：
| 向量 | 方法 |
|---|---|
| 时间锁设为 0 | 管理员可立即执行提案 |
| `emergencyExecute` | 以"紧急情况"绕过时间锁 |
| Guardian/多签覆盖 | 单点故障 |
| 攻击者取消提案 | 达阈值时抢先调用 cancel |
- 法定人数操纵：协议要求 10%（1 亿供应中 1000 万）→闪电借入 1000 万→创建提案 `set admin = attacker`→用借入代币投票达法定人数→无时间锁则立即执行→归还。

## 6. 跨链桥利用
| 向量 | 示例 |
|---|---|
| 签名验证绕过 | Ronin Bridge（6.24 亿美元）——攻陷 5/9 验证者 |
| 消息重放 | 多条链上重放存款证明 |
| 伪造存款证明 | 为不存在的 L1 存款提交证明 |
| 验证者合谋 | 攻陷跨链桥多数验证者 |
| 智能合约 bug | Wormhole（3.2 亿美元）——未初始化的 guardian 集合 |
| 可升级代理利用 | 获升级权限→替换实现合约 |

跨链消息验证：安全模式=源链发出带(destination, amount, nonce, chainId)事件→中继器提交 Merkle 证明→目标链针对已知源区块头验证（检查 nonce 未重放、chainId 匹配、Merkle 证明对可信根、铸造/释放代币）；脆弱模式=中继器提交 N-of-M 验证者签名的(destination, amount)，M 小或密钥被攻陷→伪造签名。

## 7. 代币标准边界情况
- ERC-20 授权抢跑：1. Alice 授权 Bob 100 代币 2. 想改为 50 3. Bob 见修改交易 4. 抢跑 `transferFrom(Alice, Bob, 100)` 用旧额度 5. 修改执行 approval=50 6. Bob 再 `transferFrom(Alice, Bob, 50)` 7. 共提取 150 而非 50。防御：先 `approve(0)` 再 `approve(newAmount)`，或用 `increaseAllowance/decreaseAllowance`。
- ERC-777 Hook 重入：转账完成前调用接收方 `tokensReceived()`→典型重入向量。`transfer(attacker, amount)`→`_beforeTokenTransfer` hook→余额更新→`tokensReceived()` 回调（重入窗口：transfer/swap/deposit）→`_afterTokenTransfer` hook。
- 转账收费代币：协议实际收到少于 `amount`：
```solidity
// 漏洞：假设 received == amount
token.transferFrom(msg.sender, address(this), amount);
deposits[msg.sender] += amount;
// 修复：测量实际余额变化
uint before = token.balanceOf(address(this));
token.transferFrom(msg.sender, address(this), amount);
uint received = token.balanceOf(address(this)) - before;
deposits[msg.sender] += received;
```
- Rebasing 代币（Aave aTokens、stETH）：自动调整余额；协议缓存余额→记账不一致。

## 8. 著名 DeFi 攻击事件
| 攻击事件 | 日期 | 损失 | 主要向量 |
|---|---|---|---|
| Ronin Bridge | 2022 年 3 月 | 6.24 亿美元 | 验证者密钥被攻陷 |
| Wormhole | 2022 年 2 月 | 3.2 亿美元 | 签名验证 bug |
| Beanstalk | 2022 年 4 月 | 1.82 亿美元 | 闪电贷治理 |
| Mango Markets | 2022 年 10 月 | 1.14 亿美元 | 预言机操纵 |
| Euler Finance | 2023 年 3 月 | 1.97 亿美元 | 捐赠攻击 + 清算逻辑 |
| Curve（重入） | 2023 年 7 月 | 7300 万美元 | Vyper 编译器重入 bug |

## 9. 判据速查
- 价格预言机：现货(AMM 储备)→闪电贷操纵(§1.2)，单笔交易可操纵=高风险；TWAP→跨多区块操纵=中风险；Chainlink→查陈旧性(§2.3)，有心跳检查正常、L2 查排序器正常预言机；多预言机带后备→逐一评估。
- 外部代币：查转账收费处理(§7.3)；ERC-777→Hook 重入(§7.2)；Rebasing→记账不匹配(§7.4)。
- 治理：闪电贷治理可能(§5.1)；快照投票更安全、实时余额投票可闪电借入；查时间锁绕过(§5.2)、法定人数 vs 可闪电借入供应量(§5.3)。
- 金库/收益聚合器：首个存款人攻击(§4.2)，有虚拟偏移或死份额=已缓解；份额计算精度损失(§4.1)。
- 跨链桥：加载攻击向量(§6)，查验证者集合规模与密钥管理、重放保护(nonce+chainId)、升级密钥持有者。
- 面向用户的 swap：MEV 暴露面(§3)，查滑点保护、是否集成私有内存池。
- 底层 Solidity bug→[smart-contract-vulnerabilities](../smart-contract-vulnerabilities/SKILL.md)。
