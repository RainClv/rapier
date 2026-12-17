---
name: smart-contract-vulnerabilities
description: >-
  智能合约漏洞——审计 Solidity/EVM 合约重入时用。
category: cloud
layer: technique
tags: [technique, cloud, smart, contract]
---

# 技能：智能合约漏洞 — 专家攻击剧本

> **加载判据**：智能合约审计专家技术。

## 1. 重入

最具代表性的智能合约漏洞。外部调用会转移执行控制权；如果在调用前未更新状态，被调用方就可以重入。

### 1.1 经典重入（单函数）

```
Victim.withdraw()
  ├── 检查 balance[msg.sender] > 0          ✓
  ├── msg.sender.call{value: balance}("")     ← 外部调用
  │   └── Attacker.receive()
  │       └── Victim.withdraw()               ← 在状态更新前重入
  │           ├── 检查 balance[msg.sender]   ← 仍然 > 0！
  │           └── 再次发送 ETH
  └── balance[msg.sender] = 0                 ← 为时已晚
```

### 1.2 跨函数重入

两个函数共享状态；攻击者在回调期间重入另一个函数：

| 步骤 | 执行 | 状态 |
|---|---|---|
| 1 | 调用 `withdraw()` → 外部调用 | 余额仍为正 |
| 2 | 攻击者 fallback 调用 `transfer(attacker2)` | 余额在重置前被使用 |
| 3 | `transfer` 读取过期余额 → 转移资金 | attacker2 收到代币 |
| 4 | 原 `withdraw` 执行完成，余额归零 | 损害已造成 |

### 1.3 跨合约重入

合约 A 调用合约 B，B 又回调合约 A（或读取 A 过期状态的合约 C）。在多个合约共享状态的 DeFi 协议中尤其危险。

### 1.4 只读重入

被重入的函数是第三方合约用于价格计算的 `view` 函数。受害者合约中虽然没有状态修改，但过期的中间状态会误导读取方。

**真实案例**：Curve pool `get_virtual_price()` 在 `remove_liquidity()` 回调期间被读取 → 价格被抬高 → 在依赖该价格的借贷协议上获利。

### 缓解措施

| 模式 | 防护级别 |
|---|---|
| Checks-Effects-Interactions (CEI) | 核心防御；在外部调用前更新状态 |
| `ReentrancyGuard`（OpenZeppelin） | 互斥锁；阻止同一交易内重入 |
| 拉取支付模式 | 在状态变更函数中消除外部调用 |
| CEI + 所有 public 函数上加保护 | 针对跨函数重入的深度防御 |
## 2. 整数溢出 / 下溢

### Solidity 0.8 之前

算术运算静默回绕：`uint8(255) + 1 == 0`、`uint8(0) - 1 == 255`。

| 攻击 | 示例 |
|---|---|
| 余额下溢 | 当 amount > balance 时 `balances[attacker] -= amount` → 巨额余额 |
| 供应量溢出 | `totalSupply + mintAmount` 回绕 → 绕过上限检查 |
| 时间锁绕过 | `lockTime[msg.sender] + extend` 回绕到过去 → 提前解锁 |

### Solidity 0.8 之后

默认启用检查算术，溢出时会回滚。但 `unchecked{}` 块重新引入风险：

```solidity
unchecked {
    // "gas 优化" —— 但如果 i 可被用户输入影响，就会发生溢出回绕
    for (uint i = start; i < end; i++) { ... }
}
```

### SafeMath 绕过场景

- 类型转换：`uint256` → `uint128` 在 SafeMath 检查前截断
- 汇编块：`mstore` / `add` 绕过 Solidity 层检查
- 除法前的中间乘法溢出：`(a * b) / c`，其中 `a * b` 溢出
## 3. 访问控制

### tx.origin vs msg.sender

| 属性 | `msg.sender` | `tx.origin` |
|---|---|---|
| 取值 | 直接调用者 | 发起交易的 EOA |
| 用于鉴权是否安全 | 是 | **否** —— 钓鱼合约可以继承 tx.origin |

攻击：诱使 owner 调用攻击者合约 → 攻击者合约带着 owner 的 `tx.origin` 调用受害者合约。

### 常见模式

| 问题 | 影响 |
|---|---|
| 关键函数缺少 `onlyOwner` | 任何人都可以调用管理函数 |
| 未保护的 `selfdestruct` | 任何人都可以销毁合约、强制发送 ETH |
| 未保护的 `delegatecall` | 攻击者在受害者上下文中执行任意代码 |
| 默认可见性（0.6.0 之前） | 函数默认为 `public` |
| 缺少零地址检查 | 所有权被转移到 `address(0)` |
## 4. 随机性操纵

链上随机性来源对矿工/验证者是可预测的：

| 来源 | 可预测性 |
|---|---|
| `block.timestamp` | 矿工约有 15 秒的操纵窗口 |
| `blockhash(block.number - 1)` | 执行时所有人都已知 |
| `blockhash(block.number)` | 始终返回 0（当前区块哈希未知） |
| `block.difficulty` / `block.prevrandao` | 合并后：已知的 beacon chain 值 |

**Commit-reveal 绕过**：如果揭示阶段不强制超时或保证金，攻击者可以选择不揭示不利结果（选择性中止攻击）。
## 5. DELEGATECALL 漏洞

`delegatecall` 在调用者的存储上下文中执行被调用方的代码。存储槽布局必须完全一致。

### 存储布局冲突

```
Proxy（存储）：         Implementation（代码）：
slot 0: owner            slot 0: someVariable
slot 1: implementation   slot 1: anotherVariable
```

实现合约向 `someVariable`（slot 0）写入 → 覆盖代理合约的 `owner`。攻击者调用实现合约中写入 slot 0 的函数 → 成为代理合约的所有者。

### 函数选择器冲突

4 字节函数选择器可能发生冲突。如果代理的 `admin()` 选择器与实现合约的 `transfer()` 冲突，在代理上调用 `admin()` 就会执行 `transfer()` 的逻辑。

工具：`cast selectors <bytecode>`（Foundry）用于枚举选择器。
## 6. 抢跑 / MEV

### 交易排序操纵

```
受害者提交 DEX 兑换交易（在 mempool 中可见）
├── 抢跑者：在受害者之前买入代币（抬高价格）
├── 受害者交易以更差价格执行
└── 后跑者：在受害者之后卖出代币（从价差中获利）
= 三明治攻击
```

### 防护模式

| 防御 | 机制 |
|---|---|
| Commit-reveal | 在揭示前隐藏交易意图 |
| Flashbots / 私有 mempool | 直接向区块构建者提交交易 |
| 滑点保护 | 设置 `minAmountOut` 限制 MEV 抽取 |
| 时间锁 | 延迟执行以降低可预测性 |
## 7. 签名重放

### 缺少 Nonce

复用一个有效签名来多次重复同一操作（例如转账）。

### 跨链重放

同一合约以相同地址部署在多条链上 → 签名在所有链上都有效。必须在签名消息中包含 `block.chainid`。

### EIP-712 实现错误

| 错误 | 后果 |
|---|---|
| 缺少带 chainId 的 `DOMAIN_SEPARATOR` | 跨链重放 |
| 域分隔符在部署时缓存 | 改变 chainId 的硬分叉后失效 |
| struct hash 中缺少 nonce | 签名重放 |
| 无效签名时 `ecrecover` 返回 `address(0)` | 通过 `== address(0)` 的所有权检查 |
## 8. 自毁与强制发送 ETH

`selfdestruct(recipient)` 会把合约的全部 ETH 强制发送给 recipient —— 绕过 `receive()` 和 `fallback()`，无法被拒绝。

会破坏依赖 `address(this).balance` 进行逻辑判断的合约（例如 `require(balance == expected)`）。

EIP-6780（Dencun）之后：`selfdestruct` 只发送 ETH；只有在与合约创建同一交易中调用时才会删除代码/存储。
## 9. CREATE2 与确定性地址利用

`CREATE2` address = `keccak256(0xff ++ deployer ++ salt ++ keccak256(initCode))`。

| 攻击 | 方法 |
|---|---|
| 预注资利用 | 预测地址 → 在部署前发送代币/ETH → `selfdestruct` → 在同一地址重新部署不同代码 |
| 预授权利用 | 预测地址获得 token 授权 → 部署恶意合约 → 抽走授权的代币 |
| 变形合约 | `CREATE2` → `selfdestruct` → 用相同 salt 但不同 `initCode` 再次 `CREATE2`（EIP-6780 之前） |
## 10. 闪电贷攻击模式

```
单笔交易内：
├── 借入大额资金（无需抵押）
├── 操纵状态（价格预言机、治理等）
├── 从被操纵的状态中提取利润
├── 偿还贷款 + 手续费
└── 保留利润
```

关键：整个序列必须原子化成功，否则整笔交易回滚。
## 11. 短地址攻击

EVM 会用零填充 ABI 编码 calldata 中缺失的字节。如果用 19 字节地址调用 `transfer(address, uint256)`，uint256 金额会左移 8 位 → 乘以 256。

缓解：校验 calldata 长度；现代 Solidity 编译器已加入检查。
## 12. 工具

| 工具 | 用途 | 用法 |
|---|---|---|
| Slither | 静态分析、漏洞检测 | 在项目根目录运行 `slither .` |
| Mythril | 符号执行、路径探索 | `myth analyze contract.sol` |
| Echidna | 基于属性的模糊测试 | 定义不变量，对违规进行 fuzz |
| Foundry (Forge) | 测试框架、fuzzing、gas 分析 | `forge test --fuzz-runs 10000` |
| Hardhat | 开发、测试、部署 | `npx hardhat test` |
| Certora | 形式化验证 | 编写规约，证明/证伪属性 |
| 4naly3er | 自动 gas 优化 + 漏洞报告 | CI 集成 |
## 13. 决策树

```
审计智能合约？
├── 是否为代理模式？
│   ├── 是 → 检查存储布局冲突（第 5 节）
│   │   ├── 比对代理与实现合约的槽位分配
│   │   ├── 检查函数选择器冲突
│   │   └── 验证 initializer 不能被二次调用
│   └── 否 → 继续
├── 是否发起外部调用？
│   ├── 是 → 检查重入（第 1 节）
│   │   ├── 调用前已更新状态？ → CEI 模式没问题
│   │   ├── 存在 ReentrancyGuard？ → 检查所有入口点
│   │   ├── 跨函数共享状态？ → 跨函数重入风险
│   │   └── 回调期间读取 view 函数？ → 只读重入
│   └── 否 → 继续
├── 是否处理代币/ETH？
│   ├── 是 → 检查整数溢出（第 2 节）
│   │   ├── Solidity < 0.8？ → 所有算术都可疑
│   │   ├── 有 unchecked{} 块？ → 验证没有受用户影响的数值
│   │   └── uint 类型之间转换？ → 截断风险
│   └── 同时检查自毁强制发送（第 8 节）
├── 是否使用签名？
│   ├── 是 → 检查重放（第 7 节）
│   │   ├── 包含 Nonce？ → 验证是否递增
│   │   ├── 包含 ChainId？ → 跨链安全
│   │   └── 检查 ecrecover 结果是否为 address(0)？ → 没问题
│   └── 否 → 继续
├── 是否使用链上随机性？
│   ├── 是 → 可预测（第 4 节）
│   │   └── 推荐 Chainlink VRF 或带保证金的 commit-reveal
│   └── 否 → 继续
├── 是否与 DeFi 协议交互？
│   ├── 是 → 加载 [defi-attack-patterns](../defi-attack-patterns/SKILL.md)
│   │   ├── 闪电贷向量
│   │   ├── 预言机操纵
│   │   └── MEV 暴露面
│   └── 否 → 继续
├── 是否使用 CREATE2？
│   ├── 是 → 检查确定性地址利用（第 9 节）
│   └── 否 → 继续
└── 运行自动化工具（第 12 节）
    ├── Slither 做静态分析
    ├── Mythril 做符号执行
    └── Echidna 对不变量做 fuzz
```
