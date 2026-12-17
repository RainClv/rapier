# Solidity 漏洞模式 — 代码参考

> **加载触发条件**：当 agent 需要漏洞代码与修复代码的并排 Solidity 对照、由 gas 优化引入的漏洞，或代理存储槽冲突计算时使用。假定概念理解所需的主 [SKILL.md](./SKILL.md) 已加载。
## 1. 重入 — 漏洞版 vs 修复版

### 1.1 经典重入

**有漏洞：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent, "Failed to send");
    balances[msg.sender] = 0; // 状态更新在外部调用之后
}
```

**已修复（Checks-Effects-Interactions）：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    balances[msg.sender] = 0; // 状态更新在外部调用之前
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent, "Failed to send");
}
```

### 1.2 跨函数重入

**有漏洞：**
```solidity
function withdraw() public {
    uint bal = balances[msg.sender];
    require(bal > 0);
    (bool sent, ) = msg.sender.call{value: bal}("");
    require(sent);
    balances[msg.sender] = 0;
}

function transfer(address to, uint amount) public {
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount;
    balances[to] += amount;
}
// 攻击者：在 withdraw 的回调期间，用尚未更新的余额调用 transfer()
```

**已修复：**
```solidity
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract Safe is ReentrancyGuard {
    function withdraw() public nonReentrant { ... }
    function transfer(address to, uint amount) public nonReentrant { ... }
}
```

### 1.3 只读重入

**有漏洞的第三方合约：**
```solidity
function getPrice() external view returns (uint) {
    return pool.get_virtual_price(); // 在 pool 回调期间读取到过时状态
}

function deposit(uint amount) external {
    uint price = getPrice(); // 在重入窗口内被抬高
    uint shares = amount * 1e18 / price;
    _mint(msg.sender, shares); // 铸出过少的份额（或过多）
}
```

**攻击者合约：**
```solidity
function attack() external {
    pool.remove_liquidity(...); // 触发回调
}

receive() external payable {
    // 回调期间：pool 处于中间状态
    // get_virtual_price() 返回被抬高的值
    vulnerableProtocol.deposit{value: 1 ether}(1 ether);
}
```## 2. 整数溢出 / 下溢

### 2.1 0.8 之前的余额下溢

**有漏洞（Solidity < 0.8）：**
```solidity
pragma solidity ^0.7.0;

function transfer(address to, uint256 amount) public {
    require(balances[msg.sender] - amount >= 0); // 对 uint 来说永远为真！
    balances[msg.sender] -= amount; // 下溢为约 2^256
    balances[to] += amount;
}
```

**已修复：**
```solidity
pragma solidity ^0.7.0;
import "@openzeppelin/contracts/math/SafeMath.sol";

function transfer(address to, uint256 amount) public {
    balances[msg.sender] = balances[msg.sender].sub(amount); // 下溢时 revert
    balances[to] = balances[to].add(amount);
}
```

### 2.2 通过溢出绕过时间锁

**有漏洞：**
```solidity
function increaseLockTime(uint _seconds) public {
    lockTime[msg.sender] += _seconds; // 溢出后回绕成很小的值
}

function withdraw() public {
    require(block.timestamp > lockTime[msg.sender]);
    // ...
}
// 攻击：increaseLockTime(type(uint256).max - lockTime + 1) → 回绕为 0
```

### 2.3 不安全的类型转换（0.8 之后的风险）

```solidity
function processAmount(uint256 amount) external {
    uint128 truncated = uint128(amount); // 0.8 在向下转换时并不会 revert！
    // amount = 2^128 + 1 → truncated = 1
    _transfer(msg.sender, truncated);
}
```

**已修复（Solidity ≥ 0.8.0）：**
```solidity
function processAmount(uint256 amount) external {
    require(amount <= type(uint128).max, "overflow");
    uint128 safe = uint128(amount);
    _transfer(msg.sender, safe);
}
```## 3. 访问控制

### 3.1 tx.origin 钓鱼

**有漏洞：**
```solidity
function transferOwnership(address newOwner) public {
    require(tx.origin == owner); // tx.origin = EOA，而非直接调用者
    owner = newOwner;
}
```

**攻击合约：**
```solidity
contract PhishingAttack {
    VulnerableContract target;

    function attack() external {
        // 若 owner 调用这个函数（被钓鱼链接诱导），
        // tx.origin == owner → 通过检查
        target.transferOwnership(address(this));
    }
}
```

**已修复：**
```solidity
function transferOwnership(address newOwner) public {
    require(msg.sender == owner); // msg.sender = 直接调用者
    owner = newOwner;
}
```

### 3.2 未受保护的 selfdestruct

**有漏洞：**
```solidity
function destroy() external {
    selfdestruct(payable(msg.sender)); // 没有任何访问控制
}
```

### 3.3 未受保护的初始化函数（代理模式）

**有漏洞：**
```solidity
function initialize(address _owner) public {
    owner = _owner; // 任何人可调用，且可重复调用
}
```

**已修复：**
```solidity
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

function initialize(address _owner) public initializer {
    owner = _owner;
}
```## 4. DELEGATECALL 存储冲突

### 4.1 代理与实现的存储槽不匹配

```solidity
// 代理合约
contract Proxy {
    address public implementation; // slot 0
    address public owner;          // slot 1

    fallback() external payable {
        (bool s, ) = implementation.delegatecall(msg.data);
        require(s);
    }
}

// 实现合约
contract Implementation {
    uint public someValue;   // slot 0 — 与 Proxy.implementation 冲突！
    address public admin;    // slot 1 — 与 Proxy.owner 冲突！

    function setSomeValue(uint _val) public {
        someValue = _val; // 覆写了 Proxy.implementation 的地址！
    }
}
```

**已修复（EIP-1967 存储槽）：**
```solidity
contract SafeProxy {
    // 实现地址存储在 keccak256("eip1967.proxy.implementation") - 1
    bytes32 private constant IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function _implementation() internal view returns (address impl) {
        assembly { impl := sload(IMPL_SLOT) }
    }
}
```

### 4.2 透明代理中的函数选择器冲突

```
admin()          selector: 0xf851a440
collide_func()   selector: 0xf851a440  ← 巧合相同的前 4 字节
```

检查工具：`cast sig "functionName(argTypes)"` 可计算选择器。
## 5. 随机数操纵

**有漏洞：**
```solidity
function roll() external payable {
    uint random = uint(keccak256(abi.encodePacked(
        block.timestamp,
        block.difficulty,
        msg.sender
    ))) % 6;
    if (random == 0) {
        payable(msg.sender).transfer(address(this).balance);
    }
}
```

**攻击合约：**
```solidity
contract AttackRoll {
    function attack(VulnerableRoll target) external payable {
        uint random = uint(keccak256(abi.encodePacked(
            block.timestamp,
            block.difficulty,
            address(this)
        ))) % 6;
        require(random == 0, "not winning, skip");
        target.roll{value: msg.value}();
    }
}
```## 6. 签名重放

**有漏洞：**
```solidity
function executeWithSig(address to, uint amount, bytes memory sig) external {
    bytes32 hash = keccak256(abi.encodePacked(to, amount));
    address signer = ECDSA.recover(hash, sig);
    require(signer == owner, "invalid sig");
    // 没有 nonce → 同一份签名可被重放
    payable(to).transfer(amount);
}
```

**已修复：**
```solidity
mapping(uint256 => bool) public usedNonces;

function executeWithSig(
    address to, uint amount, uint256 nonce, bytes memory sig
) external {
    require(!usedNonces[nonce], "nonce used");
    bytes32 hash = keccak256(abi.encodePacked(to, amount, nonce, block.chainid, address(this)));
    address signer = ECDSA.recover(hash, sig);
    require(signer == owner, "invalid sig");
    usedNonces[nonce] = true;
    payable(to).transfer(amount);
}
```## 7. SELF-DESTRUCT 强制发送 ETH

**有漏洞（依赖余额的逻辑）：**
```solidity
function isGameComplete() public view returns (bool) {
    return address(this).balance == 10 ether; // 精确余额判断
}
```

**攻击：**
```solidity
contract ForceEth {
    function attack(address target) external payable {
        selfdestruct(payable(target));
        // 强制把 ETH 打入 target，绕过 receive/fallback
        // 此时 target.balance != 10 ether → 游戏逻辑被破坏
    }
}
```

**已修复：**
```solidity
uint public deposits; // 显式记录存款，不要依赖余额

function isGameComplete() public view returns (bool) {
    return deposits == 10 ether;
}
```## 8. 闪电贷预言机操纵

**有漏洞的价格预言机：**
```solidity
function getPrice(address token) public view returns (uint) {
    (uint reserve0, uint reserve1, ) = pair.getReserves();
    return reserve0 * 1e18 / reserve1; // 现货价 — 可在同一笔交易中操纵
}
```

**攻击流程：**
```
1. 闪电贷借出 10,000 ETH
2. 在 AMM 上把 ETH 换成 Token（砸低 token 现货价）
3. 调用使用现货价的借贷协议 → 以被压低的价格借出 token
4. 把 token 换回 ETH（恢复价格）
5. 偿还闪电贷 + 手续费
6. 利润 = 以被压低价格借到的 token - 闪电贷手续费
```

**已修复（TWAP 预言机）：**
```solidity
function getPrice(address token) public view returns (uint) {
    // 使用 Uniswap V3 TWAP 或 Chainlink 聚合器
    (, int256 price, , uint256 updatedAt, ) = chainlinkFeed.latestRoundData();
    require(block.timestamp - updatedAt < 3600, "stale price");
    return uint256(price);
}
```## 9. 未检查返回值

**有漏洞：**
```solidity
function withdraw(uint amount) external {
    payable(msg.sender).send(amount); // send() 返回 bool，但未检查！
    balances[msg.sender] -= amount;   // 即使 send 失败，余额还是被扣减
}
```

**已修复：**
```solidity
function withdraw(uint amount) external {
    (bool success, ) = payable(msg.sender).call{value: amount}("");
    require(success, "transfer failed");
    balances[msg.sender] -= amount;
}
```## 10. 拒绝服务 — 意外 revert

**有漏洞（推送模式）：**
```solidity
address[] public recipients;

function distribute() external {
    for (uint i = 0; i < recipients.length; i++) {
        // 只要有一个收款方是调用即 revert 的合约，整个分发就会失败
        payable(recipients[i]).transfer(1 ether);
    }
}
```

**已修复（拉取模式）：**
```solidity
mapping(address => uint) public pendingWithdrawals;

function distribute() external {
    for (uint i = 0; i < recipients.length; i++) {
        pendingWithdrawals[recipients[i]] += 1 ether;
    }
}

function withdraw() external {
    uint amount = pendingWithdrawals[msg.sender];
    pendingWithdrawals[msg.sender] = 0;
    payable(msg.sender).transfer(amount);
}
```## 11. GAS 优化陷阱

那些会意外引入漏洞的优化：

| 优化手段 | 引入的漏洞 |
|---|---|
| 循环计数器用 `unchecked{}` | 边界由用户控制 → 溢出 |
| 用汇编 `sstore` 省 gas | 绕过 Solidity 的溢出检查与可见性 |
| 打包存储（一个槽放 `uint128, uint128`） | 位掩码不正确 → 值被破坏 |
| 对本应可变的配置使用 `immutable` | 无法更新 → 配置被冻结 |
| 用 `selfdestruct` 退 gas | 合约销毁成为攻击载体（Dencun 之前） |
| 跳过零地址检查 | 省了 gas，但所有权可能被销毁 |
