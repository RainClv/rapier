---
name: lattice-crypto-attacks
description: >-
  格密码分析——用 Coppersmith 小根攻击 RSA 时用。
category: crypto
layer: technique
tags: [technique, crypto, lattice]
---

# 格密码分析 — 攻击剧本

> LLL/BKZ 归约、Coppersmith（单/多变量）、HNP 恢复 DSA/ECDSA nonce、背包、NTRU。常见错误：格维度错、缺缩放因子、误用 Coppersmith 界。

## 0. 相关路由
- [rsa-attack-techniques](../rsa-attack-techniques/SKILL.md) — 格方法 RSA 攻击（Coppersmith、Boneh-Durfee）
- [symmetric-cipher-attacks](../symmetric-cipher-attacks/SKILL.md) — 格恢复 LCG 状态
- [classical-cipher-analysis](../classical-cipher-analysis/SKILL.md) — 格方法用于古典密码分析

| 问题 | 格技术 | 关键参数 |
|---|---|---|
| RSA 小根 | Coppersmith（多项式格 LLL） | 根上界 X < N^(1/e) |
| RSA 小 d | Boneh-Durfee（多变量 Coppersmith） | d < N^0.292 |
| DSA/ECDSA nonce 偏置 | HNP → CVP | 已知偏置位 |
| 背包密码 | 低密度格攻击 | 密度 < 0.9408 |
| LCG 截断输出 | 递推格 CVP | 每次输出未知位数 |
| 子集和 | 背包格 LLL | 元素大小与数量 |
| NTRU 密钥恢复 | NTRU 格归约 | 维度与密钥大小 |

## 1. 格论基础
格 L = { a₁·b₁ + a₂·b₂ + ... + aₙ·bₙ | aᵢ ∈ ℤ }，bᵢ 为 ℝᵐ 中线性无关向量。
- SVP（最短向量）：找 L 中最短非零向量；通常 NP-hard，LLL 多项式时间给近似（2^((n-1)/2) 内）
- CVP（最近向量）：给定 t，找 L 中离 t 最近的 v
行列式 det(L) = |det(B)|；高斯启发式：最短向量 ≈ √(n/(2πe))·det(L)^(1/n)

## 2. LLL
归约基 B'：向量近正交、首向量近似最短、O(n^5·d·log³ B)（d=维度，B=最大元素）。
```python
M = matrix(ZZ, [[1,0,0,large_value_1],[0,1,0,large_value_2],[0,0,1,large_value_3],[0,0,0,modulus]])
L = M.LLL()
short_vector = L[0]  # 第一行通常最短
```
```python
from fpylll import IntegerMatrix, LLL
n = 4
A = IntegerMatrix(n, n)
A[0] = (1, 0, 0, large_value_1)
A[1] = (0, 1, 0, large_value_2)
A[2] = (0, 0, 1, large_value_3)
A[3] = (0, 0, 0, modulus)
LLL.reduction(A)
print(A[0])
```

## 3. BKZ
| 属性 | LLL | BKZ-β |
|---|---|---|
| 质量 | 2^((n-1)/2) 近似 | 2^(n/(β-1)) 近似 |
| 速度 | 多项式 | β 的指数级 |
| 块大小 | 固定（2） | 可配置 β |
| 最适合 | 快速归约 | 高质量归约 |
先用 LLL，需要时升级 BKZ；CTF 中 β=20-40 通常足够。
```python
M = matrix(ZZ, [...])
L = M.BKZ(block_size=20)
from fpylll import BKZ
BKZ.reduction(A, BKZ.Param(block_size=20))
```

## 4. Coppersmith
单变量：f(x) ≡ 0 (mod N)，小根 |x₀| < X，界 X < N^(1/d)（d=次数）。
```python
N = ...
R.<x> = PolynomialRing(Zmod(N))
f = x^3 + a*x^2 + b*x + c
roots = f.small_roots(X=2^100, beta=1.0, epsilon=1/30)
```
参数：X=根上界；beta：对 N 自身取 1.0，对未知因子 p ≈ √N 取 0.5；epsilon 越小越好但越慢（1/30 到 1/100）。

固定格式消息（RSA）：
```python
n, e, c = ...
known_msb = ...
R.<x> = PolynomialRing(Zmod(n))
f = (known_msb + x)^e - c
X = 2^(unknown_bit_count)
roots = f.small_roots(X=X, beta=1.0)
if roots:
    m = known_msb + int(roots[0])
```

部分密钥泄露（分解 p）：p = p_known + x，x 很小。
```python
n = ...
p_known = ...
R.<x> = PolynomialRing(Zmod(n))
f = p_known + x
roots = f.small_roots(X=2^unknown_bits, beta=0.5)  # beta=0.5，p ≈ √n
if roots:
    p = p_known + int(roots[0])
    q = n // p
```

多变量 Coppersmith（Howgrave-Graham）：f(x,y) ≡ 0 (mod N)；不保证多项式时间，启发式可行；Boneh-Durfee 用于 RSA 小 d。
```python
# e*d ≡ 1 (mod phi)，phi = (p-1)(q-1)；改写 e*d = 1 + k*((n+1)-(p+q))；令 x=k，y=(p+q)
R.<x, y> = PolynomialRing(ZZ)
A = (n + 1) // 2
f = 1 + x * (A + y)  # mod e
# 构造移位多项式并构建格，应用 LLL 找小的 (x₀, y₀)
```

## 5. HNP — DSA/ECDSA nonce 恢复
签名 (rᵢ, sᵢ) 的 nonce kᵢ 有已知偏置（泄露 MSB/LSB）。
DSA：s = k⁻¹(H(m) + xr) mod q → k = s⁻¹(H(m) + xr) mod q；已知部分位 → 格上 CVP。
```python
def ecdsa_nonce_attack(signatures, q, known_bits, bit_position="msb"):
    n = len(signatures)
    B = 2 ^ (q.nbits() - known_bits)
    M = matrix(QQ, n + 2, n + 2)
    for i in range(n):
        r_i, s_i, h_i, a_i = signatures[i]
        t_i = Integer(inverse_mod(s_i, q) * r_i % q)
        u_i = Integer(inverse_mod(s_i, q) * h_i % q)
        M[i, i] = q
        M[n, i] = t_i
        M[n + 1, i] = u_i - a_i
    M[n, n] = B / q
    M[n + 1, n + 1] = B
    L = M.LLL()
    for row in L:
        x_candidate = Integer(row[n] * q / B) % q
        if verify_private_key(x_candidate, signatures[0], q):
            return x_candidate
    return None
```
nonce 偏置来源：
| 来源 | 泄露位数 | 所需签名数 |
|---|---|---|
| MSB 偏置（恒为 0） | 1 位 | ~100 |
| k 生成长度错误 | 可变 | ~50 |
| 计时侧信道 | 1-4 位 | 20-100 |
| 不安全的 PRNG | 很多 | 很少 |
| nonce 重用（k₁=k₂） | 全部 | 2 |

nonce 重用（无需格）：
```python
def ecdsa_reused_nonce(r, s1, s2, h1, h2, q):
    k = ((h1 - h2) * inverse_mod(s1 - s2, q)) % q
    x = ((s1 * k - h1) * inverse_mod(r, q)) % q
    return x, k
```

## 6. 背包 / 子集和
权重 aᵢ、目标 S，求 xᵢ∈{0,1} 使 Σxᵢaᵢ = S。密度 d = n / max(log₂ aᵢ)，d < 0.9408 时格攻击有效。
```python
def knapsack_lattice(weights, target):
    n = len(weights)
    N = ceil(sqrt(n) / 2)
    M = matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = 1
        M[i, n] = N * weights[i]
    M[n, n] = N * target
    M2 = matrix(ZZ, n + 1, n + 2)
    for i in range(n):
        M2[i, i] = 1
        M2[i, n + 1] = N * weights[i]
    M2[n, n] = 1
    M2[n, n + 1] = N * (-target)
    L = M2.LLL()
    for row in L:
        if all(v in (0, 1) for v in row[:n]):
            solution = list(row[:n])
            if sum(solution[i] * weights[i] for i in range(n)) == target:
                return solution
    return None
```

## 7. NTRU
NTRU 格：| qI 0 | / | H I |，H 为 h 的循环矩阵；短向量 = (f, g) 私钥。
```python
def ntru_lattice_attack(h, q, N):
    H = matrix(ZZ, N, N)
    for i in range(N):
        for j in range(N):
            H[i, j] = h[(j - i) % N]
    M = block_matrix([[q * identity_matrix(N), zero_matrix(N)], [H, identity_matrix(N)]])
    L = M.LLL()
    for row in L:
        f = vector(row[:N])
        g = vector(row[N:])
        if f.norm() < q and g.norm() < q:
            return f, g
    return None
```

## 8. 构造攻击格
配方：1) 表达为"求小 x 使 f(x)≡0 (mod N)"或"格 L 中求接近 t 的 x"；2) 选格：多项式格→Coppersmith，模格→HNP CVP，背包格→子集和/CJLOSS；3) 维度越多近似越好但越慢；4) 缩放因子：乘 N/X（X=根上界）平衡各行；5) 先 LLL，失败再 BKZ（β=20,30,40）；6) 检查归约基各行含有效解。
CVP→SVP（Kannan 嵌入）：
```python
def cvp_to_svp(basis_matrix, target, scale=1):
    n = basis_matrix.nrows()
    m = basis_matrix.ncols()
    M = matrix(ZZ, n + 1, m + 1)
    for i in range(n):
        for j in range(m):
            M[i, j] = basis_matrix[i, j]
        M[i, m] = 0
    for j in range(m):
        M[n, j] = target[j]
    M[n, m] = scale
    L = M.LLL()
    for row in L:
        if abs(row[m]) == scale:
            return vector(target) - vector(row[:m]) * (row[m] // abs(row[m]))
    return None
```
维度指南：
| 问题 | 典型维度 | 备注 |
|---|---|---|
| Coppersmith 单变量（次数 d） | d × m，m ≈ 1/ε | m 越大根上界越小 |
| 含 n 签名的 HNP | n + 2 | n ≥ known_bits_ratio × q_bits |
| 含 n 权重的背包 | n + 1 或 n + 2 | 取决于密度 |
| 含 n 输出的 LCG | n + 1 | 输出越多越容易 |
| Boneh-Durfee | (m+1)(m+2)/2 | m = 参数深度 |

## 9. 判据速查（原决策树）
- RSA：消息未知部分小 → Coppersmith 单变量，判据 unknown_bits < n_bits / e；已知部分因子 → Coppersmith mod p，beta=0.5、X=2^unknown_bits；私钥 d 小 → Boneh-Durfee，判据 d < N^0.292；多相关方程 → 多变量 Coppersmith。
- DSA/ECDSA：nonce 重用 → 直接代数恢复（无需格）；nonce 部分泄露 → HNP→CVP，需 n ≥ q_bits / leaked_bits；nonce 偏置 → 统计型 HNP，更大规模格。
- 背包/子集和：低密度 d < 0.9408 → CJLOSS 格攻击；高密度 → 格攻击不太可能奏效；超递增 → 贪心算法（无需格）。
- LCG/PRNG：完整输出 → 代数恢复（无需格）；输出截断 → 递推格 CVP；模数未知 → 输出差值 GCD。
- NTRU：构造循环格 → LLL/BKZ 求短密钥向量。
- 自定义：求多项式模 N 小根 → Coppersmith；求接近目标的格点 → CVP；求格中短向量 → SVP/LLL；都不符 → 可能不是格问题。

## 10. 常见陷阱
| 陷阱 | 症状 | 修复 |
|---|---|---|
| 根上界过大 | small_roots() 返回空 | 减小 X、增大 epsilon，确认满足 Coppersmith 判据 |
| 缩放错误 | LLL 找到无关短向量 | 缩放各列使目标向量元素均衡 |
| 维度不足 | 解不在归约基中 | 增大 m（更多移位多项式） |
| beta 错误 | Coppersmith 找不到因子 | 半尺寸因子 beta=0.5，完整模数 beta=1.0 |
| 签名太少（HNP） | 格攻击失败 | 收集更多带 nonce 偏置的签名 |
| BKZ 块太小 | 解不够短 | 增大块大小（25、30、40） |
| 整数溢出 | SageMath 崩溃 | 显式用 ZZ 环，避免混用 QQ/ZZ |
