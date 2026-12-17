# RSA 攻击目录 — 详细实现与数学原理

> **加载判据**：当你需要每种 RSA 攻击的完整数学推导、完整的 SageMath/Python 实现，以及边界情况处理时，加载本文。
## 1. 分解方法 — 详解

### 1.1 试除法

```python
def trial_division(n, limit=10**6):
    """用试除法在 limit 范围内分解 n。"""
    factors = []
    d = 2
    while d * d <= n and d <= limit:
        while n % d == 0:
            factors.append(d)
            n //= d
        d += 1
    if n > 1:
        factors.append(n)
    return factors
```

### 1.2 Pollard's Rho

```python
from math import gcd
from random import randint

def pollard_rho(n):
    """Pollard's rho 分解法。"""
    if n % 2 == 0:
        return 2
    x = randint(2, n - 1)
    y = x
    c = randint(1, n - 1)
    d = 1
    while d == 1:
        x = (x * x + c) % n
        y = (y * y + c) % n
        y = (y * y + c) % n
        d = gcd(abs(x - y), n)
    return d if d != n else None
```

### 1.3 Williams' p+1

当 p+1 是光滑数时有效（与 Pollard's p-1 互补）。

```python
def williams_pp1(n, B=10**6):
    """Williams p+1 分解法。"""
    from sympy import nextprime
    
    for A in range(3, 20):
        v = A
        p = 2
        while p < B:
            e = 1
            pe = p
            while pe * p <= B:
                pe *= p
                e += 1
            # Lucas 链乘法
            v = lucas_chain(v, pe, n)
            p = nextprime(p)
        
        g = gcd(v - 2, n)
        if 1 < g < n:
            return g
    return None
```

### 1.4 二次筛法（概念）

适用于 10^30 到 10^100 量级的 n。实现可用 yafu 或 msieve。

```
算法概要：
1. 选取由小素数构成的因子基
2. 对 Q(x) = (x + ⌈√n⌉)² - n 做筛法，找出 B-smooth 的值
3. 收集足够多的光滑关系（≥ 因子基大小 + 1）
4. 在 GF(2) 上做线性代数，找出乘积为完全平方的子集
5. 计算 gcd(x² - y², n) 得到因子
```## 2. 小指数攻击 — 详解

### 2.1 带回绕搜索的立方根

当 m^e 略微超过 n（回绕了若干次）：

```python
from gmpy2 import iroot, mpz

def cube_root_with_wrap(c, e, n, max_k=10000):
    """对小 k 逐个尝试 c + k*n，检查是否为完全 e 次方根。"""
    for k in range(max_k):
        m, exact = iroot(mpz(c + k * n), e)
        if exact:
            return int(m)
    return None
```

### 2.2 带线性填充的 Hastad

当消息带线性填充：mᵢ = a·m + bᵢ（每个接收方的填充不同）。

```python
# SageMath
def hastad_linear_padding(n_list, c_list, e, a_list, b_list):
    """带线性填充的 Hastad 攻击：m_i = a_i * m + b_i。"""
    assert len(n_list) == e
    
    # 为 CRT 构造多项式
    N = product(n_list)
    R.<x> = PolynomialRing(Zmod(N))
    
    g = 0
    for i in range(e):
        Ni = N // n_list[i]
        ti = inverse_mod(Ni, n_list[i])
        fi = (a_list[i] * x + b_list[i])^e - c_list[i]
        g += fi * Ni * ti
    
    g = g.monic()
    roots = g.small_roots()
    if roots:
        return int(roots[0])
    return None
```

### 2.3 Coppersmith 短填充攻击

同一消息的两次加密，各带不同的短随机填充（r₁、r₂）：

```python
# SageMath
def short_pad_attack(n, e, c1, c2, pad_bits):
    """当同一消息带有短随机填充时恢复消息。"""
    R.<x, y> = PolynomialRing(Zmod(n))
    
    # m1 = m * 2^pad_bits + r1，m2 = m * 2^pad_bits + r2
    # 令 y = r1 - r2（填充之差）
    g1 = x^e - c1
    g2 = (x + y)^e - c2
    
    # 结式消去 x，只留下关于 y 的一元式
    res = g1.resultant(g2, x)
    
    Ry.<yy> = PolynomialRing(Zmod(n))
    res_uni = Ry(res.polynomial(y))
    roots = res_uni.small_roots(X=2^pad_bits)
    
    if roots:
        diff = int(roots[0])
        # 现在用已知的 y = diff 解出 x
        # ...
```## 3. WIENER 攻击 — 完整实现

```python
def wiener_full(e, n):
    """Wiener 攻击的完整实现，含结果校验。"""
    from gmpy2 import isqrt, is_square, mpz
    
    cf = []
    a, b = e, n
    while b:
        cf.append(a // b)
        a, b = b, a % b
    
    # 生成渐近分数
    p_prev, p_curr = 0, 1
    q_prev, q_curr = 1, 0
    
    for a_i in cf:
        p_prev, p_curr = p_curr, a_i * p_curr + p_prev
        q_prev, q_curr = q_curr, a_i * q_curr + q_prev
        
        k, d = p_curr, q_curr
        
        if k == 0:
            continue
        
        # 检查 (e*d - 1) / k 是否为整数（= phi(n)）
        if (e * d - 1) % k != 0:
            continue
        
        phi = (e * d - 1) // k
        
        # p + q = n - phi + 1
        # p * q = n
        s = n - phi + 1
        discriminant = mpz(s * s - 4 * n)
        
        if discriminant < 0:
            continue
        
        if is_square(discriminant):
            sqrt_disc = isqrt(discriminant)
            p = (s + sqrt_disc) // 2
            q = (s - sqrt_disc) // 2
            if p * q == n:
                return d, int(p), int(q)
    
    return None
```## 4. BONEH-DURFEE — SAGE 实现

```python
# SageMath
def boneh_durfee(n, e, delta=0.292, m=4):
    """
    针对小 d 的 Boneh-Durfee 攻击：d < n^delta。
    依据：e*d = 1 + k*(n+1-p-q) = 1 + k*(n+1-s)，其中 s = p+q。
    改写为：1 + k*(n+1) ≡ k*s (mod e)
    """
    A = Integer((n + 1) // 2)
    P.<x, y> = PolynomialRing(ZZ)
    f = 1 + x * (A + y)
    
    X = Integer(2 * floor(n^delta))
    Y = Integer(floor(n^0.5))
    
    # 为 Coppersmith 类方法构造格
    t = m + 1
    shifts = []
    
    for k in range(m + 1):
        for i in range(m - k + 1):
            g = x^i * f^k * e^(m - k)
            shifts.append(g)
    
    for k in range(1, t + 1):
        for i in range(k):
            g = y^i * f^k * e^(m - k)  
            shifts.append(g)
    
    # 构造格矩阵并做 LLL
    # ...（为简明起见，完整的格构造略去）
    # 使用标准的 Coppersmith 多元实现
    
    # LLL 之后：提取小根 (x0, y0)
    # k = x0，s = 2*(A + y0)
    # p = (s + sqrt(s^2 - 4n)) / 2
```## 5. LSB 预言机攻击 — 完整版

```python
from gmpy2 import mpz, invert
from decimal import Decimal, getcontext

def lsb_oracle_full(n, e, c, oracle):
    """
    完整的 LSB 预言机攻击。
    oracle(c) → 返回 decrypt(c) 的最低位，即 m mod 2。
    """
    getcontext().prec = n.bit_length() + 100

    lo = Decimal(0)
    hi = Decimal(n)

    two_e = pow(2, e, n)
    multiplier = mpz(1)

    for i in range(n.bit_length()):
        multiplier = (multiplier * two_e) % n
        test_c = (c * multiplier) % n

        lsb = oracle(int(test_c))

        mid = (lo + hi) / 2
        if lsb == 0:
            hi = mid
        else:
            lo = mid

    return int(hi)
```## 6. BLEICHENBACHER 攻击 — 算法概要

```
输入：预言机 O(c) = 1 表示 PKCS 合规、0 表示不合规
      n、e（公钥）、c₀（目标密文）

第 1 步：致盲
  找到 s₀ 使 O(c₀ · s₀ᵉ mod n) = 1
  令 c ← c₀ · s₀ᵉ mod n

第 2a 步：起始搜索
  找到满足 O(c · s₁ᵉ mod n) = 1 的最小 s₁ ≥ ⌈n/(3B)⌉
  其中 B = 2^(8*(k-2))，k = n 的字节长度

第 2b 步：单区间搜索
  若 M = {[a, b]}，找到满足 O(c · sᵉ mod n) = 1 的
  最小 s ≥ 2(b·sᵢ₋₁ - 2B)/n

第 3 步：收缩区间
  对 M × {s} 中的每一对 (s, [a,b])：
    r_min = ⌈(a·s - 3B + 1) / n⌉
    r_max = ⌊(b·s - 2B) / n⌋
    对 [r_min, r_max] 中的每个 r：
      更新区间：[max(a, ⌈(2B + r·n)/s⌉), min(b, ⌊(3B - 1 + r·n)/s⌋)]

第 4 步：检查
  若 M = {[a, a]}：m = a（完成！）
  否则：回到第 2 步
```## 7. RSA-CRT 故障 — 数学推导

```
RSA-CRT 计算：
  sp = m^d mod p     （计算正确）
  sq = m^d mod q     （此处被注入故障 → s̃q ≠ sq）
  
  正确：s = CRT(sp, sq) = sp + p · (((sq - sp) · p⁻¹) mod q)
  故障：s̃ = CRT(sp, s̃q) = sp + p · (((s̃q - sp) · p⁻¹) mod q)

验证：
  s^e ≡ m (mod p)   ← 正确（sp 是对的）
  s̃^e ≡ m (mod p)   ← 正确（sp 是对的）
  
  s^e ≡ m (mod q)   ← 正确
  s̃^e ≢ m (mod q)   ← 错误（s̃q 有故障）

因此：
  s̃^e - m ≡ 0 (mod p)   但   s̃^e - m ≢ 0 (mod q)
  
  ⟹ gcd(s̃^e - m, n) = p
```

```python
from math import gcd

def rsa_crt_factor(n, e, m, faulty_sig):
    """从单个故障 CRT 签名中分解 n。"""
    diff = (pow(faulty_sig, e, n) - m) % n
    p = gcd(diff, n)
    if 1 < p < n:
        return p, n // p
    return None
```## 8. 多素数 RSA

当 n = p · q · r（三个或更多素数）：

```python
from sympy import factorint
from functools import reduce

def multi_prime_decrypt(n, e, c):
    factors = factorint(n)
    primes = list(factors.keys())

    # 多素数情形下的欧拉函数
    phi = reduce(lambda a, p: a * (p - 1), primes, 1)

    d = pow(e, -1, phi)
    m = pow(c, d, n)
    return m
```## 9. 已知 e·d → 分解 n

```python
from random import randint
from math import gcd

def factor_from_ed(n, e, d):
    """在已知满足 e·d ≡ 1 (mod φ(n)) 的 e、d 时分解 n。"""
    k = e * d - 1

    while True:
        g = randint(2, n - 2)
        t = k

        while t % 2 == 0:
            t //= 2
            x = pow(g, t, n)

            if x > 1 and gcd(x - 1, n) > 1:
                p = gcd(x - 1, n)
                if p != n:
                    return p, n // p
```## 10. 攻击条件汇总

| 攻击 | 条件 | 复杂度 | 成功率 |
|---|---|---|---|
| Factordb | n 是已知的合数 | O(1) 查询 | 取决于数据库 |
| 试除法 | n 有小因子 | 最坏 O(√n) | 对 n < 2^64 有效 |
| Pollard rho | n 有小于 n^(1/4) 的因子 | O(n^(1/4)) | 概率性 |
| Pollard p-1 | p-1 是 B-smooth | O(B log B) | 取决于光滑程度 |
| Fermat | \|p-q\| < n^(1/4) | O(n^(1/4) / \|p-q\|) | p ≈ q 时效果好 |
| 立方根 | m < n^(1/e) | O(1) | 确定性 |
| Hastad | e 份密文、e 个不同的 n | O(e log n) | 确定性 |
| Wiener | d < n^(1/4)/3 | O(log n) | 确定性 |
| Boneh-Durfee | d < n^0.292 | 多项式 | 高 |
| Coppersmith | 未知部分很小 | 多项式 | 取决于界 |
| 共模 | 相同 n，gcd(e₁,e₂)=1 | O(log n) | 确定性 |
| 批量 GCD | 多个 n 之间存在共享因子 | O(n log² n) | 取决于密钥生成 |
| LSB 预言机 | 可访问奇偶预言机 | O(log n) 次查询 | 确定性 |
| Bleichenbacher | PKCS#1 填充预言机 | 平均 O(2^20) 次查询 | 高 |
| CRT 故障 | 单个故障签名 | O(1) | 确定性 |
