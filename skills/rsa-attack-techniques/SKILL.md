---
name: rsa-attack-techniques
description: >-
  RSA 攻击技术——给定 RSA 参数（n、e、c），需分解攻击、小指数、共模等场景时用。
category: crypto
layer: technique
tags: [technique, crypto, rsa]
---

# 技能：RSA 攻击技术 —— 专家密码分析剧本

> **加载判据**：面向 CTF 和授权安全评估的专家级 RSA 攻击技术。

## 1. 分解攻击

### 1.1 直接分解（小 n）

```python
from sympy import factorint

n = 0x...  # 小模数
factors = factorint(n)
p, q = list(factors.keys())
```

**适用时机**：n < 约 512 位，或已知已收录于 factordb。

### 1.2 Fermat 分解

当 p 与 q 接近时有效：|p - q| 很小。

```python
from gmpy2 import isqrt, is_square

def fermat_factor(n):
    a = isqrt(n) + 1
    while True:
        b2 = a * a - n
        if is_square(b2):
            b = isqrt(b2)
            return (a + b, a - b)
        a += 1
```

### 1.3 Pollard p-1

当 p-1 仅含小素数因子（B-光滑）时有效。

```python
from gmpy2 import gcd

def pollard_p1(n, B=2**20):
    a = 2
    for j in range(2, B):
        a = pow(a, j, n)
    d = gcd(a - 1, n)
    if 1 < d < n:
        return d
    return None
```

### 1.4 批量 GCD（多个 n 共享因子）

```python
from math import gcd
from functools import reduce

def batch_gcd(moduli):
    """在多个 RSA 模数中查找共享因子。"""
    product = reduce(lambda a, b: a * b, moduli)
    results = {}
    for i, n in enumerate(moduli):
        remainder = product // n
        g = gcd(n, remainder)
        if g != 1 and g != n:
            results[i] = (g, n // g)
    return results
```## 2. 小指数攻击

### 2.1 立方根攻击（e = 3，小 m）

如果 m^e < n（未发生模约减），直接求 e 次方根即可。

```python
from gmpy2 import iroot

c = 0x...  # 密文
e = 3
m, exact = iroot(c, e)
if exact:
    print(f"Plaintext: {bytes.fromhex(hex(m)[2:])}")
```

### 2.2 Hastad 广播攻击

同一消息在不同模数（n₁、n₂、...、nₑ）下用相同的小 e 加密。

```python
from sympy.ntheory.modular import crt
from gmpy2 import iroot

# e = 3，三个不同 n 下的三份密文
n_list = [n1, n2, n3]
c_list = [c1, c2, c3]

# CRT：求满足对所有 i 都有 x ≡ ci (mod ni) 的 x
r, M = crt(n_list, c_list)
m, exact = iroot(r, 3)
assert exact
```

### 2.3 相关消息攻击（Franklin-Reiter）

两条消息通过已知线性函数相关联：m₂ = a·m₁ + b。使用相同的 n 和 e。

```python
# SageMath
def franklin_reiter(n, e, c1, c2, a, b):
    R.<x> = PolynomialRing(Zmod(n))
    f1 = x^e - c1
    f2 = (a*x + b)^e - c2
    return Integer(n - gcd(f1, f2).coefficients()[0])
```## 3. 大 e / 小 d 攻击

### 3.1 Wiener 攻击（连分数）

当 d < n^(1/4) / 3 时，e/n 的连分数展开可揭示 d。

```python
def wiener_attack(e, n):
    """通过连分数在 d 较小时恢复 d。"""
    cf = continued_fraction(e, n)
    convergents = get_convergents(cf)

    for k, d in convergents:
        if k == 0:
            continue
        phi_candidate = (e * d - 1) // k
        # phi(n) = n - p - q + 1 → p + q = n - phi + 1
        s = n - phi_candidate + 1
        # p、q 是 x^2 - s*x + n = 0 的根
        discriminant = s * s - 4 * n
        if discriminant >= 0:
            from gmpy2 import isqrt, is_square

            if is_square(discriminant):
                return d
    return None

def continued_fraction(a, b):
    cf = []
    while b:
        cf.append(a // b)
        a, b = b, a % b
    return cf

def get_convergents(cf):
    convergents = []
    h_prev, h_curr = 0, 1
    k_prev, k_curr = 1, 0
    for a in cf:
        h_prev, h_curr = h_curr, a * h_curr + h_prev
        k_prev, k_curr = k_curr, a * k_curr + k_prev
        convergents.append((h_curr, k_curr))
    return convergents
```

### 3.2 Boneh-Durfee 攻击（基于格）

扩展 Wiener 攻击：当 d < n^0.292 时有效。使用格约减（LLL/BKZ）。

**使用 SageMath 实现** —— 理论见 [lattice-crypto-attacks](../lattice-crypto-attacks/SKILL.md)。
## 4. Coppersmith 方法

### 4.1 模板化消息

已知部分的明文，未知部分很小。

```python
# SageMath
n = ...
e = 3
c = ...
known_prefix = b"flag{" + b"\x00" * 27  # 已知前缀，未知后缀
known_int = int.from_bytes(known_prefix, 'big')

R.<x> = PolynomialRing(Zmod(n))
f = (known_int + x)^e - c
roots = f.small_roots(X=2^(27*8), beta=1.0)
if roots:
    m = known_int + int(roots[0])
    print(bytes.fromhex(hex(m)[2:]))
```

### 4.2 部分密钥泄露

已知 p 的 MSB 或 LSB → 通过 Coppersmith 恢复完整的 p。

```python
# SageMath —— 已知 p 的 MSB
p_msb = ...  # p 的已知高位
R.<x> = PolynomialRing(Zmod(n))
f = p_msb + x
roots = f.small_roots(X=2^unknown_bits, beta=0.5)
if roots:
    p = p_msb + int(roots[0])
    q = n // p
```## 5. 共模攻击

同一消息在相同 n 但不同 e₁、e₂ 下产生的两份密文，其中 gcd(e₁, e₂) = 1。

```python
from gmpy2 import gcd, invert

def common_modulus(n, e1, e2, c1, c2):
    """当同一消息在相同 n 下用两个不同 e 加密时恢复 m。"""
    assert gcd(e1, e2) == 1
    _, s1, s2 = extended_gcd(e1, e2)  # s1*e1 + s2*e2 = 1

    if s1 < 0:
        c1 = invert(c1, n)
        s1 = -s1
    if s2 < 0:
        c2 = invert(c2, n)
        s2 = -s2

    m = (pow(c1, s1, n) * pow(c2, s2, n)) % n
    return m

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x
```## 6. 预言机攻击

### 6.1 LSB 预言机（奇偶性预言机）

预言机揭示解密后的消息是偶数还是奇数。

```python
from gmpy2 import mpz

def lsb_oracle_attack(n, e, c, oracle_func):
    """使用 LSB（奇偶性）预言机解密。oracle_func(c) 返回 m%2。"""
    from fractions import Fraction

    lo, hi = Fraction(0), Fraction(n)

    for _ in range(n.bit_length()):
        c = (c * pow(2, e, n)) % n  # 将明文乘以 2
        if oracle_func(c) == 0:
            hi = (lo + hi) / 2
        else:
            lo = (lo + hi) / 2

    return int(hi)
```

### 6.2 Bleichenbacher（PKCS#1 v1.5 填充预言机）

给定一个填充有效性预言机（PKCS#1 v1.5 有效/无效），迭代缩小明文范围。

**复杂度**：平均每字节 O(2^16) 次预言机查询。

**目标**：对有效/无效填充返回不同错误的 TLS 实现。

### 6.3 Manger 攻击（PKCS#1 OAEP）

与 Bleichenbacher 类似，但针对 OAEP 填充。利用能够区分去填充后首字节是否为 0x00 的预言机。
## 7. RSA-CRT 故障攻击

如果 RSA-CRT 签名产生了错误签名（其中一个 CRT 分支出错）：

```python
def rsa_crt_fault(n, e, correct_sig, faulty_sig, msg):
    """用一个正确签名和一个错误 CRT 签名分解 n。"""
    from math import gcd

    diff = pow(correct_sig, e, n) - pow(faulty_sig, e, n)
    p = gcd(diff % n, n)
    if 1 < p < n:
        q = n // p
        return p, q
    return None

# 更简单：若消息已知，只需错误签名
def rsa_crt_fault_simple(n, e, faulty_sig, msg):
    p = gcd(pow(faulty_sig, e, n) - msg, n)
    if 1 < p < n:
        return p, n // p
    return None
```## 8. 决策树

```
RSA 挑战 —— 你有什么信息？
│
├─ 有 n 且它很小（< 512 位）？
│  └─ 直接分解：factordb.com → yafu → msieve
│
├─ 有多个 n 值？
│  └─ 批量 GCD —— 有共享因子？
│     ├─ 是 → 分解所有共享因子的 n
│     └─ 否 → 逐个分析每个 n
│
├─ 知道 e？
│  ├─ e = 3（或很小）？
│  │  ├─ 单个密文、小消息 → 立方根
│  │  ├─ 多个密文、不同 n → Hastad 广播攻击
│  │  ├─ 两条相关消息 → Franklin-Reiter
│  │  └─ 已知部分明文 → Coppersmith
│  │
│  ├─ e 非常大？
│  │  └─ d 可能很小 → Wiener → Boneh-Durfee
│  │
│  └─ 相同 n、两个不同 e 值？
│     └─ 共模攻击（Bezout 系数）
│
├─ 知道部分分解信息？
│  ├─ 知道 p 的部分比特 → Coppersmith 部分密钥
│  ├─ p-1 是 B-光滑的 → Pollard p-1
│  └─ p ≈ q（接近的素数）→ Fermat 分解
│
├─ 有预言机？
│  ├─ 奇偶性预言机（LSB）→ LSB 预言机攻击
│  ├─ 填充有效性预言机（PKCS#1 v1.5）→ Bleichenbacher
│  └─ OAEP 预言机 → Manger 攻击
│
├─ 有错误签名？
│  └─ RSA-CRT 故障 → 从错误签名分解 n
│
├─ 知道 e·d 关系？
│  └─ e·d ≡ 1 mod φ(n) → 从 (e,d,n) 分解 n
│
└─ 以上都不是？
   ├─ 在 factordb 中查询已知分解
   ├─ 对中等大小的 n 尝试 Pollard rho
   ├─ 寻找实现缺陷（密钥生成的弱 PRNG）
   └─ 若有物理访问条件，考虑侧信道
```## 9. 工具

| 工具 | 用途 | 用法 |
|---|---|---|
| **RsaCtfTool** | 自动化 RSA 攻击套件 | `python3 RsaCtfTool.py --publickey pub.pem --uncipherfile flag.enc` |
| **SageMath** | 数学计算 | Coppersmith、格攻击、多项式运算 |
| **factordb.com** | 在线因子数据库 | 检查 n 是否已被分解 |
| **yafu** | 快速分解（SIQS/GNFS） | `yafu "factor(n)"` |
| **msieve** | GNFS 分解 | 大 n 分解 |
| **gmpy2** | 快速 Python 整数库 | `iroot`、`invert`、`gcd` |
| **pycryptodome** | RSA 原语 | 从因子构造密钥 |

### RsaCtfTool 常用命令

```bash
# 从公钥
python3 RsaCtfTool.py --publickey pub.pem -n --private

# 从参数
python3 RsaCtfTool.py -n $N -e $E --uncipher $C

# 尝试所有攻击
python3 RsaCtfTool.py --publickey pub.pem --uncipherfile flag.enc --attack all
```

### 分解后解密

```python
from Crypto.PublicKey import RSA
from gmpy2 import invert

p, q = ...  # 已分解
n = p * q
e = 65537
phi = (p - 1) * (q - 1)
d = int(invert(e, phi))

c = ...  # 以整数表示的密文
m = pow(c, d, n)
plaintext = m.to_bytes((m.bit_length() + 7) // 8, "big")
print(plaintext)
```
