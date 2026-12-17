# 分组密码攻击 — 详细脚本与逐步推演

> **加载判据**：当你需要完整的攻击实现、逐步推演，以及分组密码利用的边界情况处理时，加载本文。
## 1. 填充预言机 — 完整推演

### 1.1 PKCS#7 填充回顾

```
分组大小：16 字节
数据 "HELLO"（5 字节）→ 填充到 16 字节：
  48 45 4C 4C 4F 0B 0B 0B 0B 0B 0B 0B 0B 0B 0B 0B
  
合法填充示例（由最后一个字节决定）：
  ...01           → 1 字节填充
  ...02 02        → 2 字节填充
  ...03 03 03     → 3 字节填充
  ...10 10 10 ... → 16 字节（整块填充）

非法：
  ...03 03 04     → 最后一字节说 4，但倒数第 3 字节 ≠ 04
  ...00           → 0x00 永远不是合法的 PKCS#7
```

### 1.2 攻击内部机制 — 逐字节解密

```
目标：解出 P[15]（目标分组的最后一个字节）

CBC 解密内部机制：
  I[15] = AES_DEC(C_target)[15]    （中间值，未知）
  P[15] = I[15] ⊕ C_prev[15]       （明文 = 中间值 ⊕ 前一密文分组）

针对填充 0x01 的攻击（最后一个明文字节 = 0x01 时合法）：
  我们发送：C'_prev || C_target
  其中 C'_prev[15] = 猜测值

  服务端计算：P'[15] = I[15] ⊕ 猜测值
  若 P'[15] == 0x01，则填充合法！
  
  因此：I[15] = 猜测值 ⊕ 0x01
  且：P[15] = I[15] ⊕ 原始_C_prev[15]

接下来：解 P[14]（需要填充为 0x02 0x02）：
  设置 C'_prev[15] = I[15] ⊕ 0x02   （强制 P'[15] = 0x02）
  暴力枚举 C'_prev[14]，直到 P'[14] = 0x02

重复直到 16 个字节全部恢复。
```

### 1.3 处理误报

```python
def is_real_padding(oracle, modified_block, target_block, byte_pos, block_size):
    """
    破解最后一个字节时，填充 0x02 0x02 可能造成误报。
    验证方法：翻转倒数第二个字节 — 若仍然合法，说明真实填充是 0x01。
    """
    if byte_pos != block_size - 1:
        return True

    check = bytearray(modified_block)
    check[byte_pos - 1] ^= 1  # 翻转相邻字节
    return oracle(bytes(check) + target_block)
```

### 1.4 通过填充预言机加密（CBC-R）

填充预言机也能在不知道密钥的情况下加密任意明文：

```python
def padding_oracle_encrypt(plaintext, block_size, oracle):
    """使用填充预言机加密任意明文（CBC-R 技术）。"""
    # 对明文做填充
    pad_len = block_size - (len(plaintext) % block_size)
    padded = plaintext + bytes([pad_len] * pad_len)
    pt_blocks = [padded[i : i + block_size] for i in range(0, len(padded), block_size)]

    # 从随机的最后一个密文分组开始
    import os

    ct_blocks = [os.urandom(block_size)]

    # 反向推进
    for pt_block in reversed(pt_blocks):
        # 用填充预言机求出 ct_blocks[0] 对应的中间值
        intermediate = decrypt_block_intermediate(ct_blocks[0], block_size, oracle)
        # 前一密文分组 = 中间值 ⊕ 期望明文
        prev_ct = bytes(i ^ p for i, p in zip(intermediate, pt_block))
        ct_blocks.insert(0, prev_ct)

    return b"".join(ct_blocks)  # 第一个分组即 IV
```## 2. CBC 比特翻转 — 进阶场景

### 2.1 多字节翻转

```python
def cbc_multibyte_flip(ciphertext, block_size, changes):
    """
    changes：由 (绝对位置, 原字节, 新字节) 组成的列表
    所有改动必须位于同一个目标分组内。
    """
    ct = bytearray(ciphertext)

    for pos, old, new in changes:
        target_block = pos // block_size
        byte_in_block = pos % block_size
        prev_block_pos = (target_block - 1) * block_size + byte_in_block
        ct[prev_block_pos] ^= old ^ new

    return bytes(ct)

# 示例：把 ";admin=false;" 改成 ";admin=true;x"
changes = [
    (32 + 7, ord("f"), ord("t")),  # f → t
    (32 + 8, ord("a"), ord("r")),  # a → r
    (32 + 9, ord("l"), ord("u")),  # l → u
    (32 + 10, ord("s"), ord("e")),  # s → e
    (32 + 11, ord("e"), ord(";")),  # e → ;
    (32 + 12, ord(";"), ord("x")),  # ; → x（用于补齐）
]
```

### 2.2 处理被破坏的分组

前一个分组会被破坏。可选策略：
- 若被破坏的是 IV：服务端可能不校验 IV 内容
- 若被破坏的是"无关紧要"的字段：可以接受这段损坏
- 双分组技术：用填充预言机把被破坏的分组修正回来
## 3. ECB 逐字节 — 完整推演

### 逐步示例

```
服务端：encrypt(user_input || secret)
分组大小：16
机密： "FLAG{example}"

第 1 轮：确定分组大小
  发送 "A"、"AA"、"AAA"、...
  观察密文长度 — 当它跳增 16 时，分组大小即为 16

第 2 轮：确认是 ECB
  发送 "A" * 32 → 检查是否出现重复分组

第 3 轮：解第 0 个字节
  发送 "A" * 15（对齐，使 secret[0] 落在第 0 块末尾）
  
  密文第 0 块 = E("AAAAAAAAAAAAAAA" + secret[0])
  
  构造表：
    E("AAAAAAAAAAAAAAA" + chr(0))  → block_0_0
    E("AAAAAAAAAAAAAAA" + chr(1))  → block_0_1
    ...
    E("AAAAAAAAAAAAAAA" + "F")     → block_0_70  ← 匹配！
  
  secret[0] = "F"

第 4 轮：解第 1 个字节
  发送 "A" * 14
  
  密文第 0 块 = E("AAAAAAAAAAAAAA" + "F" + secret[1])
  
  用已知前缀 "AAAAAAAAAAAAAAAF" 构造表：
    E("AAAAAAAAAAAAAA" + "F" + chr(0))  → ...
    E("AAAAAAAAAAAAAA" + "F" + "L")     → 匹配！
  
  secret[1] = "L"

重复直到所有字节恢复。
```

### 3.1 处理前缀

若服务端会添加未知前缀：`encrypt(prefix || user_input || secret)`

```python
def find_prefix_length(encrypt_oracle, block_size):
    """确定未知前缀的长度。"""
    # 找出前缀结束在哪个分组
    base = encrypt_oracle(b"")
    for i in range(1, block_size + 1):
        test = encrypt_oracle(b"A" * i)
        # 找到第一个与 base 不同的分组
        for b in range(len(base) // block_size):
            base_block = base[b * block_size : (b + 1) * block_size]
            test_block = test[b * block_size : (b + 1) * block_size]
            if base_block != test_block:
                # 前缀结束于第 b 块
                # 现在确定块内的精确字节偏移
                for j in range(1, block_size + 1):
                    t1 = encrypt_oracle(b"A" * j)
                    t2 = encrypt_oracle(b"B" * j)
                    if (
                        t1[b * block_size : (b + 1) * block_size]
                        != t2[b * block_size : (b + 1) * block_size]
                    ):
                        continue
                    return b * block_size + (block_size - j)
    return 0
```## 4. LCG 状态恢复

### 4.1 已知完整输出

```python
def recover_lcg_full(outputs, modulus):
    """从完整的连续输出恢复 LCG 参数 a、b。
    LCG：x_{n+1} = a * x_n + b (mod m)
    """
    # 由三个连续输出 x0、x1、x2：
    x0, x1, x2 = outputs[0], outputs[1], outputs[2]

    # x1 = a*x0 + b (mod m)
    # x2 = a*x1 + b (mod m)
    # x2 - x1 = a*(x1 - x0) (mod m)

    a = ((x2 - x1) * pow(x1 - x0, -1, modulus)) % modulus
    b = (x1 - a * x0) % modulus
    return a, b
```

### 4.2 截断输出（基于格）

当只知道每个输出的高位时：

```python
# SageMath
def recover_lcg_truncated(known_upper_bits, modulus, a, b, unknown_bits):
    """
    从截断输出恢复完整 LCG 状态。
    在格上使用 CVP。
    """
    n = len(known_upper_bits)
    B = 2 ^ unknown_bits  # 未知部分的界

    # 构造格
    M = matrix(ZZ, n + 1, n + 1)
    for i in range(n):
        M[i, i] = modulus
    # 最后一行编码递推关系
    for i in range(n):
        M[n, i] = (a ^ i) % modulus
    M[n, n] = B

    # LLL 规约
    L = M.LLL()
    # 提取短向量 → 恢复未知比特
```## 5. MERSENNE TWISTER 状态恢复

```python
def untemper(y):
    """逆转 MT19937 的 tempering，恢复内部状态。"""
    # 撤销：y ^= y >> 18
    y ^= y >> 18

    # 撤销：y ^= (y << 15) & 0xEFC60000
    y ^= (y << 15) & 0xEFC60000

    # 撤销：y ^= (y << 7) & 0x9D2C5680（需多步）
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 14) & 0x9D2C5680
    y ^= (y << 21) & 0x9D2C5680
    y ^= (y << 28) & 0x9D2C5680

    # 撤销：y ^= y >> 11（需两步）
    y ^= y >> 11
    y ^= y >> 22

    return y & 0xFFFFFFFF

def clone_mt(outputs_624):
    """从 624 个连续输出克隆 MT19937 状态。"""
    assert len(outputs_624) == 624
    state = [untemper(o) for o in outputs_624]
    # 此时 state[] 就是内部状态数组
    # 可以预测之后的所有输出
    return state
```## 6. AES 密钥编排弱点利用

### 6.1 相关密钥攻击设置

```python
from Crypto.Cipher import AES

def related_key_test(key1, key2, plaintext):
    """演示相关密钥区分器。"""
    c1 = AES.new(key1, AES.MODE_ECB).encrypt(plaintext)
    c2 = AES.new(key2, AES.MODE_ECB).encrypt(plaintext)

    # 在 AES-256 中，具有特定 XOR 差异的相关密钥
    # 可能产生可预测的密文关系
    return c1, c2
```## 7. GCM NONCE 重用

### 7.1 认证密钥恢复

当 AES-GCM 的 nonce 在两条不同消息上重用时：

```
已知：同一组 (K, nonce) 下的 (C1, T1, AAD1) 与 (C2, T2, AAD2)

认证标签为：
  T1 = GHASH_H(AAD1, C1) ⊕ E_K(nonce||1)
  T2 = GHASH_H(AAD2, C2) ⊕ E_K(nonce||1)

因此：
  T1 ⊕ T2 = GHASH_H(AAD1, C1) ⊕ GHASH_H(AAD2, C2)

GHASH 是 GF(2^128) 上的多项式求值：
  GHASH_H(A, C) = A_n * H^(n+1) + ... + C_m * H^2 + len_block * H

T1 ⊕ T2 给出了关于 H（认证密钥）的一个多项式方程。
在 GF(2^128) 上对该多项式做因式分解即可求出 H。
一旦已知 H：即可为任意消息伪造标签。
```

```python
# SageMath
def gcm_nonce_reuse_recover_H(aad1, c1, t1, aad2, c2, t2):
    """从 nonce 重用中恢复 GHASH 认证密钥 H。"""
    F.<a> = GF(2^128, modulus=x^128 + x^7 + x^2 + x + 1)

    def bytes_to_gf(b):
        return F(Integer(int.from_bytes(b, 'big')).bits())

    # 构造 GHASH 多项式，求其差值的根
    # ...（在 GF(2^128) 中构造多项式）
    # 因式分解求出 H
```## 8. 实战提示

| 场景 | 常见错误 | 正确做法 |
|---|---|---|
| 填充预言机时序 | 未考虑网络抖动 | 使用统计阈值（每个猜测多次请求） |
| ECB 逐字节 | 存在前缀时分组对齐错误 | 先测出前缀长度，再补上补偿填充 |
| CBC 比特翻转 | 忘了 IV 相当于第 -1 个分组 | 若要改第 0 个分组的内容，需修改 IV 的字节 |
| XOR 密钥重用 | 试图一次性试完所有 crib | 从高频英文单词开始，逐步拖拽推进 |
| LFSR 恢复 | 输出比特太少 | Berlekamp-Massey 至少需要 2×LFSR 长度的比特 |
| MT 克隆 | 输出不连续 | 必须是恰好 624 个连续输出，不能有缺口 |
