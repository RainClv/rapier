---
name: symmetric-cipher-attacks
description: >-
  对称加密攻击——利用分组密码模式弱点（CBC padding oracle 等）时用。
category: crypto
layer: technique
tags: [technique, crypto, symmetric, cipher]
---

# 技能：对称密码攻击 —— 专家密码分析剧本

> **AI 加载指令**：CTF/授权测试攻击对称加密——CBC padding oracle、比特翻转、ECB 检测利用、流密码密钥复用、LFSR/LCG 恢复、RC4 偏差、中间相遇。

## 0. 相关路由
- [rsa-attack-techniques](../rsa-attack-techniques/SKILL.md)：对称密钥受 RSA 保护时
- [hash-attack-techniques](../hash-attack-techniques/SKILL.md)：涉及 HMAC/哈希认证时
- [lattice-crypto-attacks](../lattice-crypto-attacks/SKILL.md)：格方法恢复 LCG/LFSR 状态
- [BLOCK_CIPHER_ATTACKS.md](./BLOCK_CIPHER_ATTACKS.md)：完整 Python 脚本、逐字节 ECB 演练、PadBuster/自定义 padding oracle

| 可观察行为 | 可能的弱点 | 攻击 |
|---|---|---|
| 相同明文→相同密文（按块对齐） | ECB 模式 | 剪切粘贴 / 逐字节 |
| 填充错误可区分 | CBC padding oracle | 无密钥解密 |
| 可修改密文并影响下一个块 | CBC 模式，无完整性校验 | 比特翻转 |
| 密钥在 XOR/流密码中被复用 | 一次性密码本复用（two-time pad） | 将两段密文异或 |
| PRNG 输出可预测 | LCG 或 LFSR | 状态恢复 |
| 使用了双重加密 | 类 2DES | 中间相遇 |

## 1. padding oracle 攻击（CBC 模式）
PKCS#7 填充有效性泄漏→操纵前一密文块解密任意块：`P_i=D_K(C_i)⊕C_{i-1}`。逐字节 b=15→0、padding=16-b、guess 0x00..0xFF 构造 C'_{i-1}（b前原始、b=guess、b后设正确填充），发 (C'_{i-1}||C_i)；有效填充→intermediate[b]=guess⊕padding、plaintext[b]=intermediate[b]⊕C_{i-1}[b]。
```python
def padding_oracle_attack(ciphertext, block_size, oracle):
    blocks = [ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)]
    plaintext = b""
    for block_idx in range(1, len(blocks)):
        prev_block = bytearray(blocks[block_idx - 1])
        curr_block = blocks[block_idx]
        intermediate = [0] * block_size
        decrypted = [0] * block_size
        for byte_pos in range(block_size - 1, -1, -1):
            padding_val = block_size - byte_pos
            for guess in range(256):
                modified = bytearray(block_size)
                modified[byte_pos] = guess
                for j in range(byte_pos + 1, block_size):
                    modified[j] = intermediate[j] ^ padding_val
                test_ct = bytes(modified) + curr_block
                if oracle(test_ct):
                    if byte_pos == block_size - 1:
                        check = bytearray(modified)
                        check[byte_pos - 1] ^= 1
                        if not oracle(bytes(check) + curr_block):
                            continue
                    intermediate[byte_pos] = guess ^ padding_val
                    decrypted[byte_pos] = intermediate[byte_pos] ^ prev_block[byte_pos]
                    break
        plaintext += bytes(decrypted)
    return plaintext
```
```bash
padbuster http://target/decrypt?ct= CIPHERTEXT_HEX 16 -encoding 0
padbuster http://target/decrypt?ct= CIPHERTEXT_HEX 16 -encoding 0 -plaintext "admin=true"
```

## 2. CBC 比特翻转
翻转 C_{i-1}[j] →翻转 P_i[j] 同比特（破坏 P_{i-1}）：`P'_i[j]=P_i[j]⊕(C_{i-1}[j]⊕C'_{i-1}[j])`。
```python
def cbc_bitflip(ciphertext, block_size, target_byte_pos, old_value, new_value):
    ct = bytearray(ciphertext)
    block_num = target_byte_pos // block_size
    byte_in_block = target_byte_pos % block_size
    modify_pos = (block_num - 1) * block_size + byte_in_block
    ct[modify_pos] ^= old_value ^ new_value
    return bytes(ct)
modified_ct = cbc_bitflip(ciphertext, 16, 22, ord("0"), ord("1"))  # "admin=0"→"admin=1"，位置22
```

## 3. ECB 模式攻击
检测：相同明文块→相同密文块。
```python
def detect_ecb(ciphertext, block_size=16):
    blocks = [ciphertext[i : i + block_size] for i in range(0, len(ciphertext), block_size)]
    return len(blocks) != len(set(blocks))
test_input = b"A" * 48  # 响应重复块→ECB
```
剪切粘贴：重排密文块。
```
块0="email=foo@bar.c" 块1="om&role=user&uid" 块2="=10\x0d\x0d\x0d..."
① email="foo@bar.coadmin\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b" → 块1="admin\x0b..."（保存）
② email="foo@bar.co" → 块2="=user&uid=10..."（替换它）
③ 用保存的 "admin\x0b..." 块替换最后一个块
```
逐字节 ECB 解密：
```python
def ecb_byte_at_a_time(encrypt_oracle, block_size=16):
    secret = b""
    secret_len = len(encrypt_oracle(b""))
    for i in range(secret_len):
        block_num = i // block_size
        pad_len = block_size - 1 - (i % block_size)
        padding = b"A" * pad_len
        target_ct = encrypt_oracle(padding)
        target_block = target_ct[block_num * block_size : (block_num + 1) * block_size]
        for byte_val in range(256):
            test_input = padding + secret + bytes([byte_val])
            test_ct = encrypt_oracle(test_input)
            test_block = test_ct[block_num * block_size : (block_num + 1) * block_size]
            if test_block == target_block:
                secret += bytes([byte_val])
                break
    return secret
```

## 4. 流密码攻击
一次性密码本复用（c1⊕c2=m1⊕m2）：
```python
def two_time_pad(c1, c2, known_crib=None):
    xored = bytes(a ^ b for a, b in zip(c1, c2))
    if known_crib:
        results = []
        for offset in range(len(xored) - len(known_crib) + 1):
            candidate = bytes(xored[offset + i] ^ known_crib[i] for i in range(len(known_crib)))
            if all(0x20 <= b <= 0x7E for b in candidate):
                results.append((offset, candidate))
        return results
    return xored
```
单字节 XOR 频率分析：
```python
def single_byte_xor_crack(ciphertext):
    english_freq = {"e":12.7,"t":9.1,"a":8.2,"o":7.5,"i":7.0,"n":6.7,"s":6.3,"h":6.1,"r":6.0,"d":4.3}
    best_score, best_key, best_plaintext = 0, 0, b""
    for key in range(256):
        plaintext = bytes(b ^ key for b in ciphertext)
        score = sum(english_freq.get(chr(b).lower(), 0) for b in plaintext if 0x20 <= b <= 0x7E)
        if score > best_score:
            best_score, best_key, best_plaintext = score, key, plaintext
    return best_key, best_plaintext
```
重复密钥 XOR（汉明距离定长度）：
```python
def repeating_xor_crack(ciphertext, max_keylen=40):
    def hamming(a, b):
        return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
    scores = []
    for kl in range(2, max_keylen + 1):
        blocks = [ciphertext[i : i + kl] for i in range(0, len(ciphertext) - kl, kl)]
        if len(blocks) < 4:
            continue
        dist = sum(hamming(blocks[i], blocks[i + 1]) for i in range(min(3, len(blocks) - 1)))
        normalized = dist / (min(3, len(blocks) - 1) * kl)
        scores.append((normalized, kl))
    best_keylen = sorted(scores)[0][1]
    key = b""
    for i in range(best_keylen):
        column = bytes(ciphertext[j] for j in range(i, len(ciphertext), best_keylen))
        k, _ = single_byte_xor_crack(column)
        key += bytes([k])
    return key
```
LFSR 恢复（Berlekamp-Massey, GF(2)）：
```python
def berlekamp_massey_gf2(output_bits):
    n = len(output_bits)
    C = [0] * (n + 1)
    B = [0] * (n + 1)
    C[0] = B[0] = 1
    L = 0
    m = 1
    b = 1
    for N in range(n):
        d = output_bits[N]
        for i in range(1, L + 1):
            d ^= C[i] & output_bits[N - i]
        if d == 0:
            m += 1
        elif 2 * L <= N:
            T = C[:]
            for i in range(m, n + 1):
                C[i] ^= B[i - m]
            L = N + 1 - L
            B = T
            b = d
            m = 1
        else:
            for i in range(m, n + 1):
                C[i] ^= B[i - m]
            m += 1
    return C[: L + 1], L
```
RC4 偏差：
| 偏差 | 描述 | 利用 |
|---|---|---|
| 初始字节偏差 | P(K[0]=0)≈2/256（两倍） | 前几个字节统计明文恢复 |
| Fluhrer-Mantin-Shamir | 带 IV 的弱密钥调度 | WEP 攻击（历史） |
| NOMORE 攻击 | 密钥流中的长期偏差 | TLS/RC4 明文恢复（2^24-2^26 密文） |
| 不变性弱点 | 贯穿整个流的密钥相关偏差 | 大量加密的统计攻击 |

## 5. 中间相遇
C=E_K2(E_K1(P))：暴力 2^(2n)，MITM 2^(n+1)+存 2^n。K1 加密 P 存表，K2 解密 C 查表→(K1,K2)。
```python
from itertools import product
def meet_in_the_middle(encrypt, decrypt, plaintext, ciphertext, keyspace_bits):
    enc_table = {}
    for k1 in range(2**keyspace_bits):
        intermediate = encrypt(plaintext, k1)
        enc_table[intermediate] = k1
    for k2 in range(2**keyspace_bits):
        intermediate = decrypt(ciphertext, k2)
        if intermediate in enc_table:
            k1 = enc_table[intermediate]
            return k1, k2
    return None
```

## 6. 判据速查
- 模式：重复输入→重复输出块→ECB（控前缀→逐字节、重排块→剪切粘贴、检测块边界→块对齐 oracle）；填充错误不同→padding oracle(CBC)→PadBuster/自定义；改密文→下一块明文变→CBC 比特翻转。
- 流密码/XOR：密钥复用→密文异或→crib drag；已知明密文对→恢复密钥流；单字节 XOR→频率分析暴破 256；重复密钥 XOR→汉明距离定长度→逐位置破解；LFSR→Berlekamp-Massey 恢复状态/多项式。
- PRNG：LCG→截断输出格攻击；Mersenne Twister→624 输出→完整状态恢复；自定义→分析周期和状态大小。
- 双重/三重加密→中间相遇。
- RC4：单次→初始字节偏差；同密钥多次→统计攻击；密钥前加 IV→FMS（类似 WEP）。

## 7. 工具
| 工具 | 用途 |
|---|---|
| **PadBuster** | 自动化 padding oracle 利用 |
| **xortool** | 重复密钥 XOR 分析（密钥长度检测 + 破解） |
| **CyberChef** | 快速 XOR、编码、分组密码操作 |
| **SageMath** | LFSR/LCG 分析、基于格的恢复 |
| **pycryptodome** | 用于测试的 AES/DES 实现 |
| **hashcat** | 暴力破解对称密钥（GPU 加速） |
| **自定义 Python** | 上述所有攻击均可用纯 Python 实现 |
