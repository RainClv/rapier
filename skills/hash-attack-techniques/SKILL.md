---
name: hash-attack-techniques
description: >-
  哈希攻击——CTF 与授权测试中利用长度扩展、MD5/SHA1 碰撞、HMAC 时序泄漏、生日攻击或哈希工作量证明时用。
category: crypto
layer: technique
tags: [technique, crypto, hash]
---

# 技能：哈希攻击技术 —— 专家密码分析剧本

> **AI 加载指令**：CTF/安全评估的专家级哈希攻击——长度扩展、MD5/SHA1 碰撞、中间相遇、HMAC 时序侧信道、生日攻击、工作量证明。常误将长度扩展用于 HMAC/SHA-3，或混淆同前缀与选择前缀碰撞。

## 0. 相关路由
- [rsa-attack-techniques](../rsa-attack-techniques/SKILL.md)：哈希弱点影响 RSA 签名方案时
- [symmetric-cipher-attacks](../symmetric-cipher-attacks/SKILL.md)：哈希用于密钥派生时
- [classical-cipher-analysis](../classical-cipher-analysis/SKILL.md)：分析古典密码中的类哈希构造时

| 场景 | 攻击 | 工具 |
|---|---|---|
| `H(secret \|\| msg)` 已知，扩展消息 | 长度扩展 | HashPump, hash_extender |
| 需要两个具有相同 MD5 的文件 | 同前缀碰撞 | fastcoll |
| 需要匹配特定的 MD5 前缀 | 选择前缀碰撞 | hashclash |
| 逐字节比较 HMAC | 时序攻击 | 自定义脚本 |
| 寻找任意碰撞 | 生日攻击 | O(2^(n/2)) |
| 工作量证明：寻找带前导零的哈希 | 暴力破解 | hashcat, Python |

## 1. 长度扩展攻击
易受攻击：MD5/SHA-1/SHA-256/SHA-512（Merkle-Damgard）；不易：SHA-3/Keccak（Sponge）、HMAC-*（双重哈希）、SHA-256 截断（缺内部状态位）、BLAKE2（不同构造）。

机制：已知 MAC=H(secret||msg)、msg、len(secret)，可算 H(secret||msg||padding||extension) 而无需 secret——MAC 即处理完 secret||msg||padding 后的内部状态，用它初始化哈希继续哈希 extension。

```python
def md5_padding(message_len_bytes):
    bit_len = message_len_bytes * 8
    padding = b"\x80"
    padding += b"\x00" * ((55 - message_len_bytes) % 64)
    padding += bit_len.to_bytes(8, "little")  # MD5
    # padding += bit_len.to_bytes(8, 'big')  # SHA
    return padding
```

```bash
hashpump -s "known_mac_hex" -d "original_data" -k 16 -a "extension_data"
# 输出：new_mac, new_data (original + padding + extension)
hash_extender --data "original" --secret 16 --append "extension" --signature "known_mac_hex" --format md5
```

```python
import struct
def md5_extend(original_mac, original_data_len, secret_len, extension):
    h = struct.unpack("<4I", bytes.fromhex(original_mac))
    total_original = secret_len + original_data_len
    padding = md5_padding(total_original)
    forged_len = total_original + len(padding) + len(extension)
    import hlextend
    sha = hlextend.new("md5")
    new_hash = sha.extend(extension, original_data, secret_len, original_mac)
    new_data = sha.payload
    return new_hash, new_data
```

## 2. MD5 碰撞攻击
同前缀（fastcoll）：两消息同前缀、内容不同、MD5 相同。
```bash
fastcoll -p prefix_file -o collision1.bin collision2.bin
# MD5(collision1.bin) == MD5(collision2.bin)；两文件相差 128 字节（两个 MD5 块）
```
选择前缀（hashclash）：不同但选定的前缀，附加后缀后碰撞。
```bash
./hashclash prefix1.bin prefix2.bin
# MD5(prefix1 || suffix1) == MD5(prefix2 || suffix2)
```
UniColl：单块内仅差一字节但哈希相同——伪造两个相同 MD5 的 PDF/PE（一良性一恶意）。
| 应用 | 技术 | 影响 |
|---|---|---|
| 证书伪造 | 选择前缀 | 流氓 CA 证书（2008 年已证实） |
| 二进制替换 | 同前缀 + 条件 | 两个可执行文件，相同 MD5，不同行为 |
| PDF 碰撞 | UniColl | 两个显示不同内容的 PDF |
| Git 提交碰撞 | 选择前缀（SHA1 用 SHAttered） | 两个具有相同哈希的提交 |
| CTF：绕过 MD5 检查 | fastcoll | 两个不同输入被当作相同接受 |

```php
// PHP: md5($_GET['a']) == md5($_GET['b']) && $_GET['a'] != $_GET['b']
?a[]=1&b[]=2  // 数组技巧：md5(array) 返回 NULL，NULL == NULL
?a=<collision1_urlencoded>&b=<collision2_urlencoded>  // 真实碰撞(fastcoll)
// 0e 魔法哈希（宽松 ==）：md5("240610708")="0e462097431906509019562988736854"
// md5("QNKCDZO")="0e830400451993494058024219903391"；"0e..."=="0e..." 为 TRUE（浮点都为 0）
```

## 3. SHA-1 碰撞
- SHAttered(2017)：首个实用碰撞，两个同 SHA-1 的 PDF；约 2^63 次计算，GPU 集群约 11 万美元（2017）；shattered.io 提供碰撞 PDF。
- 选择前缀碰撞(2020)：约 2^63.4 次；可用于攻击 PGP/GnuPG 密钥服务器；抗碰撞性已攻破。
- 不应再用于：数字签名、证书指纹、Git 提交完整性（迁移 SHA-256）、基于哈希的去重。
- 仍可用：HMAC-SHA1（不需抗碰撞）、HKDF-SHA1（PRF 足够）、非对抗性校验和。

## 4. 生日攻击
n 位哈希约 2^(n/2) 次出现碰撞；截断为 k 位约需 2^(k/2)。MD5 128→2^64；SHA-1 160→2^80；SHA-256 256→2^128。

```python
import hashlib, os
def birthday_attack(hash_func, output_bits, max_attempts=2**28):
    mask = (1 << output_bits) - 1
    seen = {}
    for _ in range(max_attempts):
        msg = os.urandom(16)
        h = int(hash_func(msg).hexdigest(), 16) & mask
        if h in seen and seen[h] != msg:
            return seen[h], msg
        seen[h] = msg
    return None
result = birthday_attack(hashlib.sha256, 32)  # SHA-256 前 32 位碰撞
```

## 5. HMAC 时序攻击
易受攻击：`def verify_hmac(received, expected): return received == expected`——Python == 从左到右、首个字节不同处短路，泄露时序。
```python
import requests, time
def hmac_timing_attack(url, data, hmac_len=32):
    known = ""
    for pos in range(hmac_len * 2):
        best_char, best_time = "", 0
        for c in "0123456789abcdef":
            candidate = known + c + "0" * (hmac_len * 2 - len(known) - 1)
            times = []
            for _ in range(50):
                start = time.perf_counter_ns()
                requests.get(url, params={**data, "mac": candidate})
                times.append(time.perf_counter_ns() - start)
            avg_time = sorted(times)[len(times) // 2]
            if avg_time > best_time:
                best_time, best_char = avg_time, c
        known += best_char
        print(f"位置 {pos}: {known}")
    return known
```
防御：`import hmac; hmac.compare_digest(received, expected)`（常量时间）。

## 6. 中间相遇（哈希）
H = f(g(x₁), h(x₂))；预计算 table[g(x₁)]=x₁，搜索 h(x₂) 命中表→找到 (x₁,x₂)；时间/空间 O(2^(n/2)) 而非 O(2^n)。

## 7. 哈希工作量证明
```python
import hashlib
def solve_pow_prefix(prefix, zero_bits):
    target = "0" * (zero_bits // 4)
    i = 0
    while True:
        candidate = prefix + str(i)
        h = hashlib.sha256(candidate.encode()).hexdigest()
        if h.startswith(target):
            return str(i)
        i += 1
def solve_pow_suffix(suffix_hex, hash_func=hashlib.sha256):
    i = 0
    while True:
        h = hash_func(str(i).encode()).hexdigest()
        if h.endswith(suffix_hex):
            return str(i)
        i += 1
```
```bash
hashcat -a 3 -m 1400 --hex-charset \
  "0000000000000000000000000000000000000000000000000000000000000000:prefix" \
  "?a?a?a?a?a?a?a?a"
```

## 8. 彩虹表与加盐
预计算链：password→hash→reduce→password₂→…；给定哈希查链；时空权衡。无盐 H(password) 相同密码相同哈希；有盐 H(salt||password) 每用户不同盐→每盐需单独表→不可行。
| 算法 | 加盐 | 迭代 | 内存困难 | 推荐 |
|---|---|---|---|---|
| MD5 | 否 | 1 | 否 | 永不 |
| SHA-256 | 否 | 1 | 否 | 永不用作密码 |
| bcrypt | 是 | 可配置 | 否 | 是 |
| scrypt | 是 | 可配置 | 是 | 是 |
| Argon2 | 是 | 可配置 | 是 | 最佳 |
| PBKDF2 | 是 | 可配置 | 否 | 可接受 |

## 9. 判据速查
- H(secret||msg) 需扩展：MD5/SHA1/SHA256/SHA512→长度扩展（需 MAC、原始消息、secret 长度；HashPump/hash_extender）；SHA3/HMAC/BLAKE2→不起作用，另寻漏洞。
- 两输入同哈希：MD5 同前缀→fastcoll(秒)、不同前缀→hashclash(小时)、CTF PHP 宽松比较→0e 魔法哈希；SHA-1→SHAttered(成本高，用预计算)；SHA-256+→无实用碰撞，找逻辑缺陷。
- 伪造 HMAC：有时序侧信道→逐字节时序攻击；密钥短/弱→hashcat 暴破；无弱点→HMAC 安全，另寻他处。
- 哈希截断→生日攻击 2^(bits/2) 内碰撞。
- PoW→并行暴破：<28 位用 Python multiprocessing，>28 位用 hashcat/GPU；优化：预递增字符串避免重复编码。
- 密码哈希：无盐→彩虹表；已知盐→hashcat/John the Ripper；内存困难(Argon2/scrypt)→受内存限制暴破慢。

## 10. 工具
| 工具 | 用途 | 用法 |
|---|---|---|
| **HashPump** | 长度扩展攻击 | `hashpump -s MAC -d data -k secret_len -a extension` |
| **hash_extender** | 长度扩展（多算法） | `hash_extender --data D --secret L --append E --sig MAC` |
| **fastcoll** | MD5 同前缀碰撞 | `fastcoll -p prefix -o out1 out2` |
| **hashclash** | MD5 选择前缀碰撞 | `hashclash prefix1 prefix2` |
| **hashcat** | 密码/哈希破解(GPU) | `hashcat -m MODE -a ATTACK hash wordlist` |
| **John the Ripper** | 密码破解(CPU/GPU) | `john --wordlist=rockyou.txt hashes.txt` |
| **CyberChef** | 快速哈希计算与编码 | 基于 Web |
