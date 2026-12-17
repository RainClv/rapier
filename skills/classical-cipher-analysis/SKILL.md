---
name: classical-cipher-analysis
description: >-
  古典密码分析——CTF 中遇到替换密码、Vigenere、换位、XOR 或编码文本，需频率分析、Kasiski 检验、已知明文分析时用。
category: crypto
layer: technique
tags: [technique, crypto, classical, cipher, analysis]
---

# 技能：古典密码分析 —— 专家密码分析剧本

> **AI 加载指令**：面向 CTF 的专家级古典密码识别与破解：频率分析、IC、Kasiski、单表替换、Caesar/ROT、Vigenere、Enigma、仿射、Hill、置换、Bacon/Polybius/Playfair、XOR。基础模型常跳过识别步骤，或未能识别分析前需先解码的编码（base64/hex）密文。

## 0. 相关路由

- [symmetric-cipher-attacks](../symmetric-cipher-attacks/SKILL.md) 处理现代对称密码（AES/DES）时使用
- [hash-attack-techniques](../hash-attack-techniques/SKILL.md) 涉及基于哈希的构造时使用
- [lattice-crypto-attacks](../lattice-crypto-attacks/SKILL.md) 遇到基于背包问题的密码时使用

快速识别：全大写频率不均→单表替换/频率分析；全大写频率平坦→Vigenere/IC+Kasiski；仅 A-Z 均匀移位→Caesar/暴力 25；Base64 字符集（A-Za-z0-9+/=）→先解码；Hex（0-9a-f）→先解码；二进制（01）→转 ASCII；点和划线→摩尔斯；大写/正常模式→Bacon/映射 A/B；两位数字对（11-55）→Polybius/查表；字母正确顺序错误→置换/变位词；不可打印字节→XOR/单字节或重复密钥分析。

## 1. 密码识别方法

字符集分析：
```python
def analyze_charset(ciphertext):
    chars = set(ciphertext.strip())
    if chars <= set("01 \n"):
        return "Binary encoding"
    if chars <= set(".-/ \n"):
        return "Morse code"
    if chars <= set("0123456789abcdef \n"):
        return "Hex encoding"
    if chars <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n"):
        if "=" in ciphertext or len(ciphertext) % 4 == 0:
            return "Base64 encoding"
    if chars <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ \n"):
        return "Uppercase only — classical cipher"
    if all(c in "12345" for c in ciphertext.replace(" ", "").replace("\n", "")):
        return "Polybius square (digits 1-5)"
    return "Mixed charset — needs further analysis"
```

频率分析：
```python
from collections import Counter

def frequency_analysis(text):
    text = text.upper()
    letters = [c for c in text if c.isalpha()]
    total = len(letters)
    freq = Counter(letters)
    print("Letter frequencies:")
    for letter, count in freq.most_common():
        pct = count / total * 100
        bar = "#" * int(pct)
        print(f"  {letter}: {pct:5.1f}% {bar}")
    return freq
```
英文字母频率（用于对比）：`E T A O I N S H R D L C U M W F G Y P B V K J X Q Z` = `12.7 9.1 8.2 7.5 7.0 6.7 6.3 6.1 6.0 4.3 4.0 2.8 ...`

重合指数（IC）：
```python
def index_of_coincidence(text):
    text = [c for c in text.upper() if c.isalpha()]
    N = len(text)
    freq = Counter(text)
    ic = sum(f * (f - 1) for f in freq.values()) / (N * (N - 1))
    return ic
```
判据：`IC ≈ 0.065`/`> 0.060` → 英文/单表（Caesar、简单替换、Playfair）；`IC ≈ 0.045-0.055` → 短密钥多表（Vigenere < 10）；`IC ≈ 0.038-0.042`/`≈ 0.038` → 长密钥多表或随机文本。

Kasiski 检验（多表密码）：
```python
from math import gcd

def kasiski(ciphertext, min_len=3):
    text = "".join(c for c in ciphertext.upper() if c.isalpha())
    distances = []
    for length in range(min_len, min(20, len(text) // 3)):
        for i in range(len(text) - length):
            seq = text[i : i + length]
            j = text.find(seq, i + 1)
            while j != -1:
                distances.append(j - i)
                j = text.find(seq, j + 1)
    if not distances:
        return None
    common_gcds = Counter()
    for d in distances:
        for factor in range(2, min(d + 1, 30)):
            if d % factor == 0:
                common_gcds[factor] += 1
    print("Likely key lengths (by frequency):")
    for length, count in common_gcds.most_common(5):
        print(f"  Key length {length}: {count} occurrences")
    return common_gcds.most_common(1)[0][0]
```

## 2. 单表替换密码

频率分析攻击：
```python
def solve_substitution(ciphertext, interactive=False):
    freq = frequency_analysis(ciphertext)
    eng_order = "ETAOINSRHLDCUMWFGYPBVKJXQZ"
    cipher_order = "".join(c for c, _ in freq.most_common())
    mapping = {}
    for i, c in enumerate(cipher_order):
        if i < len(eng_order):
            mapping[c] = eng_order[i]
    result = ""
    for c in ciphertext.upper():
        result += mapping.get(c, c)
    return result, mapping
```
自动求解器：quipqiup.com、dcode.fr/monoalphabetic-substitution。

已知明文（Crib Dragging，如已知 `flag{` 前缀）：
```python
def crib_drag_substitution(ciphertext, known_plain, known_cipher):
    mapping = {}
    for p, c in zip(known_plain.upper(), known_cipher.upper()):
        mapping[c] = p
    result = ""
    for c in ciphertext.upper():
        result += mapping.get(c, "?")
    return result, mapping
```

## 3. Caesar / ROT 密码

暴力破解（全部 25 种移位，按英文字母频率打分）：
```python
def caesar_bruteforce(ciphertext):
    results = []
    for shift in range(26):
        decrypted = ""
        for c in ciphertext:
            if c.isalpha():
                base = ord("A") if c.isupper() else ord("a")
                decrypted += chr((ord(c) - base - shift) % 26 + base)
            else:
                decrypted += c
        score = chi_squared_score(decrypted)
        results.append((shift, score, decrypted))
    results.sort(key=lambda x: x[1])
    return results[0]

def chi_squared_score(text):
    expected = {"E":12.7,"T":9.1,"A":8.2,"O":7.5,"I":7.0,"N":6.7,"S":6.3,"H":6.1,"R":6.0,"D":4.3,"L":4.0,"C":2.8,"U":2.8,"M":2.4,"W":2.4,"F":2.2,"G":2.0,"Y":2.0,"P":1.9,"B":1.5,"V":1.0,"K":0.8,"J":0.2,"X":0.2,"Q":0.1,"Z":0.1}
    text = text.upper()
    letters = [c for c in text if c.isalpha()]
    total = len(letters)
    if total == 0:
        return float("inf")
    freq = Counter(letters)
    score = sum(
        (freq.get(c, 0) / total * 100 - expected.get(c, 0)) ** 2 / max(expected.get(c, 0.1), 0.1)
        for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )
    return score
```
分数越低越接近英文。

ROT13/ROT47：
```python
import codecs
rot13 = codecs.decode(ciphertext, "rot_13")

def rot47(text):
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text)
```

## 4. Vigenere 密码

工作流：确认多表（IC ≈ 0.04-0.05）→ Kasiski/每周期 IC 定长 → 每位置按 Caesar 求解 → 组装密钥解密。

基于 IC 的密钥长度检测：
```python
def find_vigenere_key_length(ciphertext, max_key=20):
    text = [c for c in ciphertext.upper() if c.isalpha()]
    results = []
    for kl in range(1, max_key + 1):
        columns = [[] for _ in range(kl)]
        for i, c in enumerate(text):
            columns[i % kl].append(c)
        avg_ic = sum(index_of_coincidence("".join(col)) for col in columns) / kl
        results.append((kl, avg_ic))
        print(f"  Key length {kl:2d}: IC = {avg_ic:.4f}")
    best = max(results, key=lambda x: x[1])
    return best[0]
```
判据：IC 最接近 0.065 的密钥长度。

逐位置频率攻击：
```python
def crack_vigenere(ciphertext, key_length):
    text = [c for c in ciphertext.upper() if c.isalpha()]
    key = ""
    for pos in range(key_length):
        column = "".join(text[i] for i in range(pos, len(text), key_length))
        shift, score, _ = caesar_bruteforce(column)
        key += chr(shift + ord("A"))
    plaintext = ""
    ki = 0
    for c in ciphertext:
        if c.isalpha():
            shift = ord(key[ki % key_length]) - ord("A")
            base = ord("A") if c.isupper() else ord("a")
            plaintext += chr((ord(c) - base - shift) % 26 + base)
            ki += 1
        else:
            plaintext += c
    return key, plaintext
```

## 5. 仿射密码

`E(x) = (a·x + b) mod 26`，gcd(a, 26) = 1。有效 a：1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25（12 个）。

暴力破解（12 × 26 = 312 种组合）：
```python
def crack_affine(ciphertext):
    valid_a = [a for a in range(1, 26) if gcd(a, 26) == 1]
    for a in valid_a:
        a_inv = pow(a, -1, 26)
        for b in range(26):
            plaintext = ""
            for c in ciphertext.upper():
                if c.isalpha():
                    y = ord(c) - ord("A")
                    x = (a_inv * (y - b)) % 26
                    plaintext += chr(x + ord("A"))
                else:
                    plaintext += c
            score = chi_squared_score(plaintext)
            if score < 50:
                print(f"a={a}, b={b}: {plaintext[:50]}...")
```

已知明文：
```python
def affine_from_known(plain1, cipher1, plain2, cipher2):
    p1, c1 = ord(plain1) - ord("A"), ord(cipher1) - ord("A")
    p2, c2 = ord(plain2) - ord("A"), ord(cipher2) - ord("A")
    diff_p = (p1 - p2) % 26
    diff_c = (c1 - c2) % 26
    if gcd(diff_p, 26) != 1:
        return None
    a = (diff_c * pow(diff_p, -1, 26)) % 26
    b = (c1 - a * p1) % 26
    return a, b
```

## 6. Hill 密码

`C = K · P mod 26`，K 是 n×n 密钥矩阵，至少需要 n 组 n-gram。已知明文攻击：
```python
import numpy as np

def crack_hill(known_plain, known_cipher, n=2):
    P = [ord(c) - ord("A") for c in known_plain.upper()]
    C = [ord(c) - ord("A") for c in known_cipher.upper()]
    P_matrix = np.array(P[: n * n]).reshape(n, n).T
    C_matrix = np.array(C[: n * n]).reshape(n, n).T
    from sympy import Matrix
    P_mat = Matrix(P_matrix.tolist())
    C_mat = Matrix(C_matrix.tolist())
    P_inv = P_mat.inv_mod(26)
    K = (C_mat * P_inv) % 26
    return K
```

## 7. 置换密码

栅栏密码：
```python
def rail_fence_decrypt(ciphertext, rails):
    n = len(ciphertext)
    pattern = []
    for i in range(n):
        row = 0
        cycle = 2 * (rails - 1)
        pos = i % cycle
        row = pos if pos < rails else cycle - pos
        pattern.append((row, i))
    pattern.sort()
    result = [""] * n
    ci = 0
    for _, orig_pos in pattern:
        result[orig_pos] = ciphertext[ci]
        ci += 1
    return "".join(result)

for rails in range(2, 20):
    print(f"Rails {rails}: {rail_fence_decrypt(ct, rails)[:50]}")
```

列置换：
```python
def columnar_decrypt(ciphertext, key):
    n_cols = len(key)
    n_rows = -(-len(ciphertext) // n_cols)
    order = sorted(range(n_cols), key=lambda i: key[i])
    full_cols = len(ciphertext) % n_cols
    if full_cols == 0:
        full_cols = n_cols
    columns = [""] * n_cols
    pos = 0
    for col_idx in order:
        col_len = n_rows if col_idx < full_cols else n_rows - 1
        columns[col_idx] = ciphertext[pos : pos + col_len]
        pos += col_len
    plaintext = ""
    for row in range(n_rows):
        for col in range(n_cols):
            if row < len(columns[col]):
                plaintext += columns[col][row]
    return plaintext
```

## 8. XOR 密码

单字节 XOR 完整实现见 [symmetric-cipher-attacks](../symmetric-cipher-attacks/SKILL.md) 第 4.2 节。

多字节 XOR（xortool）：
```bash
xortool ciphertext.bin -l 5
xortool ciphertext.bin -b
xortool ciphertext.bin -c 20
```

已知明文 XOR：
```python
def xor_known_plaintext(ciphertext, known_plain, offset=0):
    key_fragment = bytes(c ^ p for c, p in zip(ciphertext[offset:], known_plain))
    print(f"Key fragment: {key_fragment}")
    return key_fragment
```

## 9. 特殊密码

Bacon 密码（A=正常，B=粗体/斜体）：
```python
BACON = {"AAAAA":"A","AAAAB":"B","AAABA":"C","AAABB":"D","AABAA":"E","AABAB":"F","AABBA":"G","AABBB":"H","ABAAA":"I","ABAAB":"J","ABABA":"K","ABABB":"L","ABBAA":"M","ABBAB":"N","ABBBA":"O","ABBBB":"P","BAAAA":"Q","BAAAB":"R","BAABA":"S","BAABB":"T","BABAA":"U","BABAB":"V","BABBA":"W","BABBB":"X","BAAAA":"Y","BAAAB":"Z"}

def decode_bacon(text):
    binary = "".join("B" if c.isupper() else "A" for c in text if c.isalpha())
    result = ""
    for i in range(0, len(binary) - 4, 5):
        chunk = binary[i : i + 5]
        result += BACON.get(chunk, "?")
    return result
```

Polybius 方阵（`"HELLO" = "23 15 31 31 34"`）
```
    1 2 3 4 5
1 │ A B C D E
2 │ F G H I/J K
3 │ L M N O P
4 │ Q R S T U
5 │ V W X Y Z
```

Playfair（对双字母组加密的 5×5 方阵）：密钥 `"MONARCHY"` → 方阵 `M O N A R / C H Y B D / E F G I/J K / L P Q S T / U V W X Z`。规则：同一行 → 右移（`HE → FE → "GF"`）；同一列 → 下移；矩形 → 交换列。

## 10. 判据

编码先解码（Base64/Hex/二进制/摩尔斯）→ 字符集：A-Z 算 IC（`≈0.065` 单表：Caesar25/替换/Playfair；`≈0.04-0.05` 多表：Kasiski+逐列 Caesar；`≈0.038` 一次性本：找密钥复用）；打乱→置换（栅栏暴力轨道/列置换）；数字对 11-55→Polybius mod26；大小写模式→Bacon；不可打印→XOR（256/xortool/汉明距离/已知明文）。攻击：替换→quipqiup.com；Caesar→dcode.fr；仿射→312；Hill→已知明文矩阵；XOR→xortool/crib dragging。

## 11. 工具

| 工具 | 用途 | URL/用法 |
|---|---|---|
| **CyberChef** | 通用编码/密码瑞士军刀 | gchq.github.io/CyberChef |
| **dcode.fr** | 200+ 在线密码求解器 | dcode.fr |
| **quipqiup** | 自动替换密码求解器 | quipqiup.com |
| **xortool** | XOR 密码分析与破解 | `pip install xortool` |
| **RsaCtfTool** | RSA + 部分古典密码支持 | GitHub |
| **Ciphey** | 自动密码检测与解密 | `pip install ciphey` |
| **hashID** | 识别哈希类型 | `pip install hashid` |
| **Python** | 自定义频率分析与脚本编写 | 上述所有攻击 |

CyberChef 常用配方：ROT13 → `ROT13`；Caesar 暴力 → `ROT13（带偏移滑块）`；Base64 解码 → `From Base64`；Hex 解码 → `From Hex`；XOR → `XOR（密钥为 hex/utf8）`；Vigenere → `Vigenère Decode`；摩尔斯 → `From Morse Code`。
