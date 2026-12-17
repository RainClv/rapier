---
name: steganography-techniques
description: >-
  隐写检测与提取——图像（LSB/PNG 块/JPEG DCT/EXIF）、音频（频谱/DTMF）、文件（polyglot/ADS）、文本（零宽/同形字）中找隐藏数据时用。
category: tradecraft
layer: technique
tags: [technique, tradecraft, steganography]
---

# 技能：隐写技术 —— 专家分析剧本

> **加载判据**：隐写检测与提取专家技术。

## 1. 图像隐写

### LSB（最低有效位）

LSB 将数据嵌入像素颜色通道的最低有效位。

```bash
# zsteg —— 针对 PNG/BMP 的 LSB 分析
zsteg image.png                       # 自动检测所有 LSB 模式
zsteg image.png -a                    # 尝试所有已知方法
zsteg image.png -b 1                  # 提取位平面 1
zsteg image.png -E "b1,rgb,lsb,xy"   # 指定提取模式

# StegSolve（Java GUI）
java -jar StegSolve.jar
# 浏览颜色平面：Red 0、Green 0、Blue 0 → 寻找隐藏图像/文本
# Data Extractor：指定位平面 + 字节顺序

# stegoveritas —— 全面的自动化分析
stegoveritas image.png
# 运行：exiftool、binwalk、zsteg、foremost、颜色平面提取
```

### PNG 专属

```bash
# pngcheck —— 校验结构，查找隐藏 chunk
pngcheck -v image.png

# 隐藏 chunk：tEXt、zTXt（压缩文本）、iTXt（国际化文本）
# 自定义/私有 chunk 可能包含隐藏数据

# CRC 与尺寸技巧
# 若 CRC 与声明的尺寸不匹配 → 图像被裁剪过
# 修复：暴力破解正确的宽/高 → 露出隐藏的行/列
python3 -c "
import struct, zlib
with open('image.png','rb') as f:
    data = f.read()
# 检查偏移 29 处的 IHDR CRC
ihdr = data[12:29]
for h in range(1,2000):
    for w in range(1,2000):
        new_ihdr = struct.pack('>II',w,h) + ihdr[8:]
        if zlib.crc32(b'IHDR'+new_ihdr) & 0xffffffff == struct.unpack('>I',data[29:33])[0]:
            print(f'Width: {w}, Height: {h}')
"

# APNG（动态 PNG）—— 隐藏帧
# 使用 apngdis 提取所有帧：apngdis image.png
```

### JPEG 专属

```bash
# steghide —— 从 JPEG 嵌入/提取（修改 DCT 系数）
steghide extract -sf image.jpg                 # 提取（无口令）
steghide extract -sf image.jpg -p PASSWORD     # 使用口令提取
steghide info image.jpg                        # 检查是否嵌入数据

# stegcracker —— 暴力破解 steghide 口令
stegcracker image.jpg wordlist.txt

# jsteg —— JPEG LSB 隐写
jsteg reveal image.jpg output.txt

# JPEG 结构分析
exiftool -v3 image.jpg       # 详细元数据 + 结构
jpegdump image.jpg           # 原始 JPEG 标记分析
```

### EXIF 元数据

```bash
# exiftool —— 全面的元数据提取
exiftool image.jpg
exiftool -b -ThumbnailImage image.jpg > thumb.jpg   # 提取缩略图
exiftool -all= image.jpg                             # 去除所有元数据

# EXIF 字段中的隐藏数据（comment、artist、copyright 等）
exiftool -Comment image.jpg
exiftool -UserComment image.jpg
strings image.jpg | grep -i "flag\|key\|secret"
```

### 基于调色板（GIF）

```bash
# GIF 颜色表操纵 —— 数据藏在调色板顺序中
gifsicle -I image.gif                    # 信息
gifsicle --color-info image.gif          # 调色板详情
# 检查动画帧：convert -coalesce image.gif frame_%d.png
```## 2. 音频隐写

### 频谱图分析

```bash
# Sonic Visualiser —— 查看频谱图的最佳工具
# 图层 → 添加频谱图 → 寻找可视化图案（文字/图像）

# Audacity
# 分析 → 绘制频谱
# 选择音频 → 将视图切换为频谱图

# sox 命令行生成频谱图
sox audio.wav -n spectrogram -o spectro.png
```

### 音频 LSB

```bash
# DeepSound —— 在音频中隐藏/提取文件（Windows）
# GUI 工具：打开音频文件 → 提取隐藏文件

# WavSteg —— WAV 文件中的 LSB
python3 WavSteg.py -r -i audio.wav -o output.txt -n 1   # 提取 1 个 LSB
python3 WavSteg.py -r -i audio.wav -o output.txt -n 2   # 提取 2 个 LSB
```

### DTMF / 摩尔斯电码

```bash
# DTMF 解码器（电话音）
multimon-ng -t wav -a DTMF audio.wav

# 摩尔斯电码
# Audacity → 目视检查开/关模式
# 在线解码器或手动：.- = A、-... = B 等

# SSTV（慢扫描电视）—— 音频中的图像
qsstv                    # GUI 解码器
# 或：RX-SSTV（Windows）
```

### WAV 头操纵

```bash
# 检查 WAV 音频数据之后是否追加了数据
# WAV data chunk 大小与实际文件大小对比
python3 -c "
import wave
w = wave.open('audio.wav','rb')
print(f'Frames: {w.getnframes()}, Channels: {w.getnchannels()}, Width: {w.getsampwidth()}')
expected = w.getnframes() * w.getnchannels() * w.getsampwidth() + 44  # 44 = WAV 头
import os
actual = os.path.getsize('audio.wav')
if actual > expected:
    print(f'Extra data: {actual - expected} bytes appended')
"
```## 3. 文件隐写

### Polyglot 文件

单个文件同时是两种或多种格式的有效文件。

```bash
# 检测：用多个工具检查文件
file suspicious_file
xxd suspicious_file | head          # 检查 magic bytes
binwalk suspicious_file             # 查找嵌入文件

# 常见 polyglot：PDF+ZIP、JPEG+ZIP、JPEG+RAR、PNG+ZIP
# 尝试对图像文件执行 unzip：
unzip image.jpg -d extracted/
7z x image.jpg -oextracted/
```

### 追加 / 嵌入数据

```bash
# binwalk —— 扫描嵌入文件和数据
binwalk image.png                   # 扫描
binwalk -e image.png                # 提取嵌入文件
binwalk --dd='.*' image.png         # 提取所有内容

# foremost —— 文件雕刻
foremost -i suspicious_file -o output_dir/

# dd —— 手动提取
# 若 binwalk 显示在偏移 0x1234 处有嵌入的 ZIP：
dd if=suspicious_file bs=1 skip=$((0x1234)) of=extracted.zip
```

### NTFS 备用数据流（ADS）

```cmd
:: 列出 ADS（Windows）
dir /r file.txt
Get-Item file.txt -Stream *

:: 读取隐藏流
more < file.txt:hidden_stream
Get-Content file.txt -Stream hidden_stream

:: 创建 ADS（用于测试）
echo "hidden data" > file.txt:secret
```

### Steghide 暴力破解

```bash
# stegcracker —— 对 steghide 口令进行字典攻击
stegcracker image.jpg /usr/share/wordlists/rockyou.txt

# stegseek —— 更快的替代方案
stegseek image.jpg /usr/share/wordlists/rockyou.txt
# stegseek 比 stegcracker 快约 10000 倍
```## 4. 文本隐写

### 空白编码

```bash
# 制表符和空格编码二进制（tab=1、space=0，或相反）
# stegsnow —— 空白隐写
stegsnow -C message.txt                # 提取隐藏消息
stegsnow -C -p PASSWORD message.txt    # 使用密码提取

# 手动检测：
cat -A file.txt | head     # 显示制表符（^I）和行尾（$）
xxd file.txt | grep "09 20\|20 09"    # 查找 tab/空格模式
```

### 零宽字符

```bash
# 用于编码的 Unicode 不可见字符：
# U+200B（零宽空格）、U+200C（ZWNJ）、U+200D（ZWJ）、U+FEFF（BOM）

# 检测：
python3 -c "
text = open('message.txt','r').read()
hidden = [c for c in text if ord(c) in [0x200b, 0x200c, 0x200d, 0xfeff]]
print(f'Found {len(hidden)} zero-width characters')
binary = ''.join('0' if ord(c)==0x200b else '1' for c in hidden)
# 将二进制转换为 ASCII
"

# 在线工具：holloway.nz/steg、Unicode 隐写解码器
```

### 同形异义字替换

```bash
# 来自不同 Unicode 区块的视觉上相同的字符
# 例如：拉丁字母 'a'（U+0061）与西里尔字母 'а'（U+0430）

# 检测：
python3 -c "
text = open('message.txt','r').read()
for i, c in enumerate(text):
    if ord(c) > 127:
        print(f'Position {i}: char={c} ord={ord(c)} name={__import__(\"unicodedata\").name(c,\"?\")}')
"
```## 5. 决策树

```
怀疑有隐藏数据 —— 是什么文件类型？
│
├── 图像（PNG/BMP）？
│   ├── 检查元数据：exiftool（§1 EXIF）
│   ├── 检查结构：pngcheck、binwalk（§1 PNG）
│   ├── LSB 分析：zsteg、StegSolve（§1 LSB）
│   ├── 检查尺寸与 CRC：暴力破解高/宽（§1 PNG）
│   ├── 检查追加数据：binwalk -e（§3）
│   └── 尝试作为 polyglot：unzip/7z（§3）
│
├── 图像（JPEG）？
│   ├── 检查元数据：exiftool（§1 EXIF）
│   ├── 尝试 steghide：steghide extract（§1 JPEG）
│   │   └── 有口令保护？ → stegseek 暴力破解（§3）
│   ├── 尝试 jsteg：jsteg reveal（§1 JPEG）
│   ├── 检查追加数据：binwalk -e（§3）
│   └── 检查缩略图：exiftool -b -ThumbnailImage（§1 EXIF）
│
├── 图像（GIF）？
│   ├── 检查帧：提取所有动画帧（§1 调色板）
│   ├── 检查调色板：gifsicle --color-info（§1 调色板）
│   └── 检查追加数据：binwalk -e（§3）
│
├── 音频（WAV/MP3/FLAC）？
│   ├── 频谱图：Sonic Visualiser / Audacity（§2）
│   ├── LSB：WavSteg（§2）
│   ├── DTMF 音：multimon-ng（§2）
│   ├── 摩尔斯电码：手动或解码器（§2）
│   ├── SSTV：qsstv（§2）
│   └── 检查文件大小与预期：头分析（§2）
│
├── 文本文件？
│   ├── 检查空白：cat -A、stegsnow（§4）
│   ├── 检查零宽字符：Unicode 分析（§4）
│   ├── 检查同形异义字：非 ASCII 检测（§4）
│   └── 检查编码：多次 base64 解码
│
├── 任意文件类型？
│   ├── strings：strings -n 8 file | grep -i "flag\|key\|pass"
│   ├── binwalk：binwalk -e file（嵌入文件）（§3）
│   ├── file：file suspicious_file（真实类型）
│   ├── xxd：检查 magic bytes，对比头部
│   └── NTFS？ → 检查 ADS：dir /r（§3）
│
└── 需要密码/口令？
    ├── steghide → stegseek / stegcracker（§3）
    ├── 检查挑战描述中的提示
    └── 尝试常见密码：password、文件名、挑战名
```
