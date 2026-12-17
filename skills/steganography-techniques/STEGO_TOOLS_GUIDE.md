---
name: stego-tools-guide
description: >-
  Steganography tool installation guide, usage patterns, and command reference for image, audio, file, and text stego analysis.
---

# 隐写工具指南

> [steganography-techniques](./SKILL.md) 的补充参考。每个工具的安装与详细用法。
## 1. 通用工具

### stegoveritas

自动化隐写分析 —— 一次运行多个工具。

```bash
# 安装
pip3 install stegoveritas
stegoveritas_install_deps

# 用法 —— 完整自动化分析
stegoveritas image.png
# 运行：exiftool、binwalk、zsteg、foremost、尾部数据检查
# 提取：色彩平面、LSB 数据、内嵌文件
# 输出：results/ 目录，包含全部发现

stegoveritas image.png -meta         # 仅元数据
stegoveritas image.png -imageTransform   # 仅提取色彩平面
stegoveritas image.png -extractLSB   # 仅提取 LSB
```

### binwalk

固件 / 文件分析与提取。

```bash
# 安装
sudo apt install binwalk
# 或：pip3 install binwalk

# 扫描内嵌文件
binwalk file.png

# 提取内嵌文件
binwalk -e file.png                  # 提取已知类型
binwalk --dd='.*' file.png           # 提取全部内容
binwalk -Me file.png                 # 递归提取

# 熵分析（识别加密 / 压缩区域）
binwalk -E file.png
```

### foremost

文件雕刻工具 —— 从原始数据中恢复文件。

```bash
# 安装
sudo apt install foremost

# 雕刻文件
foremost -i suspicious_file -o output_dir/
foremost -t all -i disk_image.raw -o carved/

# 指定文件类型
foremost -t pdf,jpg,zip -i data.bin -o output/
```## 2. 图片工具

### zsteg

PNG/BMP 的 LSB 隐写检测器。

```bash
# 安装
gem install zsteg

# 自动检测所有 LSB 模式
zsteg image.png

# 详细扫描，穷举所有方法
zsteg image.png -a

# 指定提取方式
zsteg image.png -b 1                        # 第 1 位平面
zsteg image.png -E "b1,rgb,lsb,xy"          # 指定模式
zsteg image.png -E "b1,r,lsb,xy"            # 仅红色通道
zsteg image.png -E "b2,bgr,msb,yx"          # MSB，BGR 顺序

# 提取到文件
zsteg image.png -E "b1,rgb,lsb,xy" > extracted.bin
```

### StegSolve

用于可视位平面分析的 Java 图形界面。

```bash
# 安装
wget http://www.caesum.com/handbook/Stegsolve.jar

# 运行
java -jar Stegsolve.jar

# 主要功能：
# Analyse → File Format：查看文件头与结构
# Analyse → Data Extract：指定要提取的位平面
# 方向键：在色彩平面间切换（R0-R7、G0-G7、B0-B7、Alpha）
# 与第二张图做 XOR/AND/OR 对比
```

### steghide

支持加密的 JPEG/WAV/BMP/AU 隐写。

```bash
# 安装
sudo apt install steghide

# 检查是否嵌入了数据
steghide info image.jpg

# 提取（无口令）
steghide extract -sf image.jpg

# 带口令提取
steghide extract -sf image.jpg -p "password"

# 嵌入数据（用于测试）
steghide embed -cf cover.jpg -ef secret.txt -p "password"
```

### stegseek

高速 steghide 口令破解器（比 stegcracker 快约 10000 倍）。

```bash
# 安装
wget https://github.com/RickdeJager/stegseek/releases/latest/download/stegseek_amd64.deb
sudo dpkg -i stegseek_amd64.deb

# 破解口令
stegseek image.jpg /usr/share/wordlists/rockyou.txt

# 种子破解（不用字典）
stegseek --seed image.jpg
```

### jsteg

JPEG LSB 隐写。

```bash
# 安装
go install github.com/lukechampine/jsteg@latest

# 提取
jsteg reveal image.jpg

# 嵌入（用于测试）
jsteg hide cover.jpg secret.txt output.jpg
```

### pngcheck

PNG 结构校验工具。

```bash
# 安装
sudo apt install pngcheck

# 校验并显示 chunk 信息
pngcheck -v image.png

# 显示文本 chunk
pngcheck -t image.png

# 完整详细输出（含数据）
pngcheck -vtp7f image.png
```

### exiftool

元数据提取与修改。

```bash
# 安装
sudo apt install libimage-exiftool-perl

# 全部元数据
exiftool image.jpg

# 指定字段
exiftool -Comment image.jpg
exiftool -UserComment image.jpg
exiftool -GPSLatitude -GPSLongitude image.jpg

# 提取缩略图
exiftool -b -ThumbnailImage image.jpg > thumbnail.jpg

# 详细结构
exiftool -v3 image.jpg

# 清除全部元数据
exiftool -all= image.jpg
```## 3. 音频工具

### Sonic Visualiser

隐写分析中最好用的频谱图查看器。

```bash
# 安装
sudo apt install sonic-visualiser

# 用法：
# 1. 打开音频文件
# 2. Layer → Add Spectrogram
# 3. 调整：Window=4096、Overlap=87.5%、Scale=dBV
# 4. 寻找图案（文本、二维码、频域中的图像）
```

### multimon-ng

DTMF、POCSAG 及其他数字模式的解码器。

```bash
# 安装
sudo apt install multimon-ng

# DTMF 解码
multimon-ng -t wav -a DTMF audio.wav

# 多解码器
multimon-ng -t wav -a DTMF -a MORSE_CW audio.wav

# 从原始音频输入
sox audio.wav -t raw -r 22050 -e signed -b 16 -c 1 - | multimon-ng -t raw -
```

### DeepSound

音频隐写工具（Windows）。

```bash
# 图形界面程序 —— 仅 Windows
# 1. 打开载体音频文件
# 2. 点击 "Extract Secret Files"
# 3. 如有提示则输入口令

# Linux 替代方案：用 WavSteg 做 WAV LSB 分析
```## 4. 文本工具

### stegsnow

文本文件中的空白字符隐写。

```bash
# 安装
sudo apt install stegsnow

# 提取隐藏消息
stegsnow -C message.txt

# 带口令提取
stegsnow -C -p "password" message.txt

# 嵌入（用于测试）
stegsnow -C -m "hidden message" -p "password" cover.txt stego.txt
```## 5. 推荐分析流程

### 快速初筛（任意文件）

```bash
file suspicious_file
exiftool suspicious_file
strings -n 8 suspicious_file | head -50
binwalk suspicious_file
xxd suspicious_file | head -20
```

### 图片深入分析

```bash
exiftool -v3 image.*
pngcheck -v image.png         # 若为 PNG
steghide info image.jpg       # 若为 JPEG
zsteg -a image.png            # 若为 PNG/BMP
stegoveritas image.*          # 综合自动化扫描
binwalk -e image.*            # 提取内嵌文件
```

### 音频深入分析

```bash
exiftool audio.*
file audio.*
sox audio.wav -n spectrogram -o spectro.png
multimon-ng -t wav -a DTMF audio.wav
# 用 Sonic Visualiser 打开查看频谱图
# 对比文件大小与预期时长
```

### Steghide 口令恢复

```bash
# 快：stegseek
stegseek image.jpg /usr/share/wordlists/rockyou.txt

# 慢速兜底：stegcracker
stegcracker image.jpg /usr/share/wordlists/rockyou.txt

# 手工：尝试常见口令
for p in password flag secret admin test ""; do
    steghide extract -sf image.jpg -p "$p" 2>/dev/null && echo "Password: '$p'" && break
done
```
