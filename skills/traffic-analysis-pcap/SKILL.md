---
name: traffic-analysis-pcap
description: >-
  流量分析与 PCAP 取证——分析网络抓包含 Wireshark 过滤时用。
category: tradecraft
layer: technique
tags: [technique, tradecraft, traffic, analysis, pcap]
---

# 技能：流量分析与 PCAP — 专家分析剧本

> **加载判据**：专家级流量分析与 PCAP 取证技术。

## 1. PCAP 修复

```bash
pcapfix corrupted.pcap -o fixed.pcap           # 修复损坏的 PCAP
# Magic bytes: d4c3b2a1=pcap(LE), a1b2c3d4=pcap(BE), 0a0d0d0a=pcapng
editcap -F pcap capture.pcapng capture.pcap    # 转换 pcapng→pcap
mergecap -w merged.pcap file1.pcap file2.pcap  # 合并捕获文件
```## 2. WIRESHARK 必备过滤器

### IP / 主机过滤器

```
ip.addr == 10.0.0.1                  # 源或目的
ip.src == 10.0.0.1                   # 仅源
ip.dst == 10.0.0.1                   # 仅目的
ip.addr == 10.0.0.0/24              # 子网
!(ip.addr == 10.0.0.1)              # 排除主机
```

### 协议过滤器

```
http                                  # 所有 HTTP
dns                                   # 所有 DNS
tcp                                   # 所有 TCP
ftp                                   # 所有 FTP
smtp                                  # 所有 SMTP
tls                                   # 所有 TLS/SSL
icmp                                  # 所有 ICMP
arp                                   # 所有 ARP
```

### TCP / 流

```
tcp.stream eq 5                       # 跟踪指定 TCP 流
tcp.port == 80                        # 端口 80 上的流量
tcp.flags.syn == 1 && tcp.flags.ack == 0   # SYN 包（连接开始）
tcp.analysis.retransmission           # 重传包
tcp.len > 0                           # 带 payload 的包
```

### HTTP

```
http.request.method == "POST"         # POST 请求
http.request.method == "GET"          # GET 请求
http.response.code == 200             # 成功响应
http.response.code >= 400             # 错误响应
http.request.uri contains "login"     # URI 包含字符串
http.host contains "target.com"       # 指定主机
http.content_type contains "json"     # JSON 响应
http.cookie contains "session"        # 会话 cookie
http.request.full_uri                 # 显示完整 URI（列）
```

### DNS

```
dns.qry.name contains "evil.com"     # 指定域名的查询
dns.qry.type == 1                    # A 记录
dns.qry.type == 28                   # AAAA 记录
dns.qry.type == 16                   # TXT 记录
dns.flags.response == 1              # 仅 DNS 响应
dns.resp.len > 100                   # 大型 DNS 响应
```

### TLS

```
tls.handshake.type == 1              # Client Hello
tls.handshake.type == 2              # Server Hello
tls.handshake.extensions.server_name  # SNI（主机名）
tls.handshake.type == 11             # Certificate
```

### 内容搜索

```
frame contains "password"             # 在原始字节中搜索
frame contains "flag{"                # CTF flag 模式
tcp contains "admin"                  # 在 TCP payload 中搜索
```## 3. 协议分析

### HTTP — 跟踪流与提取

```
Right-click packet → Follow → TCP Stream
# 显示完整的 HTTP 请求/响应会话

# 文件提取：
# File → Export Objects → HTTP → Save All

# 用于凭据 hunting 的过滤器：
http.request.method == "POST" && frame contains "password"
http.request.method == "POST" && frame contains "login"
http.authbasic                        # Basic auth（base64 编码）
```

### HTTPS / TLS 解密

```bash
# 方法 1：SSLKEYLOGFILE（来自浏览器的 pre-master secrets）
# 打开浏览器之前设置环境变量：
export SSLKEYLOGFILE=/tmp/sslkeys.log
firefox https://target.com

# Wireshark: Edit → Preferences → Protocols → TLS
# → (Pre)-Master-Secret log filename: /tmp/sslkeys.log

# 方法 2：服务器私钥（仅适用于 RSA 密钥交换）
# Wireshark: Edit → Preferences → Protocols → TLS → RSA keys list
# → Add: IP, Port, Protocol, Key file (.pem)
```

### DNS — 隧道检测

```bash
# DNS 隧道的指标：
# 1. 异常长的子域名（>30 字符）
# 2. 大量 TXT 记录查询/响应
# 3. 对同一域名一致的查询模式
# 4. 类 Base32/Base64 的子域字符串
# 5. 单一主机的高查询频率

# 可疑 DNS 的 Wireshark 过滤器：
dns.qry.name.len > 50                # 长查询名
dns.qry.type == 16                   # TXT 记录（隧道常用）
dns.resp.len > 512                   # 大型 DNS 响应

# tshark 提取：
tshark -r capture.pcap -Y "dns.qry.type==16" -T fields -e dns.qry.name
```

### FTP — 凭据与文件提取

```bash
# FTP credentials（明文）
# Filter: ftp.request.command == "USER" || ftp.request.command == "PASS"

# FTP 文件传输重建：
# FTP 使用独立的数据通道（通常是端口 20 或动态端口）
# 跟踪数据连接的 TCP 流以提取文件

# tshark:
tshark -r capture.pcap -Y "ftp.request.command==USER || ftp.request.command==PASS" -T fields -e ftp.request.arg
```

### SMTP — 邮件内容提取

```bash
# 跟踪 TCP 流 → MAIL FROM/RCPT TO/DATA 部分
# 附件：MIME 中的 base64 → 解码 Content-Transfer-Encoding 块
# 过滤器：
smtp.req.command == "AUTH"            # 认证（通常是 base64）
smtp contains "Content-Disposition: attachment"   # 附件
```

### USB — 键盘 HID 捕获解码

```bash
# USB HID 键盘流量：带 8 字节数据的 interrupt transfers
# Filter: usb.transfer_type == 0x01

# 提取击键：
tshark -r usb.pcap -Y "usb.capdata && usb.data_len == 8" -T fields -e usb.capdata > keystrokes.txt

# HID keycode layout: byte[0]=modifier, byte[2]=keycode
# 0x04=a..0x1d=z, 0x1e=1..0x27=0, 0x28=Enter, 0x2c=Space
# 使用 Python/在线 HID 解码器将 keycode 转换为文本
```

### WiFi — WPA 握手

```bash
# 捕获：airodump-ng --bssid AP_MAC -w capture wlan0mon
# 转换 + 破解：hcxpcapngtool -o hash.hc22000 capture.pcap
hashcat -m 22000 hash.hc22000 wordlist.txt
# Deauth detection: wlan.fc.type_subtype == 0x0c
```

### ICMP — 数据外泄

```bash
# ICMP payload 分析
# 正常 ping：32 或 64 字节的模式数据
# 外泄：ICMP payload 中有意义的数据

# 过滤器：
icmp && data.len > 48                 # 异常的 ICMP payload 大小
icmp.type == 8                        # echo requests

# 提取 ICMP payload：
tshark -r capture.pcap -Y "icmp.type==8" -T fields -e data.data
```## 4. 数据提取

### 文件雕刻

```bash
# Wireshark: File → Export Objects
# 支持：HTTP、SMB、TFTP、IMF（email）、DICOM

# 从重组流中手工提取：
# Follow TCP Stream → Show as Raw → Save As

# 对导出的流数据使用 binwalk：
binwalk -e exported_stream.bin
foremost -i exported_stream.bin -o carved/
```

### 凭据收集

```bash
# 明文：ftp || telnet || http.authbasic || smtp || pop || imap
# NTLM：ntlmssp.auth.username → 从 NTLMSSP 消息中提取 challenge/response
# Hash 格式：user::domain:challenge:NTProofStr:blob → hashcat -m 5600
```

### 隐蔽信道检测

指标：带长子域名的 DNS、带大型 payload 的 ICMP、带编码 header 的 HTTP、规律的 beacon 间隔（C2）。使用 `tshark -q -z io,stat,1` 和 `-z conv,tcp` 进行统计异常检测。
## 5. NETWORKMINER

```bash
# 自动化 PCAP 分析：sudo apt install networkminer
# 打开 PCAP → 自动提取：文件、图片、凭据、会话、DNS
# Files tab: carved from HTTP/SMB/FTP | Credentials tab: plaintext creds
```## 6. TSHARK 命令行分析

```bash
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri
tshark -r capture.pcap -Y "dns.flags.response==0" -T fields -e dns.qry.name | sort -u
tshark -r capture.pcap -Y "http.request.method==POST" -T fields -e http.file_data
tshark -r capture.pcap -q -z io,stat,1                # I/O graph
tshark -r capture.pcap -q -z conv,tcp                  # TCP conversations
tshark -r capture.pcap -q -z endpoints,ip              # IP endpoints
tshark -r capture.pcap -q -z io,phs                    # protocol hierarchy
tshark -r capture.pcap -q -z follow,tcp,ascii,0        # follow stream 0
tshark -r capture.pcap --export-objects http,/tmp/exported/
```## 7. 决策树

```
PCAP file for analysis
│
├── File won't open?
│   ├── Check magic bytes: xxd | head (§1)
│   ├── Repair: pcapfix (§1)
│   └── Convert: editcap pcapng→pcap (§1)
│
├── What's in the capture? (Quick overview)
│   ├── tshark -q -z io,phs (protocol hierarchy) (§6)
│   ├── tshark -q -z conv,tcp (conversations) (§6)
│   └── tshark -q -z endpoints,ip (endpoints) (§6)
│
├── HTTP traffic?
│   ├── Export objects: File → Export Objects → HTTP (§4)
│   ├── Credential hunt: POST + password/login filters (§3)
│   ├── Follow streams: interesting request/response pairs (§3)
│   └── Encrypted (HTTPS)? → need SSLKEYLOGFILE or RSA key (§3)
│
├── DNS traffic?
│   ├── Long subdomains? → DNS tunneling (§3)
│   ├── High TXT record volume? → DNS exfiltration (§3)
│   ├── Extract all queries: tshark -Y dns -T fields -e dns.qry.name (§6)
│   └── DNS rebinding? → check for alternating A record responses
│
├── FTP / Telnet / SMTP?
│   ├── Extract credentials (plaintext) (§3)
│   ├── Reconstruct file transfers (follow data stream) (§3)
│   └── Email content and attachments (base64 decode) (§3)
│
├── USB traffic?
│   ├── Keyboard HID → decode keystrokes (§3)
│   ├── Storage → extract transferred files
│   └── Check transfer_type and data_len fields
│
├── WiFi traffic?
│   ├── WPA handshake → crack with hashcat (§3)
│   ├── Deauth frames → detect attack (§3)
│   └── Probe requests → device fingerprinting
│
├── ICMP traffic?
│   ├── Large/variable payloads → data exfiltration (§3)
│   ├── Regular pattern → ICMP tunnel (§3)
│   └── Extract payloads: tshark -Y icmp -T fields -e data.data
│
├── Suspicious patterns?
│   ├── Regular beacon interval → C2 communication (§4)
│   ├── Unusual port/protocol combos → covert channel (§4)
│   ├── High volume to single external IP → data exfil (§4)
│   └── Encrypted traffic without SNI → suspicious tunnel
│
└── Need automated extraction?
    ├── NetworkMiner for files/creds/images (§5)
    ├── tshark --export-objects for HTTP/SMB files (§6)
    └── binwalk/foremost on exported streams (§4)
```
