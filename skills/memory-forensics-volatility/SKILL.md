---
name: memory-forensics-volatility
description: >-
  内存取证 Volatility——分析内存转储做恶意软件分析时用。
category: tradecraft
layer: technique
tags: [technique, tradecraft, memory, forensics, volatility]
---

# 技能：内存取证 —— 专家分析剧本

> **加载判据**：使用 Volatility 2 和 3 的专家级内存取证技术。

## 1. 内存获取

### Linux

```bash
# LiME（Linux Memory Extractor）—— 内核模块
insmod lime.ko "path=/tmp/mem.lime format=lime"

# /proc/kcore（若可用）
dd if=/proc/kcore of=/tmp/mem.raw bs=1M

# AVML（微软开源）
./avml /tmp/mem.lime
```

### Windows

```bash
# WinPmem
winpmem_mini_x64.exe memdump.raw

# FTK Imager（GUI）—— 把内存捕获到文件

# DumpIt（一键内存转储）
DumpIt.exe

# Comae（MagnetRAM）
MagnetRAMCapture.exe /output memdump.raw
```

### 虚拟机

```bash
# VMware：VM 目录中的 .vmem 文件（先挂起 VM）
# VirtualBox：VBoxManage debugvm "VM_NAME" dumpvmcore --filename mem.raw
# KVM/QEMU：virsh dump DOMAIN memdump --memory-only
# Hyper-V：创建 VM 检查点 → 检查 .bin 文件
```## 2. Volatility 2 与 3 对比

| 概念 | Volatility 2 | Volatility 3 |
|---|---|---|
| Profile 机制 | `--profile=Win10x64_19041` | 自动检测（符号表） |
| 镜像信息 | `imageinfo` | `windows.info` / `linux.info` |
| 进程列表 | `pslist` | `windows.pslist` |
| 网络 | `netscan` / `connections` | `windows.netscan` / `windows.netstat` |
| DLL | `dlllist` | `windows.dlllist` |
| 注入 | `malfind` | `windows.malfind` |
| 哈希 | `hashdump` | `windows.hashdump` |
| 文件 | `filescan` | `windows.filescan` |
| 注册表 | `hivelist` / `printkey` | `windows.registry.hivelist` / `windows.registry.printkey` |
| 安装 | `pip2 install volatility` | `pip3 install volatility3` |
## 3. 分析方法论

### 步骤 1：识别操作系统

```bash
# Vol2
vol.py -f mem.raw imageinfo
vol.py -f mem.raw kdbgscan

# Vol3
vol -f mem.raw windows.info
vol -f mem.raw banners.Banners
```

### 步骤 2：进程列表 —— 隐藏进程检测

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE pslist       # EPROCESS 链表
vol.py -f mem.raw --profile=PROFILE psscan       # pool tag 扫描（查找已断链的进程）
vol.py -f mem.raw --profile=PROFILE pstree       # 父子层级

# Vol3
vol -f mem.raw windows.pslist
vol -f mem.raw windows.psscan
vol -f mem.raw windows.pstree
```

**危险信号**：出现在 `psscan` 中但不在 `pslist` 中的进程 = DKOM（直接内核对象操纵）隐藏。

### 步骤 3：网络连接

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE netscan      # TCP/UDP 端点
vol.py -f mem.raw --profile=PROFILE connections   # 仅 XP/2003
vol.py -f mem.raw --profile=PROFILE connscan      # 已关闭的连接

# Vol3
vol -f mem.raw windows.netscan
vol -f mem.raw windows.netstat
```

### 步骤 4：DLL / 模块分析

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE dlllist -p PID
vol.py -f mem.raw --profile=PROFILE ldrmodules -p PID   # 查找断链的 DLL

# Vol3
vol -f mem.raw windows.dlllist --pid PID
```

**危险信号**：某个 DLL 出现在 `dlllist` 中，但 `ldrmodules` 三列全为 `False` = reflective DLL 注入。

### 步骤 5：代码注入检测（Malfind）

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE malfind -p PID
vol.py -f mem.raw --profile=PROFILE malfind -D /tmp/dump/   # dump 注入的节区

# Vol3
vol -f mem.raw windows.malfind --pid PID
```

**malfind 检测什么**：具有 `PAGE_EXECUTE_READWRITE` 权限、却没有映射到磁盘文件的内存区域 —— 典型的 shellcode/注入指标。

### 步骤 6：凭据提取

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE hashdump      # SAM 哈希
vol.py -f mem.raw --profile=PROFILE lsadump       # LSA secrets
vol.py -f mem.raw --profile=PROFILE cachedump     # 域缓存凭据
vol.py -f mem.raw --profile=PROFILE mimikatz      #（插件）明文凭据

# Vol3
vol -f mem.raw windows.hashdump
vol -f mem.raw windows.lsadump
vol -f mem.raw windows.cachedump
```

### 步骤 7：文件提取

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE filescan | grep -i "password\|secret\|flag"
vol.py -f mem.raw --profile=PROFILE dumpfiles -Q OFFSET -D /tmp/dump/

# Vol3
vol -f mem.raw windows.filescan
vol -f mem.raw windows.dumpfiles --virtaddr OFFSET
```

### 步骤 8：注册表分析

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE hivelist
vol.py -f mem.raw --profile=PROFILE printkey -K "Software\Microsoft\Windows\CurrentVersion\Run"
vol.py -f mem.raw --profile=PROFILE userassist    # 程序执行证据

# Vol3
vol -f mem.raw windows.registry.hivelist
vol -f mem.raw windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
```

### 步骤 9：命令历史

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE cmdscan       # cmd.exe 历史
vol.py -f mem.raw --profile=PROFILE consoles       # 完整控制台输出

# Vol3
vol -f mem.raw windows.cmdline
```

### 步骤 10：时间线生成

```bash
# Vol2
vol.py -f mem.raw --profile=PROFILE timeliner --output=body --output-file=timeline.body
mactime -b timeline.body -d > timeline.csv

# Vol3
vol -f mem.raw timeliner.Timeliner
```## 4. Linux 内存分析

```bash
# Vol2（需要 Linux profile）
vol.py -f mem.lime --profile=LinuxProfile linux_pslist
vol.py -f mem.lime --profile=LinuxProfile linux_pstree
vol.py -f mem.lime --profile=LinuxProfile linux_netstat
vol.py -f mem.lime --profile=LinuxProfile linux_bash        # bash 历史
vol.py -f mem.lime --profile=LinuxProfile linux_enumerate_files
vol.py -f mem.lime --profile=LinuxProfile linux_proc_maps -p PID
vol.py -f mem.lime --profile=LinuxProfile linux_malfind

# Vol3
vol -f mem.lime linux.pslist
vol -f mem.lime linux.pstree
vol -f mem.lime linux.bash
vol -f mem.lime linux.check_afinfo     # rootkit 检测
vol -f mem.lime linux.check_syscall    # syscall hooking
vol -f mem.lime linux.tty_check        # TTY hooking
```

### 构建 Linux Profile（Vol2）

```bash
cd volatility/tools/linux
make
# 生成 module.dwarf + System.map → 打包为 profile
zip LinuxProfile.zip module.dwarf /boot/System.map-$(uname -r)
# 放到 volatility/plugins/overlays/linux/
```## 5. 内存中的恶意软件指标

| 指标 | 检测方法 | 含义 |
|---|---|---|
| 在 psscan 中出现但不在 pslist 中的进程 | 对比 pslist 与 psscan | DKOM —— 进程隐藏 |
| 异常的父子关系 | pstree 分析 | 例如 svchost 由 cmd.exe 派生 |
| 非镜像内存中出现 MZ 头 | malfind | Reflective DLL / PE 注入 |
| 无 backing file 的 RWX 内存 | malfind | Shellcode 注入 |
| 从所有 PEB 链表断链的 DLL | ldrmodules（全为 False） | 隐蔽 DLL 加载 |
| svchost.exe 不是 services.exe 的子进程 | pstree | 伪造 svchost（恶意软件） |
| 异常网络连接 | netscan + PID 关联 | C2 通信 |
| SSDT/IDT 中的 hook | ssdt / idt 插件 | Rootkit |
| 被修改的内核对象 | linux_check_syscall | Linux rootkit |

### 正常的父子关系（Windows）

```
System (4)
└── smss.exe
    └── csrss.exe
    └── wininit.exe
        └── services.exe
            └── svchost.exe（多个）
            └── spoolsv.exe
        └── lsass.exe
    └── winlogon.exe
        └── explorer.exe
            └── 用户应用程序
```## 6. 决策树

```
Memory dump acquired — need to analyze
│
├── 是什么操作系统？
│   ├── Windows → vol imageinfo / windows.info（§3 步骤 1）
│   └── Linux → 构建 profile 或使用 Vol3 自动检测（§4）
│
├── 恶意软件调查？
│   ├── 检查进程：pslist vs psscan（隐藏？）（§3 步骤 2）
│   ├── 检查父子关系：pstree（可疑派生？）（§5）
│   ├── 检查注入：malfind（RWX 内存？）（§3 步骤 5）
│   ├── 检查 DLL：ldrmodules（断链？）（§3 步骤 4）
│   ├── 检查网络：netscan（C2 连接？）（§3 步骤 3）
│   └── 提取可疑文件：dumpfiles（§3 步骤 7）
│
├── 凭据恢复？
│   ├── SAM 哈希 → hashdump（§3 步骤 6）
│   ├── LSA secrets → lsadump（§3 步骤 6）
│   ├── 域缓存凭据 → cachedump（§3 步骤 6）
│   └── 明文口令 → mimikatz 插件（§3 步骤 6）
│
├── 事件时间线？
│   ├── 用 timeliner 生成完整时间线（§3 步骤 10）
│   ├── 用 cmdscan / consoles 查看命令历史（§3 步骤 9）
│   ├── 用 userassist 查看程序执行（§3 步骤 8）
│   └── 与 PCAP 时间线交叉参考（→ traffic-analysis-pcap）
│
├── CTF / 找 flag？
│   ├── filescan + grep flag 模式（§3 步骤 7）
│   ├── 用 cmdscan 找输入过的 flag/口令（§3 步骤 9）
│   ├── 剪贴板：clipboard 插件
│   ├── 屏幕截图：screenshot 插件
│   └── 环境变量：envars 插件
│
└── Linux 特有？
    ├── linux_bash 查看 shell 历史（§4）
    ├── linux_check_syscall 检测 rootkit（§4）
    └── linux_netstat 查看连接（§4）
```
