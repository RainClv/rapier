---
name: volatility-cheatsheet
description: >-
  Volatility 2 and 3 command comparison table with common plugin sequences for specific investigation types.
---

# VOLATILITY 速查表 — Vol2 / Vol3 命令参考

> [memory-forensics-volatility](./SKILL.md) 的补充参考。快速查阅命令表。
## 1. 命令对照表

### 系统信息

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 操作系统识别 | `imageinfo` | `windows.info` |
| 内核调试扫描 | `kdbgscan` | （自动） |
| 操作系统横幅 | `imageinfo` | `banners.Banners` |

### 进程分析

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 进程列表（链表） | `pslist` | `windows.pslist` |
| 进程列表（扫描） | `psscan` | `windows.psscan` |
| 进程树 | `pstree` | `windows.pstree` |
| 进程命令行 | `cmdline` | `windows.cmdline` |
| 进程环境变量 | `envars` | `windows.envars` |
| 进程句柄 | `handles` | `windows.handles` |
| 进程特权 | `privs` | `windows.privileges` |
| 进程 SID | `getsids` | `windows.getsids` |

### 内存 / DLL

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 已加载的 DLL | `dlllist` | `windows.dlllist` |
| 未链接 DLL 检测 | `ldrmodules` | `windows.ldrmodules` |
| 代码注入 | `malfind` | `windows.malfind` |
| VAD 树 | `vadinfo` | `windows.vadinfo` |
| 转储进程内存 | `memdump -p PID` | `windows.memmap --dump --pid PID` |
| 转储 DLL | `dlldump -p PID` | `windows.dlllist --pid PID --dump` |

### 网络

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 所有连接（Vista+） | `netscan` | `windows.netscan` |
| 活动连接（XP） | `connections` | 不适用 |
| 监听套接字（XP） | `sockets` | 不适用 |
| 连接扫描（XP） | `connscan` | 不适用 |
| 网络统计 | 不适用 | `windows.netstat` |

### 凭据

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| SAM 哈希 | `hashdump` | `windows.hashdump` |
| LSA 密钥 | `lsadump` | `windows.lsadump` |
| 缓存凭据 | `cachedump` | `windows.cachedump` |
| Mimikatz | `mimikatz`（插件） | 不适用（改用 hashdump/lsadump） |

### 文件系统

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 文件扫描 | `filescan` | `windows.filescan` |
| 文件转储 | `dumpfiles -Q OFFSET` | `windows.dumpfiles --virtaddr ADDR` |
| MFT 分析 | `mftparser` | `windows.mftscan` |

### 注册表

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 列出配置单元 | `hivelist` | `windows.registry.hivelist` |
| 打印键 | `printkey -K "path"` | `windows.registry.printkey --key "path"` |
| User Assist | `userassist` | `windows.registry.userassist` |
| Shimcache | `shimcache` | 不适用（需第三方） |

### 历史记录 / 用户活动

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| CMD 历史 | `cmdscan` | `windows.cmdline` |
| 控制台输出 | `consoles` | `windows.consoles` |
| 剪贴板 | `clipboard` | `windows.clipboard` |
| 屏幕截图 | `screenshot` | 不适用 |
| IE 历史 | `iehistory` | 不适用 |

### Rootkit / 挂钩

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| SSDT 挂钩 | `ssdt` | `windows.ssdt` |
| IDT 挂钩 | `idt` | 不适用 |
| 驱动扫描 | `driverscan` | `windows.driverscan` |
| 内核模块 | `modules` | `windows.modules` |
| 模块转储 | `modscan` | `windows.modscan` |
| 回调 | `callbacks` | `windows.callbacks` |

### 时间线

| 用途 | Volatility 2 | Volatility 3 |
|---|---|---|
| 生成时间线 | `timeliner` | `timeliner.Timeliner` |
## 2. 常用调查序列

### 恶意软件快速分诊

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw windows.pstree
vol -f mem.raw windows.malfind
vol -f mem.raw windows.netscan
```

### 完整恶意软件调查

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist
vol -f mem.raw windows.psscan         # 与 pslist 对比
vol -f mem.raw windows.pstree         # 检查父子关系
vol -f mem.raw windows.cmdline        # 命令行
vol -f mem.raw windows.netscan        # C2 连接
vol -f mem.raw windows.malfind        # 代码注入
vol -f mem.raw windows.dlllist --pid SUSPICIOUS_PID
vol -f mem.raw windows.handles --pid SUSPICIOUS_PID
vol -f mem.raw windows.filescan | grep -i "suspicious_name"
vol -f mem.raw windows.dumpfiles --virtaddr OFFSET
```

### 凭据提取

```bash
# Vol3
vol -f mem.raw windows.hashdump
vol -f mem.raw windows.lsadump
vol -f mem.raw windows.cachedump
```

### 事件响应时间线

```bash
# Vol3
vol -f mem.raw windows.info
vol -f mem.raw timeliner.Timeliner
vol -f mem.raw windows.cmdline
vol -f mem.raw windows.registry.userassist
vol -f mem.raw windows.netscan
vol -f mem.raw windows.filescan
```

### CTF 题目

```bash
# Vol3
vol -f mem.raw windows.info           # 或 banners.Banners
vol -f mem.raw windows.filescan | grep -iE "flag|secret|password|key"
vol -f mem.raw windows.cmdline        # 查找输入过的命令
vol -f mem.raw windows.pslist         # 查找可疑进程
vol -f mem.raw windows.netscan        # 查找可疑连接
vol -f mem.raw windows.dumpfiles --virtaddr OFFSET  # 提取文件
vol -f mem.raw windows.hashdump       # 提取哈希
```

### Linux Rootkit 检测

```bash
# Vol3
vol -f mem.lime linux.pslist
vol -f mem.lime linux.check_syscall
vol -f mem.lime linux.check_afinfo
vol -f mem.lime linux.tty_check
vol -f mem.lime linux.bash
vol -f mem.lime linux.elfs            # 查找注入的 ELF
```## 3. 配置文件管理（Vol2）

```bash
# 列出可用配置文件
vol.py --info | grep -i "Profile"

# 常见 Windows 配置文件
Win7SP1x64, Win10x64_19041, Win10x64_17763, WinXPSP3x86, Win2016x64_14393

# 确定正确的配置文件
vol.py -f mem.raw imageinfo
# 使用输出中的 "Suggested Profile(s)"

# 自定义 Linux 配置文件
# 在目标系统上：
cd volatility/tools/linux && make
zip profile.zip module.dwarf /boot/System.map-$(uname -r)
cp profile.zip volatility/plugins/overlays/linux/
```## 4. 实用 grep 模式

```bash
# 查找有价值的文件
vol -f mem.raw windows.filescan | grep -iE '\.(txt|doc|xls|pdf|kdbx|key|pem|conf|ini|bat|ps1)$'

# 查找 Web 相关文件
vol -f mem.raw windows.filescan | grep -iE '\.(php|asp|jsp|html)$'

# 查找位于异常目录的可执行文件
vol -f mem.raw windows.filescan | grep -iE '\\(temp|tmp|appdata|downloads)\\.*\.exe'

# 指向外部 IP 的网络连接
vol -f mem.raw windows.netscan | grep -v "127.0.0.1\|0.0.0.0\|::1\|::"
```
