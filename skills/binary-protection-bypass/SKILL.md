---
name: binary-protection-bypass
description: >-
  二进制保护绕过——识别并绕过 ASLR 等保护时用。
category: pwn
layer: technique
tags: [technique, pwn, binary, protection]
---

# 技能：二进制保护绕过——专家攻击剧本

> **加载判据**：专家级二进制保护识别与绕过技术。

## 1. 保护识别

```bash
$ checksec ./binary
[*] '/path/to/binary'
    Arch:     amd64-64-little
    RELRO:    Full RELRO          ← GOT 只读
    Stack:    Canary found        ← 启用 stack canary
    NX:       NX enabled          ← 栈不可执行
    PIE:      PIE enabled         ← 位置无关代码
    FORTIFY:  Enabled             ← libc 函数已加固
```

### 快速识别表

| 保护 | 检查命令 | 二进制标志 |
|---|---|---|
| ASLR | `cat /proc/sys/kernel/randomize_va_space` | 操作系统级（0=关闭，1=部分，2=完全） |
| PIE | `checksec` 或 `readelf -h`（Type: DYN） | 用 `-pie` 编译的二进制 |
| NX | `checksec` 或 `readelf -l`（无 RWE 段） | `gcc -z noexecstack`（默认开启） |
| Canary | `checksec` 或查找 `__stack_chk_fail@plt` | `gcc -fstack-protector-all` |
| Partial RELRO | `readelf -l`（GNU_RELRO 段，`.got.plt` 可写） | `gcc -Wl,-z,relro` |
| Full RELRO | `readelf -l` + `.got` 段只读 | `gcc -Wl,-z,relro,-z,now` |
| FORTIFY | 存在 `__printf_chk`、`__memcpy_chk` 等 | `gcc -D_FORTIFY_SOURCE=2` |
## 2. ASLR 绕过

ASLR 在每次执行时随机化栈、堆、libc 和 mmap 区域的基址。

| 绕过方法 | 所需原语 | 备注 |
|---|---|---|
| 信息泄露 | 任意读原语（格式化字符串、越界读、UAF） | 泄露 libc/栈/堆地址 → 计算基址 |
| 部分覆写 | 写原语（长度受限） | 覆写最后 1-2 字节（页偏移固定） |
| 爆破（32 位） | 能重连/重试 | 约 256–4096 次尝试（8-12 位熵） |
| Return-to-PLT | 栈溢出 | PLT 地址相对二进制基址偏移固定（无 PIE 时） |
| ret2dlresolve | 栈溢出 + 写原语 | 无需知道 libc 基址即可解析任意函数 |
| 格式化字符串泄露 | 格式化字符串漏洞 | 用 `%N$p` 获取栈/libc/堆地址 |
| 栈读取 | 逐字节（fork server） | 通过崩溃 oracle 逐字节读取栈 |

### ASLR 熵（x86-64 Linux）

| 区域 | 熵（位） | 位置数 |
|---|---|---|
| 栈 | 22 | 约 4M |
| mmap / libc | 28 | 约 256M |
| 堆（brk） | 13 | 约 8K |
| PIE 二进制 | 28 | 约 256M |
## 3. PIE 绕过

PIE（位置无关可执行文件）随机化二进制自身的代码/数据基址。

| 绕过方法 | 所需原语 | 备注 |
|---|---|---|
| 信息泄露 | 从栈上读取返回地址 | PIE 基址 = leaked_addr - known_offset |
| 部分覆写 | 单字节或双字节写入 | 页偏移的低 12 位固定 |
| 格式化字符串泄露 | 格式化字符串漏洞 | `%N$p`，N 指向 .text 返回地址 |
| 相对寻址 | 了解二进制布局 | 知道相对偏移则只需一次泄露 |

### 部分覆写细节

```
PIE 二进制加载于：0x555555554000（示例）
位于偏移 0x1234 的函数：0x555555555234

覆写返回地址最后 2 字节：0x?234 → 0x?XXX
未知：第 12-15 位（一个 nibble = 4 位 = 16 种可能）
成功率：每次尝试 1/16
```## 4. NX / DEP 绕过

NX（No-eXecute）/ DEP（数据执行保护）阻止在栈/堆上执行代码。

| 绕过方法 | 细节 |
|---|---|
| ROP（面向返回编程） | 链接以 `ret` 结尾的现有代码 gadget |
| ret2libc | 直接调用 libc 函数（system、execve） |
| ret2csu | 用 `__libc_csu_init` gadget 实现受控函数调用 |
| ret2dlresolve | 伪造动态链接器结构以解析任意函数 |
| SROP | 用 sigreturn 从伪造信号帧设置所有寄存器 |
| mprotect ROP | 链接 mprotect(addr, size, PROT_RWX) → 使页可执行 → 跳转到 shellcode |
| JIT spray | 在 JIT 环境（V8 等）中通过 JIT 编译器创建可执行代码 |

### mprotect 链

```python
# 使栈可执行，然后跳转到 shellcode
rop = b"A" * offset
rop += p64(pop_rdi) + p64(stack_page)  # 页对齐地址
rop += p64(pop_rsi) + p64(0x1000)  # 大小
rop += p64(pop_rdx) + p64(7)  # PROT_READ|PROT_WRITE|PROT_EXEC
rop += p64(mprotect_addr)
rop += p64(shellcode_addr)  # 跳转到现已可执行栈上的 shellcode
```## 5. RELRO 绕过

| RELRO 级别 | GOT 状态 | 绕过 |
|---|---|---|
| 无 RELRO | GOT 完全可写 | 直接 GOT 覆写 |
| Partial RELRO | `.got.plt` 可写（延迟绑定） | GOT 覆写仍有效 |
| Full RELRO | 加载时解析所有 GOT 条目，GOT 只读 | 无法写 GOT → 瞄准其他结构 |

### Full RELRO 下的替代目标

| 目标 | 适用时机 | 方法 |
|---|---|---|
| `__malloc_hook` | glibc < 2.34 | 用 one_gadget 覆写 |
| `__free_hook` | glibc < 2.34 | 用 `system` 覆写，触发 `free("/bin/sh")` |
| `_IO_FILE vtable` | 任意 glibc | FSOP / vtable 劫持 |
| `__exit_funcs` | 任意 glibc | 覆写退出处理器链表 |
| `TLS_dtor_list` | glibc ≥ 2.34 | 线程局部析构函数链表（需要 pointer guard） |
| `.fini_array` | 若可写 | 覆写析构函数指针 |
| 栈返回地址 | 直接写栈 | 覆写返回地址以进行 ROP |

完整目标列表见 [arbitrary-write-to-rce](../arbitrary-write-to-rce/SKILL.md)。
## 6. canary 绕过

| 方法 | 条件 | 细节 |
|---|---|---|
| 格式化字符串泄露 | printf(user_input) | 用 `%N$p` 从栈上读取 canary |
| 爆破 | fork() 服务器（canary 在子进程中保持不变） | 逐字节：256 × (canary_size-1) 次尝试 |
| 栈读取 | 部分覆写 / 信息泄露 | 覆写 canary 的空字节，通过输出泄露 |
| 覆盖线程 canary | 溢出触及 TLS | canary 位于 `fs:[0x28]`；溢出穿越缓冲区到达 TLS → 用已知值覆写 canary |
| 相对 canary 的覆写 | 溢出发生在 canary 之后、返回地址之前 | 跳过 canary，只覆写返回地址（罕见布局） |
| 基于堆 | 漏洞在堆上而非栈上 | canary 只保护栈 |
| __stack_chk_fail GOT 覆写 | Partial RELRO | 将 `__stack_chk_fail@GOT` 覆写为指向无害函数 → canary 检查通过 |

### canary 格式

```
x86:    0x00XXXXXX （4 字节，前导空字节）
x86-64: 0x00XXXXXXXXXXXXXX （8 字节，前导空字节）
```

前导 `\x00` 防止字符串操作意外读到 canary。
## 7. FORTIFY_SOURCE 绕过

`_FORTIFY_SOURCE=2` 增加缓冲区大小检查并限制格式化字符串操作。

| 加固函数 | 限制 | 绕过 |
|---|---|---|
| `__printf_chk` | 禁止带位置参数的 `%n`（`%N$n`） | 使用非位置参数的 `%n` 或 `%hn` 链 |
| `__memcpy_chk` | 检查目标缓冲区大小 | 用堆溢出替代栈溢出 |
| `__strcpy_chk` | 同上 |  |
| `__read_chk` | 根据缓冲区检查读取大小 |  |

### FORTIFY_SOURCE 下的格式化字符串

```python
# %1$n 被 __printf_chk 阻断
# 但顺序（非位置）%n 可能仍有效：
# 打印精确字节数，再用 %hn——必须非常精确
# 或者：通过 ROP 在二进制/libc 中找到未加固的 printf
```## 8. CET（Control-flow Enforcement Technology）

Intel CET 增加了两种机制：

### Shadow Stack（影子栈）

- 由硬件维护的返回地址副本
- 在 `ret` 时，CPU 检查 shadow stack 与实际栈是否匹配
- 不匹配 → `#CP` 故障（控制保护异常）

| 影响 | 细节 |
|---|---|
| ROP 被阻断 | 在 `ret` 时检测到返回地址被覆写 |
| JOP 可行 | `jmp [reg]` 不受 shadow stack 检查 |
| COP 可行 | `call [reg]` 会压入 shadow stack，但目标由 IBT 校验 |

### 间接分支跟踪（IBT）

- 间接 `jmp`/`call` 必须落在 `ENDBR64` 指令上
- 非 ENDBR 落点 → `#CP` 故障

**绕过**：
- 纯数据攻击（不改变控制流）
- 找到能串链为有用操作的有效 ENDBR gadget
- 用带 ENDBR 前缀的 gadget 做 JOP
- 瞄准 CFI 范围之外的结构（modprobe_path、函数指针数组）
## 9. MTE（Memory Tagging Extension，ARM）

ARM MTE 为内存指针和分配赋予 4 位标签。标签不匹配 = 故障。

| 方面 | 细节 |
|---|---|
| 标签位 | 指针中的 4 位（第 56-59 位）= 16 种可能标签 |
| 粒度 | 16 字节（每个 16 字节粒度有一个标签） |
| 检查 | 加载/存储：指针标签必须与内存标签匹配 |
| 概率性 | 随机标签 → 攻击者猜中的概率为 1/16 |

### 绕过方法

| 方法 | 成功率 |
|---|---|
| 爆破 | 每次尝试 1/16（6.25%） |
| 标签 oracle | 通过侧信道确定标签（时序、错误消息） |
| 界内利用 | 待在同一标签区域内（使用相对偏移） |
| 标签绕过 gadget | 若可访问则使用 `LDGM`/`STGM` 指令 |
| 推测执行 | Spectre 风格的标签检查绕过 |
## 10. 决策树

```
二进制分析：checksec 输出
├── NX 关闭？
│   └── 在栈/堆上放 shellcode（最简单路径）
│
├── NX 开启（标准现代二进制）？
│   ├── 需要代码执行 → ROP/ret2libc
│   │
│   ├── canary 开启？
│   │   ├── fork server？ → 逐字节爆破
│   │   ├── 格式化字符串？ → 通过 %p 泄露 canary
│   │   ├── 堆漏洞？ → canary 不保护堆
│   │   └── Partial RELRO？ → 覆写 __stack_chk_fail@GOT
│   │
│   ├── PIE 开启？
│   │   ├── 格式化字符串？ → 泄露 .text 地址 → PIE 基址
│   │   ├── 部分覆写 → 低 12 位固定（1/16 爆破）
│   │   └── 越界读？ → 泄露代码指针
│   │
│   ├── ASLR 开启？
│   │   ├── 有信息泄露 → 泄露 libc 基址
│   │   ├── 无泄露 → ret2dlresolve 或 SROP
│   │   ├── 32 位？ → 爆破可行（约 4096 次尝试）
│   │   └── Return-to-PLT（PLT 调用不需要 libc 基址）
│   │
│   ├── RELRO 级别？
│   │   ├── 无/Partial → GOT 覆写
│   │   └── Full → 替代目标：
│   │       ├── glibc < 2.34 → __malloc_hook / __free_hook
│   │       ├── glibc ≥ 2.34 → _IO_FILE / exit_funcs / TLS_dtor_list
│   │       ├── .fini_array（若可写）
│   │       └── 栈返回地址
│   │
│   └── FORTIFY_SOURCE？
│       ├── 阻断位置参数 %n → 使用顺序 %n 或堆利用
│       └── 阻断加固函数中的缓冲区溢出 → 使用未加固路径
│
├── CET（shadow stack）？
│   ├── ROP 被阻断 → 纯数据攻击或 JOP
│   └── ENDBR-gadget 串链
│
└── MTE（ARM）？
    ├── 1/16 爆破
    └── 保持在界内进行相对破坏
```
