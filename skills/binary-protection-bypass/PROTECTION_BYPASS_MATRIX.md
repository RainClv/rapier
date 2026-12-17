# 保护绕过矩阵 — 综合交叉参考

> **加载判据**：当需要系统性查询"哪种绕过技术对应哪种保护、需要什么原语"时加载本文档。
## 1. 保护 × 绕过 × 原语矩阵

### ASLR 绕过

| 绕过技术 | 所需原语 | 成功率 | 架构 | 备注 |
|---|---|---|---|---|
| 格式化字符串泄露 | `printf(user_input)` | 100%（确定性） | 任意 | 用 `%p` 泄露栈/libc/堆地址 |
| 越界读 | 数组越界 | 100% | 任意 | 读取相邻指针 |
| UAF 读 | 释放后使用 | 100% | 任意 | 读已释放 chunk 的 fd/bk → libc/堆 |
| 暴力枚举 | 具备重试能力 | 约 1/4096（32 位） | 仅 x86 | 64 位不可行（28 位熵） |
| 部分覆写 | 1-2 字节写入 | 每个半字节 1/16 | 任意 | 页内偏移（12 位）固定 |
| ret2dlresolve | 栈溢出 + 可写区域 | 100% | 任意 | 无需了解 ASLR |
| SROP | 栈溢出 + sigreturn gadget | 100% | 任意 | 无需任何信息即可设置全部寄存器 |
| Return-to-PLT | 栈溢出 | 100% | 无 PIE | 无 PIE 时 PLT 地址固定 |
| 栈读取 | fork 服务器 + 崩溃预言机 | 100% | 任意 | 在子进程中逐字节读取 |
| stdout FILE 滥用 | 可写 stdout 结构 | 100% | 任意 | 部分覆写 `_IO_write_base` |

### PIE 绕过

| 绕过技术 | 所需原语 | 成功率 | 备注 |
|---|---|---|---|
| 泄露 .text 指针 | 从栈读取（返回地址） | 100% | PIE 基址 = 地址 - 偏移 |
| 部分覆写 | 1-2 字节溢出 | 1/16 | 低 12 位固定 |
| BROP | fork 服务器、崩溃探测 | 约 100% | 无二进制文件的盲测发现 |
| 相对寻址 | 已知对象间偏移 | 100% | 二进制内部引用 |

### NX 绕过

| 绕过技术 | 所需原语 | Gadget 要求 | 备注 |
|---|---|---|---|
| ROP 链 | 栈溢出 | `pop reg; ret` 类 gadget | 标准做法 |
| ret2libc | 栈溢出 | `pop rdi; ret`（64 位） | 调用 system/execve |
| ret2csu | 栈溢出 | `__libc_csu_init` | 在没有 `pop rdx` 的情况下传 3 个参数 |
| SROP | 栈溢出 | `syscall; ret` + sigreturn | 设置全部寄存器 |
| mprotect 链 | 栈溢出 + 已知地址 | `pop rdi/rsi/rdx; ret` | 将页面改为 RWX |
| JIT spray | 存在 JIT 引擎 | 无 | 把代码植入 JIT 页 |

### Canary 绕过

| 绕过技术 | 所需原语 | 条件 | 备注 |
|---|---|---|---|
| 格式化字符串泄露 | `printf(user_input)` | canary 位于返回地址之前的栈上 | `%N$p` 读取 canary |
| 暴力枚举 | fork 服务器 | 子进程中 canary 相同 | 256 × 7 次尝试（64 位） |
| 栈读取 | 单字节写/读 | 覆写空字节，读取报错 | 基于输出的预言机 |
| 线程 TLS 覆写 | 大溢出 | 溢出触及 `fs:[0x28]` | 覆写 canary 的来源 |
| `__stack_chk_fail` GOT | Partial RELRO + 可写 | GOT 可写 | 替换为空操作 |
| 完全避开栈 | 堆漏洞 | 堆上没有 canary | 走堆利用路径 |

### RELRO 绕过

| RELRO 级别 | 可写目标 | 绕过方式 |
|---|---|---|
| 无 | `.got`、`.got.plt`、`.dynamic` | 直接覆写 GOT |
| Partial | `.got.plt`（延迟绑定条目） | 覆写延迟绑定函数的 GOT |
| Full | GOT 中无可写项 | `__malloc_hook`（2.34 之前）、`_IO_FILE`、`exit_funcs`、栈、`.fini_array` |

### Full RELRO 替代目标矩阵

| 目标 | glibc 版本 | 所需信息 | 覆写长度 | 触发方式 |
|---|---|---|---|---|
| `__malloc_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 malloc（带大格式串的 printf） |
| `__free_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 free |
| `__realloc_hook` | < 2.34 | libc 基址 | 8 字节 | 任意 realloc |
| `_IO_list_all` | 任意 | libc 基址 | 8 字节 | exit / abort |
| `_IO_FILE vtable` | 任意（绕过方式随版本变化） | libc 基址 + 堆 | 8 字节 + 伪造 vtable | I/O 操作或 exit |
| `__exit_funcs` | 任意 | libc 基址 + pointer guard | 8 字节（已混淆） | exit() |
| `TLS_dtor_list` | ≥ 2.34 | TLS 地址 + pointer guard | 8 字节（已混淆） | 线程退出 / exit() |
| `.fini_array` | 可写时 | 二进制基址 | 8 字节 | 程序正常退出 |
| `_dl_fini` link_map | 任意 | ld.so 基址 | 多个字段 | exit() |
| 栈返回地址 | 始终可用 | 栈地址 | 8 字节 | 函数返回 |
## 2. 组合保护场景

### 场景：NX + ASLR + Canary + Partial RELRO（典型 CTF）

```
1. 通过格式化字符串或信息泄露获取 canary
2. 通过格式化字符串或 PLT 泄露（puts@GOT）获取 libc 地址
3. 构造 ROP 链：pop_rdi → "/bin/sh" → system（ret2libc）
4. 溢出布局：[填充][canary][saved_rbp][ROP 链]
```

### 场景：NX + ASLR + Canary + Full RELRO + PIE

```
1. 格式化字符串（多次写入）：泄露 canary + PIE 基址 + libc 基址
2. 无法覆写 GOT（Full RELRO）→ 改为攻击 __malloc_hook 或 _IO_FILE
3. 第二次格式化字符串或溢出：写入目标地址
4. 触发：调用 malloc（针对 __malloc_hook）或 exit（针对 _IO_FILE）
```

### 场景：NX + ASLR + 无 Canary + 无 PIE + Partial RELRO（入门 CTF）

```
1. 无 canary → 直接溢出覆盖返回地址
2. 无 PIE → 二进制地址已知 → PLT/GOT 地址固定
3. 泄露 libc：溢出 → puts@plt(puts@GOT) → 泄露 → 回到 main
4. 第二次溢出：system("/bin/sh") 或 one_gadget
```

### 场景：静态二进制 + NX + Canary + ASLR

```
1. 没有 libc（静态链接）→ 无法 ret2libc
2. 需要绕过 canary → 利用现有原语泄露
3. SROP：用 sigreturn 设置全部寄存器 → execve("/bin/sh", NULL, NULL)
4. 或者：ret2dlresolve 不适用（静态）→ 依靠大二进制中的 ROP gadget
```## 3. 编译选项参考

| 保护 | 启用选项 | 禁用选项 |
|---|---|---|
| Canary | `-fstack-protector-all` | `-fno-stack-protector` |
| NX | 默认开启（`-z noexecstack`） | `-z execstack` |
| PIE | `-pie`（现代 gcc 默认开启） | `-no-pie` |
| Partial RELRO | `-Wl,-z,relro`（默认） | `-Wl,-z,norelro` |
| Full RELRO | `-Wl,-z,relro,-z,now` | 省略 `-z,now` |
| FORTIFY | `-D_FORTIFY_SOURCE=2 -O2` | 省略该选项 |
| ASLR | 内核：`echo 2 > /proc/sys/kernel/randomize_va_space` | `echo 0 > ...` |

### QEMU/GDB 测试选项

```bash
# 关闭所有保护以便测试
gcc -fno-stack-protector -z execstack -no-pie -Wl,-z,norelro -o vuln vuln.c
# 关闭 ASLR 便于调试
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
# 或仅对单进程：
setarch $(uname -m) -R ./vuln
```## 4. 保护之间的相互影响

| 保护 A | 保护 B | 叠加效果 |
|---|---|---|
| ASLR | PIE | 代码与数据同时随机化 → 需要两次泄露（或使用相对偏移） |
| Full RELRO | glibc ≥ 2.34 | GOT 与 hook 均不可用 → 只剩 _IO_FILE 或 exit_funcs 可作为目标 |
| Canary | ASLR | 利用前必须同时泄露 canary 与 libc 基址 |
| NX | ASLR | 需要 ROP 链，但 gadget 地址未知 → 必须先泄露 |
| CET | Full RELRO | ROP 被阻断 + GOT 被阻断 → 只能走纯数据攻击 |
| FORTIFY | Canary | 格式化字符串受限 + 栈溢出会被检测 → 优先走堆路径 |
## 5. 快速查询："我有 X，我要 Y"

| 我具备 | 我需要 | 路径 |
|---|---|---|
| 仅有格式化字符串 | RCE | 泄露 canary + libc → 覆写 GOT（printf→system）或 hook |
| 仅栈溢出（无泄露） | RCE | ret2dlresolve 或 SROP（无需了解 ASLR） |
| 栈溢出 + 格式化字符串 | RCE | 泄露全部信息 → 经典 ROP 链 |
| 仅堆溢出 | RCE | 堆利用 → 泄露 libc → 覆写 hook/_IO_FILE → 触发 |
| 仅越界读 | 泄露 | 读 GOT 条目 → libc 基址；读栈 → canary + PIE |
| 任意写（无泄露） | RCE | 部分覆写：把 .got.plt 低位字节改为 win 函数地址 |
| 任意写 + libc 泄露 | RCE | 将 one_gadget 写入 hook（2.34 之前）或使用 FSOP（任意版本） |
