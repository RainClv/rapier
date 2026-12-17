---
name: code-obfuscation-deobfuscation
description: >-
  代码混淆与反混淆——逆向被垃圾代码保护的二进制时用。
category: pwn
layer: technique
tags: [technique, pwn, code, obfuscation, deobfuscation]
---

# 技能：代码混淆与反混淆 — 专家分析剧本

> **加载判据**：用于识别、分类和攻破原生二进制文件中代码混淆的专家技术。

## 1. 垃圾代码与不透明谓词

### 1.1 垃圾代码插入

永不改变程序输出的死代码，用于增加分析时间。

**识别**：
- 写入寄存器/内存但此后从不读取的指令
- 返回值被丢弃且无副作用的函数调用
- 边界不变、计算结果未被使用的循环

**移除策略**：
1. 计算 def-use 链（IDA/Ghidra 数据流分析）
2. 将没有下游用途的指令标记为死代码
3. 验证移除不会改变程序行为（trace 对比）

### 1.2 不透明谓词

条件恒为真或恒为假，但这一点并不明显的条件分支。

| 类型 | 示例 | 恒为 |
|---|---|---|
| 算术 | `x² ≥ 0` | 真 |
| 数论 | `x*(x+1) % 2 == 0` | 真（连续整数之积） |
| 基于指针 | `ptr == ptr` after aliasing | 真 |
| 基于哈希 | `CRC32(constant) == known_value` | 真 |

**反混淆**：
- 抽象解释：证明条件为常量
- 符号执行：Z3 证明 `∀x: predicate(x) = True`
- 模式匹配：识别已知的不透明谓词家族
- 动态：跟踪并观察该分支从不执行 / 总是执行

```python
import z3

x = z3.BitVec("x", 32)
s = z3.Solver()
s.add(x * (x + 1) % 2 != 0)
print(s.check())  # unsat → 恒为真
```## 2. 自修改代码（SMC）

运行时代码打补丁：加密的代码在执行前才被解密。

### 2.1 XOR 解密循环（最常见）

```asm
lea esi, [encrypted_code]
mov ecx, code_length
mov al, xor_key
decrypt_loop:
    xor byte [esi], al
    inc esi
    loop decrypt_loop
    jmp encrypted_code  ; now decrypted
```

### 2.2 分析策略

```
1. 识别解密例程（查找写入 .text 的循环中出现的 XOR/ADD/SUB）
2. 在循环完成后设置断点
3. 在断点处：dump 已解密的内存区域
4. 在 IDA/Ghidra 中重新分析 dump 出的代码
5. 对于多层情况：对每个解密阶段重复上述步骤
```

### 2.3 通过模拟实现自动化脱壳

```python
from unicorn import *
from unicorn.x86_const import *

mu = Uc(UC_ARCH_X86, UC_MODE_32)
mu.mem_map(0x400000, 0x10000)
mu.mem_write(0x400000, binary_code)
mu.emu_start(decrypt_entry, decrypt_end)
decrypted = mu.mem_read(code_start, code_length)
```## 3. 控制流平坦化（CFF）

### 3.1 结构

原本顺序执行的块被转换为一个分发器循环：

```
Original:      A → B → C → D

Flattened:     ┌──────────────────┐
               │   dispatcher     │
               │   switch(state)  │◄─────┐
               ├──────────────────┤      │
               │ case 1: block A  │──────┤
               │ case 2: block B  │──────┤
               │ case 3: block C  │──────┤
               │ case 4: block D  │──────┘
               └──────────────────┘
```

每个块在跳回分发器之前设置 `state = next_state`。

### 3.2 恢复技术

| 技术 | 工具 | 有效性 |
|---|---|---|
| 符号执行 | angr、Triton、miasm | 高 —— 追踪所有状态转换 |
| 基于 trace 的恢复 | Pin/DynamoRIO trace → 重建 CFG | 中 —— 仅覆盖已执行路径 |
| 模式匹配 | 自定义 IDA/Ghidra 脚本 | 中 —— 适用于已知的平坦化器 |
| D-810（IDA 插件） | IDA Pro | 高 —— 专为 CFF 设计 |

### 3.3 符号化去平坦化（angr 方法）

```python
import angr, claripy

proj = angr.Project("./obfuscated")
cfg = proj.analyses.CFGFast()

# Find dispatcher block (highest in-degree basic block)
dispatcher = max(cfg.graph.nodes(), key=lambda n: cfg.graph.in_degree(n))

# 对每个 case 块，用符号方法确定后继
for block in case_blocks:
    state = proj.factory.blank_state(addr=block.addr)
    # ... solve state variable to find real successor
```## 4. MOVFUSCATOR

### 4.1 概念

所有计算都被归约为仅用 `mov` 指令完成（通过内存映射计算表实现图灵完备）。由 Christopher Domas 创建。

### 4.2 识别

- 函数只包含 `mov` 指令（无 add、sub、xor、jmp、call）
- 数据段中存在大型查找表
- 内存映射的标志寄存器

### 4.3 Demovfuscation

| 方法 | 描述 |
|---|---|
| demovfuscator（工具） | 静态分析，从 mov 模式中恢复原始操作 |
| Trace + 污点分析 | 用 Pin/DynamoRIO 运行，对输入打污点，观察计算过程 |
| 符号执行 | 将整个函数视为约束系统 |
## 5. VM 保护（VMProtect / Themida / Code Virtualizer）

### 5.1 VM 架构

```
Protected code → bytecode compiler → custom bytecode
Runtime: VM entry (pushad/pushfd) → fetch → decode → execute → VM exit (popad/popfd)
```

### 5.2 VM 入口点识别

```asm
; 典型的 VMProtect 入口
pushad                    ; save all registers
pushfd                    ; save flags
mov ebp, esp              ; VM stack frame
sub esp, VM_LOCALS_SIZE   ; allocate VM context
mov esi, bytecode_addr    ; bytecode instruction pointer
jmp vm_dispatcher         ; enter VM loop
```

### 5.3 Handler 表提取

```
1. 找到分发器（大型 switch 或通过表进行的间接跳转）
2. 每个 case/entry = 一个 VM handler（实现一个 VM opcode）
3. 通过分析每个 handler 将 handler 地址映射到操作：
   - Handler 从字节码流（esi）读取操作数
   - 对 VM 寄存器/栈执行操作
   - 推进字节码指针
   - 返回分发器
```

### 5.4 去虚拟化方法

| 方法 | 描述 | 工具 |
|---|---|---|
| 手工 handler 映射 | 逆向每个 handler，构建 ISA 规范 | IDA + 脚本 |
| Trace 记录 | 记录所有 handler 执行，重建程序 | REVEN、Pin |
| 符号提升 | 符号执行 handler，提升到 IR | Triton、miasm |
| 模式匹配 | 将 handler 模式匹配到已知 VM 家族 | 自定义脚本 |

### 5.5 VMProtect 特有细节

- 在分发器中使用不透明谓词
- Handler 变异：同一 opcode，每次构建使用不同的 handler 代码
- 多层 VM（VM 中套 VM）
- 集成反调试与完整性校验
## 6. 字符串加密

### 6.1 常见模式

| 模式 | 示例 | 恢复 |
|---|---|---|
| XOR 循环 | `for (i=0; i<len; i++) s[i] ^= key;` | Hook 或模拟 XOR 函数 |
| 栈字符串 | `mov [esp+0], 'H'; mov [esp+1], 'e'; ...` | IDA FLIRT / Ghidra 脚本重组 |
| RC4 加密 | Encrypted blob + RC4 key in binary | 提取 key，离线解密 |
| AES 加密 | Encrypted blob + AES key derived at runtime | 在解密后下 Hook |
| 自定义编码 | Base64 + XOR + reverse | 跟踪解码函数并复现 |

### 6.2 自动化字符串解密

```python
# Ghidra script: find XOR decryption calls, emulate them
from ghidra.program.model.symbol import SourceType

decrypt_func = getFunction("decrypt_string")
refs = getReferencesTo(decrypt_func.getEntryPoint())

for ref in refs:
    call_addr = ref.getFromAddress()
    # extract arguments (encrypted buffer ptr, key, length)
    # 模拟解密，并添加带明文的注释
```## 7. 导入隐藏

### 7.1 GetProcAddress + 哈希查找

```c
FARPROC resolve(DWORD hash) {
    // 遍历 PEB → LDR → InMemoryOrderModuleList
    // 对每个 DLL，遍历导出表
    // 对每个导出名计算哈希，与目标哈希比较
    // 返回匹配的函数指针
}
```

### 7.2 恢复

1. 识别哈希算法（常见：CRC32、djb2、ROR13+ADD）
2. 对所有已知 API 名称计算哈希
3. 构建哈希 → API 名称查找表
4. 在 IDA/Ghidra 中标注解析出的调用

### 7.3 常见哈希算法

| 名称 | 算法 | 使用者 |
|---|---|---|
| ROR13 | `hash = (hash >> 13 \| hash << 19) + char` | Metasploit shellcode |
| djb2 | `hash = hash * 33 + char` | 各种恶意软件 |
| CRC32 | 函数名的标准 CRC32 | 复杂的加壳器 |
| FNV-1a | `hash = (hash ^ char) * 0x01000193` | 现代恶意软件 |
## 8. 反汇编技巧

### 8.1 技术

| 技巧 | 机制 | 修复 |
|---|---|---|
| 重叠指令 | `jmp $+2; db 0xE8`（伪 call 前缀） | 从正确偏移手工重新分析 |
| 未对齐跳转 | 跳到多字节指令的中间 | 强制 IDA 在目标处重新分析 |
| 条件跳转对 | `jz $+5; jnz $+3`（总是跳转，迷惑线性反汇编） | 转换为无条件 jmp |
| 返回地址操纵 | 用 `push addr; ret` 代替 `jmp addr` | 将 push+ret 识别为跳转 |
| 基于异常的流 | 触发异常，真实代码在 handler 中 | 分析异常处理链 |
| Call + add [esp] | `call $+5; add [esp], N; ret`（计算跳转） | 计算实际目标 |

### 8.2 IDA 修复

```
Right-click → Undefine (U)
Right-click → Code (C) at correct offset
Edit → Patch → Assemble (for permanent fix)
```## 9. 决策树

```
Obfuscated binary — how to approach?
│
├─ Can you run it?
│  ├─ Yes → Dynamic analysis first
│  │  ├─ 在感兴趣的 API（文件、网络、加密）上下断点
│  │  ├─ 跟踪执行以理解真实行为
│  │  └─ 在运行时 dump 解密后的代码/字符串
│  │
│  └─ No (embedded/firmware/exotic arch) → Static only
│     └─ 根据下面的模式识别混淆类型
│
├─ What does the code look like?
│  │
│  ├─ Giant flat switch/dispatcher loop?
│  │  ├─ State variable drives control flow → CFF
│  │  │  └─ Use D-810 or symbolic deflattening
│  │  └─ Bytecode fetch-decode-execute → VM protection
│  │     └─ 提取 handler，构建反汇编器
│  │
│  ├─ Only mov instructions?
│  │  └─ movfuscator → demovfuscator tool
│  │
│  ├─ XOR/ADD loop writing to .text section?
│  │  └─ SMC → 在解码后下断点，dump
│  │
│  ├─ Impossible conditions in branches?
│  │  └─ Opaque predicates → Z3 proving or pattern removal
│  │
│  ├─ Disassembly looks wrong / functions overlap?
│  │  └─ 反汇编 → 在正确偏移处重新分析
│  │
│  ├─ No readable strings?
│  │  └─ 字符串加密 → Hook 解密函数或模拟执行
│  │
│  ├─ No imports in IAT?
│  │  └─ 导入隐藏 → 识别哈希，构建查找表
│  │
│  └─ pushad/pushfd → complex code → popad/popfd?
│     └─ VM protector entry/exit → full VM analysis
│
└─ What tool to use?
   ├─ Known protector (VMProtect/Themida) → specific deprotection guide
   ├─ Custom obfuscation → combine: IDA scripting + Triton + manual
   ├─ CTF challenge → angr symbolic execution often fastest
   └─ Malware analysis → dynamic (debugger + API monitor) first
```## 10. 工具箱

| 工具 | 用途 | 最适合 |
|---|---|---|
| IDA Pro + Hex-Rays | 反汇编、反编译、脚本 | 全能分析 |
| Ghidra | 免费替代方案，支持脚本（Java/Python） | 预算友好的逆向 |
| D-810（IDA 插件） | 自动化 CFF 去平坦化 | OLLVM 风格混淆 |
| miasm | 基于 IR 的分析框架 | 符号化反混淆 |
| Triton | 动态符号执行 | 不透明谓词求解、CFF |
| REVEN | 全系统 trace 记录与回放 | VM 保护器分析 |
| demovfuscator | movfuscator 逆向 | 仅含 mov 的二进制 |
| x64dbg + 插件 | 带脚本的动态分析 | Windows 逆向 |
| Unicorn Engine | CPU 模拟 | SMC 脱壳、shellcode |
| Capstone | 反汇编库 | 自定义工具开发 |
| IDA FLIRT | 函数签名匹配 | 在去符号二进制中识别库代码 |
| Binary Ninja | 带 MLIL/HLIL 的替代反汇编器 | 自动化分析 |
