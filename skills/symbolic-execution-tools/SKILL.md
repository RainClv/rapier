---
name: symbolic-execution-tools
description: >-
  逆向/CTF 中需要符号执行与约束求解（如 angr/Z3）定位可达路径、求解输入时用。
category: pwn
layer: technique
tags: [technique, pwn, symbolic, execution, tools]
---

# 技能：符号执行工具 —— 专家分析剧本

> **加载判据**：使用 angr、Z3 和 Unicorn Engine 的专家级符号执行技术。

## 1. angr —— 核心概念

### 1.1 流程

```
Project(binary)
  → Factory.entry_state() / blank_state(addr=)
    → SimulationManager(state)
      → explore(find=target, avoid=bad)
        → found[0].solver.eval(symbolic_var)
```

### 1.2 基本设置

```python
import angr
import claripy

proj = angr.Project("./challenge", auto_load_libs=False)

# 入口状态：从程序入口点开始
state = proj.factory.entry_state()

# 空白状态：从任意地址开始
state = proj.factory.blank_state(addr=0x401000)

# 完整初始化状态：带命令行参数
state = proj.factory.full_init_state(args=["./challenge", arg1_sym])

simgr = proj.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=[0x401300])

if simgr.found:
    found = simgr.found[0]
    solution = found.solver.eval(symbolic_input, cast_to=bytes)
    print(f"Solution: {solution}")
```

### 1.3 符号变量（claripy）

```python
# 位向量（固定大小整数）
sym_input = claripy.BVS("input", 64)  # 64 位符号
sym_byte = claripy.BVS("byte", 8)  # 8 位符号
sym_buf = claripy.BVS("buffer", 8 * 32)  # 32 字节缓冲区

# 具体位向量
concrete = claripy.BVV(0x41, 8)  # 具体值 0x41

# 约束
state.solver.add(sym_input > 0)
state.solver.add(sym_input < 100)
state.solver.add(sym_byte >= 0x20)  # 可打印 ASCII
state.solver.add(sym_byte <= 0x7E)

# 求值
value = state.solver.eval(sym_input)
all_values = state.solver.eval_upto(sym_input, 10)  # 最多 10 个解
```

### 1.4 符号化 stdin

```python
flag_len = 32
sym_stdin = claripy.BVS("stdin", 8 * flag_len)

state = proj.factory.entry_state(stdin=sym_stdin)

# 约束为可打印 ASCII
for i in range(flag_len):
    byte = sym_stdin.get_byte(i)
    state.solver.add(byte >= 0x20)
    state.solver.add(byte <= 0x7E)
```

### 1.5 Hook 函数

```python
# 按地址 Hook（跳过原代码的 N 字节）
@proj.hook(0x401100, length=5)
def skip_check(state):
    state.regs.eax = 1  # 强制成功

# SimProcedure：替换库函数
class MyStrcmp(angr.SimProcedure):
    def run(self, s1, s2):
        return claripy.If(
            self.state.memory.load(s1, 32) == self.state.memory.load(s2, 32),
            claripy.BVV(0, 32),
            claripy.BVV(1, 32),
        )

proj.hook_symbol("strcmp", MyStrcmp())

# Hook 常见的问题函数
proj.hook_symbol("printf", angr.SIM_PROCEDURES["libc"]["printf"]())
proj.hook_symbol("scanf", angr.SIM_PROCEDURES["libc"]["scanf"]())
proj.hook_symbol("puts", angr.SIM_PROCEDURES["libc"]["puts"]())
```

### 1.6 内存操作

```python
# 读取内存（支持符号化）
data = state.memory.load(addr, size)  # 返回 BV
data_concrete = state.solver.eval(data, cast_to=bytes)

# 写入内存
state.memory.store(addr, claripy.BVV(0x41, 8))
state.memory.store(addr, sym_buf)

# 读/写寄存器
rax = state.regs.rax
state.regs.rdi = claripy.BVV(0x1000, 64)
```## 2. Z3 约束求解

### 2.1 核心 API

```python
from z3 import *

# 类型（Sort）
x = BitVec("x", 32)  # 32 位位向量
y = Int("y")  # 任意精度整数
b = Bool("b")  # 布尔

# 求解器
s = Solver()
s.add(x + y == 42)
s.add(x > 0)
s.add(y > 0)

if s.check() == sat:
    m = s.model()
    print(f"x = {m[x]}, y = {m[y]}")
```

### 2.2 常见 CTF 模式

```python
# 序列号校验：每个字符满足约束
key = [BitVec(f"k{i}", 8) for i in range(16)]
s = Solver()
for k in key:
    s.add(k >= 0x30, k <= 0x7A)  # 近似字母数字

# XOR 密钥恢复
plaintext = b"known_plaintext"
ciphertext = b"\x12\x34..."
key_byte = BitVec("key", 8)
s = Solver()
for p, c in zip(plaintext, ciphertext):
    s.add(p ^ key_byte == c)

# 线性方程组（模运算）
a, b, c = BitVecs("a b c", 32)
s = Solver()
s.add(3 * a + 5 * b + 7 * c == 0x12345678)
s.add(2 * a + 4 * b + 6 * c == 0xDEADBEEF)
s.add(a ^ b ^ c == 0xCAFEBABE)
```

### 2.3 优化

```python
from z3 import Optimize

opt = Optimize()
x = BitVec("x", 32)
opt.add(x > 0)
opt.add(x < 1000)
opt.minimize(x)  # 求满足条件的最小值
opt.check()
print(opt.model())
```## 3. Unicorn Engine —— 代码模拟

### 3.1 基本设置

```python
from unicorn import *
from unicorn.x86_const import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

mu = Uc(UC_ARCH_X86, UC_MODE_64)

CODE_ADDR = 0x400000
STACK_ADDR = 0x7FFF0000
STACK_SIZE = 0x10000

mu.mem_map(CODE_ADDR, 0x10000)
mu.mem_map(STACK_ADDR, STACK_SIZE)

mu.mem_write(CODE_ADDR, code_bytes)
mu.reg_write(UC_X86_REG_RSP, STACK_ADDR + STACK_SIZE - 0x1000)
mu.reg_write(UC_X86_REG_RBP, STACK_ADDR + STACK_SIZE - 0x1000)

mu.emu_start(CODE_ADDR, CODE_ADDR + len(code_bytes))

result = mu.reg_read(UC_X86_REG_RAX)
```

### 3.2 Hook 内存与指令

```python
# Hook 内存访问
def hook_mem(uc, access, address, size, value, user_data):
    if access == UC_MEM_WRITE:
        print(f"Write {value:#x} to {address:#x}")
    elif access == UC_MEM_READ:
        print(f"Read from {address:#x}")

mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_mem)

# Hook 特定指令（用于追踪）
def hook_code(uc, address, size, user_data):
    code = uc.mem_read(address, size)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for insn in md.disasm(bytes(code), address):
        print(f"  {insn.address:#x}: {insn.mnemonic} {insn.op_str}")

mu.hook_add(UC_HOOK_CODE, hook_code)
```

### 3.3 使用场景

| 使用场景 | 方法 |
|---|---|
| 脱壳 shellcode | 映射 shellcode、模拟执行、导出解码后的 payload |
| 解密字符串 | 用受控输入模拟解密函数 |
| 爆破短密钥 | 用不同密钥输入循环模拟 |
| 分析混淆函数 | 模拟函数，观察寄存器/内存状态 |
| 固件代码模拟 | 映射固件内存布局，模拟例程 |
## 4. angr 探索策略

### 4.1 查找/规避```python
simgr.explore(
    find=lambda s: b"Correct" in s.posix.dumps(1),  # stdout 包含 "Correct"
    avoid=lambda s: b"Wrong" in s.posix.dumps(1),  # 避免 "Wrong" 输出
)
```

### 4.2 管理路径爆炸

| 策略 | 实现 |
|---|---|
| 约束输入空间 | 添加约束（可打印、长度限制） |
| 避开死路路径 | 对已知失败地址使用 `avoid=` |
| Hook 复杂函数 | 用简化的 SimProcedure 替换 |
| 限制循环迭代 | `state.options.add(angr.options.LAZY_SOLVES)` |
| 使用 veritesting | `simgr.explore(..., technique=angr.exploration_techniques.Veritesting())` |
| 用 DFS 代替 BFS | `simgr.use_technique(angr.exploration_techniques.DFS())` |
| 每条路径超时 | `simgr.explore(..., num_find=1)` + 超时包装器 |

### 4.3 具体执行 + 符号执行混合

```python
state = proj.factory.entry_state(
    add_options={angr.options.UNICORN}  # 对具体区域使用 Unicorn
)
```

这能大幅加速执行：具体代码通过 Unicorn 原生运行，仅在涉及符号变量时才切换到符号执行。
## 5. 实践工作流

### 5.1 CTF 二进制解题工作流

```
1. 静态分析：识别输入方式、成功/失败条件
   └─ 查找 "Correct" / "Wrong" 字符串 → 获取其交叉引用地址

2. 选择工具：
   ├─ 纯数学（无需二进制）→ Z3
   ├─ 小型二进制、成功/失败明确 → angr explore
   └─ 要模拟特定函数 → Unicorn

3. 设置符号化输入：
   ├─ stdin → claripy.BVS + entry_state(stdin=)
   ├─ argv → full_init_state(args=[...])
   ├─ 文件输入 → SimFile
   └─ 特定内存 → state.memory.store(addr, sym)

4. Hook 有问题的函数：
   ├─ printf/puts → SimProcedure 或空操作
   ├─ scanf → 自定义处理器
   ├─ time/random → 返回具体值
   └─ 反调试 → 完全跳过

5. 探索并提取：
   └─ simgr.explore(find=, avoid=) → solver.eval()
```## 6. 决策树

```
需要解一道逆向题目？
│
├─ 题目是纯数学 / 方程吗？
│  └─ 是 → Z3
│     ├─ 线性方程 → BitVec + Solver
│     ├─ 模运算 → BitVec（天然 mod 2^n）
│     ├─ 布尔逻辑 → Bool + Solver
│     └─ 优化 → Optimize + minimize/maximize
│
├─ 是成功/失败明确的编译后二进制吗？
│  └─ 是 → angr
│     ├─ 通过 stdin 输入 → 符号化 stdin
│     ├─ 通过 argv 输入 → 带符号参数的 full_init_state
│     ├─ 通过文件输入 → SimFile
│     ├─ 路径爆炸 → 添加约束、避开路径、Hook 循环
│     └─ 复杂库调用 → 用 SimProcedure Hook
│
├─ 需要模拟特定函数/区域吗？
│  └─ 是 → Unicorn Engine
│     ├─ 解密例程 → 映射代码 + 数据、模拟、读取结果
│     ├─ Shellcode 分析 → 映射 shellcode、Hook 系统调用
│     └─ 密钥扩展 → 用不同输入模拟
│
├─ 需要分析固件 / 特殊架构吗？
│  └─ 是 → Qiling（带操作系统支持的全系统模拟）
│
├─ 二进制有 VM 保护？
│  └─ 用 angr 分析 handler + 用 Z3 求解字节码约束
│
└─ 以上都行不通？
   ├─ 组合：Unicorn 处理具体区域 + Z3 处理约束
   ├─ 用调试器手动逆向
   └─ 侧信道方法（时序、硬件功耗分析）
```## 7. 常见陷阱与修复

| 问题 | 原因 | 修复 |
|---|---|---|
| angr 永久卡住 | 循环中路径爆炸 | 对回边添加 `avoid=`，或 Hook 该循环 |
| Z3 返回 `unknown` | 非线性约束过于复杂 | 简化、拆分为子问题、使用 `set_param("timeout", 5000)` |
| Unicorn 在系统调用时崩溃 | 系统调用未处理 | Hook 系统调用中断，处理或跳过 |
| angr 结果错误 | 状态初始化不正确 | 验证初始内存布局与实际二进制一致 |
| 符号内存过大 | 无界符号读取 | 尽可能具体化数组索引 |
| SimProcedure 类型错误 | 参数类型不匹配 | 检查调用约定（cdecl 与 fastcall） |
| angr 无法加载二进制 | 缺少库 | 使用 `auto_load_libs=False` + Hook 所需符号 |
## 8. 工具版本与安装

```bash
# angr（Python 3.8+）
pip install angr

# Z3
pip install z3-solver

# Unicorn Engine
pip install unicorn

# Capstone（反汇编，与 Unicorn 搭配）
pip install capstone

# Keystone（汇编）
pip install keystone-engine
```
