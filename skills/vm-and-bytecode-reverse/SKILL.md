---
name: vm-and-bytecode-reverse
description: >-
  虚拟机与字节码逆向——CTF 题或受保护软件实现自定义 VM 与专有字节码时用。
category: pwn
layer: technique
tags: [technique, pwn, bytecode, reverse]
---

# 技能：VM 与字节码逆向工程 —— 专家分析剧本

> **AI 加载指令**：逆向自定义虚拟机与字节码解释器的专家技术。涵盖分派器识别、opcode 映射、自定义 ISA 重建、反汇编器/反编译器编写、迷宫题目以及真实 VM 保护壳分析。基础模型常无法识别取指-译码-执行模式，或试图把 VM 字节码当本地代码分析。

## 0. 相关路由
[code-obfuscation-deobfuscation](../code-obfuscation-deobfuscation/SKILL.md)（商业保护壳 VMProtect/Themida）· [symbolic-execution-tools](../symbolic-execution-tools/SKILL.md)（用 angr 求解 VM 题目）· [anti-debugging-techniques](../anti-debugging-techniques/SKILL.md)（VM 反调试检查）

快速识别：`while(1){switch(bytecode[pc])}`=基于switch的分派器→每个case映射一种操作；表间接跳转 `jmp [table + opcode*8]`=基于表的分派器→dump跳转表分析handler；嵌套if-else链=基于if链的分派器→同switch；以栈push/pop为主=基于栈的VM→识别push/pop/算术；`reg[X]=...`数组操作=基于寄存器的VM→映射寄存器索引；二维网格+方向输入=迷宫题目→提取网格BFS/DFS。

## 1. 自定义 VM 识别
架构组件：字节码程序（数据段）+程序计数器(pc/ip)+寄存器文件/栈+内存/数据区+分派器循环（取指 `opcode = code[pc]`→译码 查找handler→执行 运行handler）。
IDA/Ghidra 签名——Switch 分派器（CTF 最常见）：
```c
while (running) {
    unsigned char op = bytecode[pc++];
    switch (op) {
        case 0x00: /* nop */       break;
        case 0x01: /* push 立即数 */  stack[sp++] = bytecode[pc++]; break;
        case 0x02: /* add */       stack[sp-2] += stack[sp-1]; sp--; break;
        // ...
        case 0xFF: /* halt */      running = 0; break;
    }
}
```
表分派器（更优化）：
```c
typedef void (*handler_t)(vm_ctx_t*);
handler_t handlers[256] = { handle_nop, handle_push, handle_add, ... };

while (running) {
    handlers[bytecode[pc++]](&ctx);
}
```

## 2. 分析方法
1. **找分派器**：循环中大型switch（很多case）；以数据缓冲区字节为索引的函数指针数组；圈复杂度高的单个函数；对数据缓冲区逐字节读取的交叉引用。
2. **映射 Opcode**：每个case/handler确定——Opcode值(case编号/表索引)、操作类型(寄存器/栈修改)、操作数个数(opcode后消耗多少字节)、操作数类型(立即数/寄存器索引/内存地址)、副作用(输出/内存写入/标志位)。
3. **提取字节码**：
```python
import struct

with open("challenge", "rb") as f:
    f.seek(bytecode_offset)
    bytecode = f.read(bytecode_length)

# bytecode = idc.get_bytes(bytecode_addr, bytecode_len)
```
4. **编写反汇编器**：
```python
OPCODES = {
    0x00: ("nop", 0), 0x01: ("push", 1), 0x02: ("pop", 0), 0x03: ("add", 0),
    0x04: ("sub", 0), 0x05: ("xor", 0), 0x06: ("cmp", 0), 0x07: ("jmp", 2),
    0x08: ("je", 2), 0x09: ("jne", 2), 0x0A: ("mov", 2), 0x0B: ("load", 1),
    0x0C: ("store", 1), 0x0D: ("print", 0), 0x0E: ("read", 0), 0xFF: ("halt", 0),
}

def disassemble(bytecode):
    pc = 0
    while pc < len(bytecode):
        op = bytecode[pc]
        if op not in OPCODES:
            print(f"  {pc:04x}: UNKNOWN {op:#04x}")
            pc += 1
            continue
        mnemonic, operand_size = OPCODES[op]
        operands = bytecode[pc + 1 : pc + 1 + operand_size]
        operand_str = " ".join(f"{b:#04x}" for b in operands)
        print(f"  {pc:04x}: {mnemonic:8s} {operand_str}")
        pc += 1 + operand_size

disassemble(bytecode)
```
5. **分析反汇编结果**：识别输入读取(read opcode)、追踪输入到比较的数据流、确定成功/失败条件、提取检查逻辑（通常输入经 XOR/ADD 变换后与常量比较）。

## 3. CTF 常见 VM 模式
基于栈：PUSH imm `[...]→[...,imm]`；POP `[...,a]→[...]`；ADD `[...,a,b]→[...,a+b]`；SUB→a-b；MUL→a*b；XOR→a^b；CMP→(a==b)；JMP addr 无变化；JZ addr `[...,a]→[...]`（栈顶为零跳转）；PRINT 以字符输出栈顶；READ 读字符入栈；HALT 停止。
基于寄存器：MOV r,imm `0x01 RR II II`→reg[R]=imm16；MOV r1,r2 `0x02 R1 R2`→reg[R1]=reg[R2]；ADD `0x03 R1 R2`→+=；SUB `0x04 R1 R2`→-=；XOR `0x05 R1 R2`→^=；CMP `0x06 R1 R2`→flags=compare；JMP `0x07 AA AA`→pc=addr；JE `0x08 AA AA`→相等则pc=addr；LOAD `0x09 RR AA`→reg[R]=mem[addr]；STORE `0x0A AA RR`→mem[addr]=reg[R]；SYSCALL `0x0B`→基于reg[0]的I/O；HALT `0xFF`。
Brainfuck 等价：`>`INC ptr；`<`DEC ptr；`+`INC[ptr]；`-`DEC[ptr]；`.`OUTPUT[ptr]；`,`INPUT[ptr]；`[`JZ forward（为零跳到`]`后）；`]`JNZ back（非零跳回`[`）。

## 4. 迷宫题目
识别：读取方向输入（WASD、方向键、UDLR）；数据段二维数组（墙、路径、起点、终点）；x,y坐标追踪；特定坐标获胜条件。
地图提取：
```python
MAZE_ADDR = 0x601060
WIDTH = 20
HEIGHT = 15

maze = []
for row in range(HEIGHT):
    line = ""
    for col in range(WIDTH):
        cell = bytecode[MAZE_ADDR + row * WIDTH + col - base_addr]
        if cell == 0:
            line += "."  # 路径
        elif cell == 1:
            line += "#"  # 墙
        elif cell == 2:
            line += "S"  # 起点
        elif cell == 3:
            line += "E"  # 终点
        else:
            line += "?"
    maze.append(line)
    print(line)
```
自动求解：
```python
from collections import deque


def solve_maze(maze, start, end):
    """BFS 求解器返回方向字符串。"""
    rows, cols = len(maze), len(maze[0])
    directions = {"U": (-1, 0), "D": (1, 0), "L": (0, -1), "R": (0, 1)}
    queue = deque([(start, "")])
    visited = {start}

    while queue:
        (r, c), path = queue.popleft()
        if (r, c) == end:
            return path

        for name, (dr, dc) in directions.items():
            nr, nc = r + dr, c + dc
            if (
                0 <= nr < rows
                and 0 <= nc < cols
                and maze[nr][nc] != "#"
                and (nr, nc) not in visited
            ):
                visited.add((nr, nc))
                queue.append(((nr, nc), path + name))

    return None


for r, row in enumerate(maze):
    for c, cell in enumerate(row):
        if cell == "S":
            start = (r, c)
        if cell == "E":
            end = (r, c)

solution = solve_maze(maze, start, end)
print(f"Path: {solution}")
```
方向编码：WASD=W/S/A/D；UDLR=U/D/L/R；方向键=↑(0x48)/↓(0x50)/←(0x4B)/→(0x4D)；数字 1/2/3/4；hex opcode 0x01/0x02/0x03/0x04。

## 5. 真实世界 VM 保护壳
VMProtect：1.搜索 pushad/pushfd 找 VM 入口 2.识别 VM 上下文结构（寄存器、标志位、字节码指针）3.定位 handler 表（不透明谓词混淆）4.对每个 handler：去垃圾代码/不透明谓词→识别核心操作→记录语义 5.指令级 trace 追踪字节码执行 6.从 trace 重建原始代码。
Tigress Obfuscator（学术型，保护层数可配置）：单分派VM=标准handler提取；拆分handler=分散在多个函数；嵌套VM=外层handler调用内层VM；加密字节码=每次取指前动态解密；多态handler=每次构建同一操作用不同代码。
保护壳：VMProtect（表+不透明谓词，高）；Themida/Code Virtualizer（类CISC，handler集很大，高）；Tigress（可配置学术型，中-高）；自定义 CTF VM（简单switch，低-中）；Movfuscator（全mov计算，中）。

## 6. 工具
IDA Pro（识别分派器、逆handler；F5/xref）；Ghidra（Sleigh 处理器模块，为 VM ISA 写自定义处理器）；angr（VM 符号执行，整个 VM 视为约束系统）；Pin/DynamoRIO（动态插桩，记录 opcode handler 序列）；REVEN（全系统 trace 回放）；Unicorn（模拟 VM 执行，快速 handler 模拟）；Miasm（基于 IR，handler 提升到 IR）；自定义 Python（反汇编器/反编译器）。
Ghidra Sleigh 处理器模块：
```
define space ram      type=ram_space      size=2  default;
define space register type=register_space  size=1;

define register offset=0 size=1 [ R0 R1 R2 R3 FLAGS PC SP ];

define token opcode(8)
    op = (0,7)
;

::NOP    is op=0x00 { }
::PUSH   imm is op=0x01; imm { SP = SP - 1; *[ram]:1 SP = imm; }
::POP    is op=0x02 { SP = SP + 1; }
::ADD    is op=0x03 { local a = *[ram]:1 (SP+1); *[ram]:1 (SP+1) = a + *[ram]:1 SP; SP = SP + 1; }
```

## 7. 判据（原决策树改紧凑）
- 识别分派器→switch/表/if链：opcode<20=简单CTF VM（基于栈→映射push/pop/算术；基于寄存器→映射mov/add/cmp；写反汇编器→分析程序→求解）；opcode 50+=商业保护壳（已知→专门脱壳工具；自定义→追踪执行+handler模式匹配）。
- 无明确分派器：全mov=movfuscator；字节码加密→找解密逻辑解码dump；handler拆分→追踪执行找它们。
- 迷宫题目→提取网格→识别方向编码→BFS/DFS最短路径→转换为期望输入格式。
- VM 输入校验：输入空间小→Unicorn 模拟爆破；格式已知→angr 约束求解；检查复杂→写反汇编器分析检查逻辑。
- 多层 VM→先分析外层→提取内层字节码→重复分析；可考虑符号执行直接处理嵌套。

## 8. CTF 解题工作流
1.运行二进制理解 I/O（期望什么输入？成功/失败输出什么？）→2.IDA/Ghidra 找主循环（带switch或间接跳转的while/for）→3.识别 VM 组件（字节码位置、PC/IP变量、寄存器/栈、I/O handler）→4.映射所有 opcode 创建 ISA 规范（编号、操作、操作数）→5.Python 写反汇编器输出可读汇编→6.分析反汇编程序（找输入读取→追踪变换→找期望值比较→逆向变换）→7.求解（简单XOR/ADD手工逆向；复杂→Z3约束；迷宫→提取网格寻路）。
