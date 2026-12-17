---
name: anti-debugging-techniques
description: >-
  反调试检测与绕过——逆向检测 ptrace 调试器的保护二进制时用。
category: pwn
layer: technique
tags: [technique, pwn, anti, debugging]
---

# 反调试技术 — 检测与绕过剧本

> Linux 与 Windows 反调试：ptrace、PEB、NtQueryInformationProcess、时序、信号、TLS 回调、VEH 及对应绕过。注意用户态 vs 内核态检测的区别及正确 patch 策略。

## 0. 相关路由
- [code-obfuscation-deobfuscation](../code-obfuscation-deobfuscation/SKILL.md) — 二进制还用控制流平坦化、VM 保护或字符串加密时
- [vm-and-bytecode-reverse](../vm-and-bytecode-reverse/SKILL.md) — 反调试位于自定义 VM 分发器内部时
- [symbolic-execution-tools](../symbolic-execution-tools/SKILL.md) — 想完全用符号执行跳过反调试检查时
进阶：[ANTI_DEBUG_MATRIX.md](./ANTI_DEBUG_MATRIX.md) 技术×OS×检测×绕过交叉矩阵、可靠性评级、工具兼容性。
快速绕过选择：
| 检测类别 | 首选绕过 | 备选 |
|---|---|---|
| 基于 ptrace（Linux） | LD_PRELOAD hook ptrace()→返回 0 | 内核模块隐藏 tracer |
| PEB.BeingDebugged（Windows） | Patch fs:[0x30]+0x2 处 PEB 字节 | ScyllaHide 自动 patch |
| 时序检查（rdtsc） | rdtsc 后下条件断点修正寄存器 | Frida hook rdtsc 返回 |
| IsDebuggerPresent | NOP 该调用 / hook 返回 0 | x64dbg 内置隐藏 |
| INT 2D / UD2 异常 | 设置 VEH 优雅处理 | TitanHide 驱动 |

## 1. Linux 反调试
1.1 ptrace(PTRACE_TRACEME)：自我附加，已有调试器则失败返回 -1。
```c
if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {
    exit(1); // debugger detected
}
```
绕过：LD_PRELOAD shim `long ptrace(int r, ...) { return 0; }`；二进制 patch（NOP ptrace 或改返回值检查）；GDB `catch syscall ptrace` → 返回时改 `$rax=0`；内核模块 hook `sys_ptrace`。
1.2 TracerPid：`fopen("/proc/self/status")` 解析 TracerPid，非零→已附加。绕过：/proc/self 挂 FUSE，或 hook fopen/fread 把 TracerPid 过滤为 0。
1.3 时序检查（rdtsc / clock_gettime）：
```asm
rdtsc
mov ebx, eax       ; save low 32 bits
; ... protected code ...
rdtsc
sub eax, ebx
cmp eax, 0x1000    ; threshold
ja  debugger_detected
```
绕过：第二个 rdtsc 后设硬件断点改 eax 通过比较；或 Frida 替换计时函数。
1.4 信号检测（SIGTRAP）：
```c
volatile int caught = 0;
void handler(int sig) { caught = 1; }
signal(SIGTRAP, handler);
raise(SIGTRAP);
if (!caught) exit(1); // debugger swallowed the signal
```
调试器附加时 SIGTRAP 被消耗不达处理函数。绕过：GDB `handle SIGTRAP nostop pass`。
1.5 /proc/self/maps：`fopen("/proc/self/maps")` 扫描 frida、LD_PRELOAD 字符串。绕过：hook fopen 返回过滤版本，或重命名 Frida agent 库。
1.6 环境变量检查：查 LD_PRELOAD、LINES、COLUMNS（GDB 终端设置）等。绕过：启动前 unset，或 hook getenv()。

## 2. Windows 反调试
2.1 IsDebuggerPresent / CheckRemoteDebuggerPresent：
```c
if (IsDebuggerPresent()) ExitProcess(1);
BOOL debugged = FALSE;
CheckRemoteDebuggerPresent(GetCurrentProcess(), &debugged);
if (debugged) ExitProcess(1);
```
绕过：hook `kernel32!IsDebuggerPresent` 返回 0，或 patch PEB。
2.2 PEB 标志：
| 字段 | 偏移（x64） | 被调试时 | 正常 |
|---|---|---|---|
| BeingDebugged | PEB+0x02 | 1 | 0 |
| NtGlobalFlag | PEB+0xBC | 0x70（FLG_HEAP_*） | 0 |
| ProcessHeap.Flags | Heap+0x40 | 0x40000062 | 0x00000002 |
| ProcessHeap.ForceFlags | Heap+0x44 | 0x40000060 | 0 |
```asm
mov rax, gs:[0x60]    ; PEB
movzx eax, byte [rax+0x02]  ; BeingDebugged
test eax, eax
jnz debugger_detected
```
绕过：四个字段全部清零，ScyllaHide 自动完成。
2.3 NtQueryInformationProcess：
| InfoClass | 值 | 被调试时返回 |
|---|---|---|
| ProcessDebugPort | 0x07 | 非零端口 |
| ProcessDebugObjectHandle | 0x1E | 有效句柄 |
| ProcessDebugFlags | 0x1F | 0（取反！） |
绕过：hook `ntdll!NtQueryInformationProcess` 按 info class 返回干净值。
2.4 硬件断点检测：
```c
CONTEXT ctx;
ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
GetThreadContext(GetCurrentThread(), &ctx);
if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
    ExitProcess(1);
```
绕过：hook GetThreadContext 把 DR0–DR3 清零，或提前 `NtSetInformationThread(ThreadHideFromDebugger)`。
2.5 INT 2D / INT 3 / UD2 异常：INT 2D 无调试器触发 STATUS_BREAKPOINT，有调试器跳过一个字节。
```asm
xor eax, eax
int 2dh
nop          ; debugger may skip this byte
; ... divergent execution path ...
```
绕过：VEH 中处理，或 patch 该中断指令。
2.6 TLS 回调：在 main()/WinMain() 之前执行，先于调试器初始断点。绕过：x64dbg 启用 "Break on TLS Callbacks"；WinDbg `sxe ld` 模块加载中断。
2.7 NtSetInformationThread(ThreadHideFromDebugger)：
```c
NtSetInformationThread(GetCurrentThread(), ThreadHideFromDebugger, NULL, 0);
```
调用后线程对调试器不可见（断点/单步静默失效）。绕过：ThreadInfoClass==0x11 时 hook 为空操作。
2.8 基于 VEH：注册 Vectored Exception Handler 检查 EXCEPTION_RECORD 中调试器特有行为（单步标志、调试器语义的 guard page 违规）。绕过：确保异常链行为与未被调试时完全一致。

## 3. 高级多层技术
3.1 自我调试（fork + ptrace）：子进程 ptrace 附加父进程，已有外部调试器则失败。
```c
pid_t child = fork();
if (child == 0) {
    if (ptrace(PTRACE_ATTACH, getppid(), 0, 0) == -1)
        kill(getppid(), SIGKILL);
    else
        ptrace(PTRACE_DETACH, getppid(), 0, 0);
    _exit(0);
}
wait(NULL);
```
绕过：patch fork() 返回值，或杀掉/分离 watchdog 子进程。
3.2 多进程调试检测：父子互相检查调试状态。绕过：同时附加两进程（GDB follow-fork-mode 或两个调试器）。
3.3 多检查点时序：分散时序检查比较累计漂移，只 patch 一处会失败。绕过：Frida Interceptor.replace 替换所有计时源（rdtsc、clock_gettime、QueryPerformanceCounter）返回可控值。
3.4 Nanomite / INT3 patch：条件跳转替换为 INT3(0xCC)，父调试器处理每个 INT3 求值条件设子进程 EIP。绕过：跟踪 INT3 处理逻辑重建跳转表再 patch。

## 4. 对抗工具
| 工具 | 平台 | 能力 |
|---|---|---|
| ScyllaHide | Windows（x64dbg/IDA/OllyDbg） | 自动 patch PEB、hook NtQuery*、隐藏线程、修正时序 |
| TitanHide | Windows（内核驱动） | 内核级隐藏，对抗所有用户态检查 |
| Frida | 跨平台 | 脚本 hook 任意函数、伪造时序 |
| LD_PRELOAD shims | Linux | 加载时替换 ptrace、getenv、fopen |
| GDB scripts | Linux | catch syscall、条件断点、寄存器修正 |
| Qiling | 跨平台 | 全系统模拟，绕过所有硬件检查 |

## 5. 系统化绕过方法论
1) 静态分析识别反调试调用：搜 ptrace、IsDebuggerPresent、NtQuery、rdtsc、GetTickCount、SIGTRAP、INT 2D、TLS directory entries。
2) 分类每个检查：基于 API→hook/patch 调用；基于标志→patch PEB/proc 字段；基于时序→伪造时间源；基于异常→正确转发/处理；多进程→同时处理两进程。
3) 应用绕过（顺序重要）：① Load ScyllaHide / 设 LD_PRELOAD（覆盖 80% 检查）② 处理 TLS 回调（main 前中断）③ patch 剩余自定义检查（Frida/二进制）④ 验证：带断点运行确认无提前退出。
4) 验证完整性：在 ExitProcess/exit/_exit 下断点，意外命中→遗漏某检查→从退出调用处回溯。

## 6. 判据速查（原决策树）
- main 前立即崩溃 → TLS 回调反调试 → 启用 TLS 回调中断。
- 启动时崩溃 → Linux 查 ptrace(TRACEME)→LD_PRELOAD hook/NOP patch；Windows 查 IsDebuggerPresent/PEB→ScyllaHide 或手工 patch。
- 执行一段时间后崩溃：崩溃点固定→基于 API（NtQueryInformationProcess→hook 返回值；/proc/self/status→过滤 TracerPid；硬件断点→hook GetThreadContext）；崩溃点不固定→基于时序（hook rdtsc/QueryPerformanceCounter）；命中断点时崩溃→基于异常（INT 2D/INT 3→VEH 处理；SIGTRAP→GDB handle pass）。
- 调试器静默失去控制 → ThreadHideFromDebugger → hook NtSetInformationThread。
- 子进程检测并杀死父进程 → 自我调试(fork+ptrace) → patch fork() 或同时处理两进程。
- 应用所有基础绕过仍被检测 → 多层/自定义检查 → Frida 全面 API hook、Qiling 全系统模拟、跟踪所有 exit/abort 调用找出剩余检查。

## 7. CTF 与真实世界模式
常见 CTF 模式：
| 模式 | 频率 | 快速绕过 |
|---|---|---|
| 单个 ptrace(TRACEME) | 很常见 | LD_PRELOAD 一行命令 |
| IsDebuggerPresent + NtGlobalFlag | 常见 | ScyllaHide |
| 循环中 rdtsc 时序 | 中等 | patch 比较阈值 |
| signal(SIGTRAP)+raise | 中等 | GDB 信号转发 |
| fork+ptrace watchdog | 罕见但棘手 | 杀子进程或 patch fork |
| Nanomite INT3 替换 | 罕见（高级） | 重建跳转表 |
真实世界保护器：
| 保护器 | 主要反调试手段 | 推荐工具 |
|---|---|---|
| VMProtect | PEB + 时序 + 驱动级 | TitanHide + ScyllaHide |
| Themida | 多层 PEB + SEH + 时序 | ScyllaHide + 手工 patch |
| Enigma Protector | IsDebuggerPresent + CRC | x64dbg + ScyllaHide |
| UPX（定制） | 通常没有（只加壳） | 标准脱壳 |
| 自定义（恶意软件） | 差异很大 | Frida + Qiling 分析 |

## 8. 快速参考
Linux 一行命令：
```bash
echo 'long ptrace(int r, ...) { return 0; }' > /tmp/ap.c
gcc -shared -o /tmp/ap.so /tmp/ap.c
LD_PRELOAD=/tmp/ap.so ./target
```
GDB：
```text
(gdb) catch syscall ptrace
(gdb) commands
> set $rax = 0
> continue
> end
```
Frida 反调试绕过（跨平台）：
```javascript
Interceptor.replace(
  Module.getExportByName('kernel32.dll', 'IsDebuggerPresent'),
  new NativeCallback(() => 0, 'int', [])
);
Interceptor.replace(
  Module.getExportByName(null, 'ptrace'),
  new NativeCallback(() => 0, 'long', ['int', 'int', 'pointer', 'pointer'])
);
Interceptor.attach(Module.getExportByName(null, 'clock_gettime'), {
  onLeave(retval) {
    // manipulate timespec to hide debugger delay
  }
});
```
x64dbg ScyllaHide 配置：1) 插件→ScyllaHide→选项 2) 勾选 PEB BeingDebugged、NtGlobalFlag、HeapFlags 3) 勾选 NtQueryInformationProcess（所有 class）4) 勾选 NtSetInformationThread（HideFromDebugger）5) 勾选 GetTickCount、QueryPerformanceCounter 6) 应用→重启调试会话。
