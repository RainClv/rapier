# 反调试技术 × OS × 检测 × 绕过 — 综合矩阵

> **加载判据**：当需要反调试技术的完整交叉参考——包括其操作系统适用性、检测方法、绕过工具、可靠性评级与误报说明——时加载本文。
## 1. LINUX 反调试矩阵

| # | 技术 | 检测方法 | 可靠性 | 绕过方法 | 绕过工具 | 误报 |
|---|---|---|---|---|---|---|
| L1 | `ptrace(PTRACE_TRACEME)` | 自附加；若已被跟踪则失败 | 高 | `LD_PRELOAD` 垫片、NOP 补丁、GDB `catch syscall` | GDB、gcc | 无 — 确定性判断 |
| L2 | `/proc/self/status` TracerPid | 读取 TracerPid 字段；非零即表示被跟踪 | 高 | Hook `fopen`/`fread`、FUSE 挂载、替换字符串 | Frida、LD_PRELOAD | 容器环境可能产生痕迹 |
| L3 | `/proc/self/maps` 扫描 | 搜索调试器/插桩库 | 中 | 通过 hook 过滤 maps 输出、重命名 agent 库 | Frida（重命名 gadget.so） | 安全工具可能触发 |
| L4 | `rdtsc` 计时 | 测量两点之间的周期计数差 | 中 | 在断点处修正寄存器、hook 计时来源 | GDB 脚本、Frida | 高 CPU 负载会导致误报 |
| L5 | `clock_gettime` 计时 | 类似 rdtsc，但通过系统调用 | 中 | Hook `clock_gettime`，返回受控值 | Frida、LD_PRELOAD | 系统负载波动 |
| L6 | `SIGTRAP` 处理器 | 安装处理器并 raise SIGTRAP；调试器会吞掉该信号 | 高 | GDB：`handle SIGTRAP nostop pass` | GDB | 无 |
| L7 | `SIGSTOP`/`SIGCONT` 自发信号 | 向自身发送 SIGSTOP，测量调试器是否介入 | 低 | 正确转发信号 | GDB 信号处理 | 罕见 |
| L8 | Fork + ptrace 看门狗 | 子进程附加到父进程；若存在调试器则失败 | 高 | 杀掉子进程、修补 fork、双向附加 | GDB（follow-fork-mode） | 无 |
| L9 | `LD_PRELOAD` 环境检查 | `getenv("LD_PRELOAD")` | 低 | 取消设置环境变量、hook `getenv` | Shell、Frida | 合法使用 LD_PRELOAD |
| L10 | 父进程 PID 检查 | `getppid()` — 期望是 init/shell 而非调试器 | 低 | 正常从 shell 启动、hook `getppid` | Frida | 终端复用器 |
| L11 | `/proc/self/exe` readlink | 检查二进制路径是否符合预期 | 低 | 符号链接或 hook `readlink` | Shell | 自定义安装路径 |
| L12 | 断点扫描（0xCC） | 扫描 `.text` 中的 `INT3` 字节 | 中 | 仅使用硬件断点 | x86 硬件断点（DR0-DR3） | 数据中存在合法的 0xCC |
| L13 | `prctl(PR_SET_DUMPABLE, 0)` | 阻止启动后的 ptrace 附加 | 中 | Hook `prctl`，保持可转储 | LD_PRELOAD、Frida | 无 |
| L14 | `personality(ADDR_NO_RANDOMIZE)` | 检测 ASLR 是否被禁用（调试器常见设置） | 低 | 调试时保持 ASLR 启用 | GDB（不禁用 ASLR） | 手动禁用 ASLR |
## 2. WINDOWS 反调试矩阵

| # | 技术 | 检测方法 | 可靠性 | 绕过方法 | 绕过工具 | 误报 |
|---|---|---|---|---|---|---|
| W1 | `IsDebuggerPresent` | 读取 `PEB.BeingDebugged` | 高 | 修补 PEB 字节、hook API | ScyllaHide、x64dbg | 无 |
| W2 | `CheckRemoteDebuggerPresent` | 调用 `NtQueryInformationProcess(DebugPort)` | 高 | Hook 底层的 NtQIP | ScyllaHide | 无 |
| W3 | PEB.BeingDebugged | 直接读取 PEB（不调用 API） | 高 | 将 PEB+0x02 处的字节清零 | ScyllaHide、手动修补 | 无 |
| W4 | PEB.NtGlobalFlag（0x70） | 检查 `FLG_HEAP_ENABLE_*` 标志 | 高 | 将 PEB+0xBC 清零 | ScyllaHide | 无 |
| W5 | 堆标志 | `ProcessHeap.Flags` / `ForceFlags` | 高 | 修补堆头 | ScyllaHide | 无 |
| W6 | `NtQueryInformationProcess` DebugPort | InfoClass 0x07 → 若被调试则非零 | 高 | Hook NtQIP，返回 0 | ScyllaHide、Frida | 无 |
| W7 | `NtQueryInformationProcess` DebugObjectHandle | InfoClass 0x1E → 若被调试则句柄有效 | 高 | Hook NtQIP，返回错误 | ScyllaHide | 无 |
| W8 | `NtQueryInformationProcess` DebugFlags | InfoClass 0x1F → 若被调试则为 0（取反！） | 高 | Hook NtQIP，返回 1 | ScyllaHide | 无 |
| W9 | `OutputDebugString` 计时 | 测量 ODS 调用耗时（有调试器时更快） | 中 | Hook ODS 或修正计时 | Frida | 系统负载 |
| W10 | INT 2D | 内核调试中断；字节跳过行为不同 | 高 | 在 VEH 中处理、NOP 补丁 | ScyllaHide、手动 | 无 |
| W11 | INT 3（0xCC） | 断点指令行为 | 中 | 单步跳过、VEH | 调试器内置 | 无 |
| W12 | UD2（#UD 异常） | 非法操作码异常处理方式不同 | 中 | 在 VEH 中处理 | 手动 | 无 |
| W13 | TLS 回调 | 代码在入口点之前执行 | 高 | 在 TLS 回调处下断点 | x64dbg 选项、WinDbg | 无 |
| W14 | `NtSetInformationThread` HideFromDebugger | 线程对调试器不可见 | 高 | Hook NtSIT，将该调用 NOP 掉 | ScyllaHide | 无 |
| W15 | DR 寄存器检查 | `GetThreadContext` 读取 DR0-DR3 | 高 | Hook GTC，将 DRx 清零 | ScyllaHide | 无 |
| W16 | `NtQuerySystemInformation` SystemKernelDebuggerInformation | 检测内核调试器 | 高（内核） | TitanHide（内核驱动） | TitanHide | 无 |
| W17 | VEH 链检查 | 遍历 VEH 列表查找调试器安装的处理器 | 低 | 不从调试器安装 VEH | 手动 | 安全软件的 VEH |
| W18 | `CloseHandle(invalid)` | 有调试器时抛异常；无调试器时返回错误 | 中 | 在 VEH 中处理异常 | ScyllaHide | 无 |
| W19 | `NtClose(invalid)` | 与 CloseHandle 技巧相同，但位于 NT 层 | 中 | Hook NtClose | ScyllaHide | 无 |
| W20 | 基于 SEH 的检测 | 安装 SEH、触发异常、检查处理器是否被调用 | 中 | 确保 SEH 正确派发 | 调试器设置 | 无 |
| W21 | `QueryPerformanceCounter` 计时 | 测量两点之间的计数 | 中 | Hook QPC，伪造差值 | ScyllaHide、Frida | 系统负载 |
| W22 | `GetTickCount` / `GetTickCount64` 计时 | 毫秒级计时检查 | 中 | Hook 并伪造 | ScyllaHide | 系统负载 |
| W23 | `RDTSC` 指令 | 直接读取 CPU 时间戳计数器 | 中 | 修补比较逻辑，或通过 #UD 上的 VEH 进行 hook | Frida（替换代码块） | CPU 频率变化 |
| W24 | 父进程检查 | `NtQueryInformationProcess` → 检查父进程是否为 explorer.exe | 低 | 伪造父进程 PID 或 hook | Frida | 非标准启动器 |
| W25 | 窗口类枚举 | `FindWindow("OLLYDBG")`、`FindWindow("x64dbg")` | 低 | 重命名调试器窗口类 | 调试器插件 | 无 |
| W26 | 进程枚举 | 枚举进程查找已知调试器名称 | 低 | 重命名调试器可执行文件 | Shell | 无 |
| W27 | CRC / 完整性检查 | 对 `.text` 段求哈希，与存储值比对 | 中 | 修补存储的哈希或 hook CRC 函数 | 手动、Frida | 合法的代码更新 |
| W28 | `BlockInput(TRUE)` | 在敏感操作期间锁键盘/鼠标 | 低 | Hook `BlockInput` | ScyllaHide | 无 |
## 3. 工具兼容性矩阵

| 技术 | GDB | x64dbg + ScyllaHide | WinDbg | IDA Remote | Frida | Qiling |
|---|---|---|---|---|---|---|
| ptrace 自附加 | `catch syscall` | N/A | N/A | N/A | Hook | 模拟 |
| /proc/self/status | 手动 hook | N/A | N/A | N/A | Hook fopen | 模拟 |
| PEB.BeingDebugged | N/A | 自动修补 | 手动 | 插件 | Hook | 模拟 |
| NtGlobalFlag | N/A | 自动修补 | 手动 | 插件 | Hook | 模拟 |
| NtQueryInformationProcess | N/A | 自动 hook | 手动 | 插件 | Hook | 模拟 |
| IsDebuggerPresent | N/A | 自动 hook | `eb kernel32!IsDebuggerPresent` | 插件 | Hook | 模拟 |
| rdtsc 计时 | 修正寄存器 | 伪造 QPC | 手动 | N/A | 替换代码块 | 模拟 |
| INT 2D / INT 3 | 处理信号 | VEH/自动 | 处理异常 | N/A | 替换指令 | 模拟 |
| TLS 回调 | `starti` | 在 TLS 处下断 | `sxe ld` | 在入口处下断 | 提前注入 | 模拟 |
| ThreadHideFromDebugger | N/A | 自动 NOP | 手动 | 插件 | Hook NtSIT | 模拟 |
| DR 寄存器检查 | N/A | 自动清零 DRx | 手动 | N/A | Hook GTC | 模拟 |
| fork+ptrace 看门狗 | follow-fork-mode | N/A | N/A | N/A | Hook fork | 双向模拟 |
| SIGTRAP 处理器 | `handle pass` | N/A | N/A | N/A | Hook 信号 | 模拟 |
| 断点扫描（0xCC） | 使用硬件断点 | 使用硬件断点 | 使用硬件断点 | N/A | 无需断点 | 模拟 |
## 4. 绕过优先级检查清单

按此顺序应用绕过手段，以最小代价获得最大覆盖：

```
阶段 1 — 自动化工具（覆盖约 80%）
├─ Windows：加载 ScyllaHide 并勾选全部选项
├─ Linux：用 LD_PRELOAD 加载 ptrace + 计时垫片
└─ 验证：程序能通过初始检查继续运行

阶段 2 — TLS / 早期执行（再覆盖 +10%）
├─ 在 TLS 回调或 _init 函数处下断点
└─ 修补发现的任何 main 之前检查

阶段 3 — 自定义检查（再覆盖 +8%）
├─ 追踪 exit/abort 调用 → 回溯定位检查点
├─ 用 Frida hook 剩余检测函数
└─ 修补二进制以实现持久绕过

阶段 4 — 多进程 / 内核（再覆盖 +2%）
├─ 用双进程调试处理 fork+ptrace
├─ 用 TitanHide 应对内核级调试器检测
└─ 对重度保护的目标使用 Qiling 全模拟
```## 5. 检测可靠性评级说明

| 评级 | 含义 | 示例 |
|---|---|---|
| **高** | 确定性检测，无误报 | PEB.BeingDebugged、ptrace 自附加 |
| **中** | 可靠但受环境影响 | 计时检查（受 CPU 负载影响）、断点扫描 |
| **低** | 易被伪造或误报多 | 进程名枚举、窗口类搜索、环境变量检查 |
