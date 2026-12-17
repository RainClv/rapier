---
name: macos-security-bypass
description: >-
  macOS 安全绕过——针对 macOS 终端并需绕过 TCC 时用。
category: system
layer: technique
tags: [technique, system, macos, security]
---

# 技能：macOS 安全绕过 —— 专家攻击剧本

> **AI 加载指令**：macOS 安全绕过——TCC 绕过、Gatekeeper 规避、SIP 限制、沙箱逃逸、entitlement 滥用。常遗漏特定版本绕过细节与保护机制间相互作用。

## 0. 相关路由
- [macos-process-injection](../macos-process-injection/SKILL.md)：初始访问后需 dylib 注入/XPC 利用/Electron 滥用时
- [linux-privilege-escalation](../linux-privilege-escalation/SKILL.md)：Unix 层提权（SUID、cron、可写路径）
- [linux-security-bypass](../linux-security-bypass/SKILL.md)：共享的 Unix 安全绕过概念
- [TCC_BYPASS_MATRIX.md](./TCC_BYPASS_MATRIX.md)：各版本 TCC 绕过映射、特定保护类型技巧（相机/麦克风/FDA/自动化）、MDM 滥用

## 1. TCC（透明度、同意与控制）
| 数据库 | 路径 | 控制内容 | 保护 |
|---|---|---|---|
| 用户级 | `~/Library/Application Support/com.apple.TCC/TCC.db` | 每用户同意决策 | Catalina+ 受 SIP 保护 |
| 系统级 | `/Library/Application Support/com.apple.TCC/TCC.db` | 系统范围同意决策 | 受 SIP 保护 |
| MDM 管理 | 通过配置描述文件 | 推送 PPPC | 设备管理 |

```sql
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service, client, allowed FROM access;"
```

| 类别 | 机制 | 典型前置条件 |
|---|---|---|
| FDA 应用利用 | 依附已获 FDA 的应用 | 对其 bundle/插件目录有写权限 |
| 直接修改数据库 | 编辑 TCC.db 授予同意 | 关闭 SIP 或拥有 FDA |
| 继承权限 | 子进程继承父进程 TCC 授权 | 在已获 FDA 应用上下文中执行代码 |
| 自动化滥用 | Apple Events/osascript 控制已授权应用 | 自动化权限（门槛低于直接 TCC） |
| 挂载技巧 | 挂载含修改后 TCC.db 的构造磁盘映像 | 本地访问，Ventura 之前 |
| TCC SQL 注入 | 畸形 bundle ID 在 TCC 子系统触发 SQLi | CVE-2023-32364 及类似 |

已知模式：
- 终端/iTerm FDA 继承：Terminal.app 获 FDA→任何命令继承 FDA→可读任意文件。
```bash
cat ~/Library/Mail/V*/MailData/Envelope\ Index
cat ~/Library/Messages/chat.db
```
- Finder 自动化（门槛低）：
```applescript
tell application "Finder"
  set f to POSIX file "/Users/target/Library/Mail/V9/MailData/Envelope Index"
  duplicate f to desktop
end tell
```
- 系统设置注入：向已具 TCC 权限应用的 Application Scripts 文件夹写入，注入该进程。
- MDM 滥用：PPPC 预批准 TCC 权限；流氓 MDM 注册或被攻陷的 MDM→推送 PPPC payload。

## 2. GATEKEEPER 绕过
阻止未签名/未公证应用运行，核心依赖 `com.apple.quarantine`。
```bash
xattr -l /path/to/app
xattr -d com.apple.quarantine /path/to/app
xattr -rd com.apple.quarantine /path/to/MyApp.app
```
| 技术 | 原理 | macOS 版本 |
|---|---|---|
| `xattr -d` 移除 | 执行前移除隔离属性 | 所有版本（需本地访问） |
| 应用转移绕过 | 特定位置的应用跳过转移 | Catalina 之前 |
| 去除隔离的归档工具 | 某些解压应用不传播隔离属性 | 因工具而异 |
| 签名 bundle 中的未签名代码 | 已公证 bundle 内含未签名嵌套 helper | Ventura 之前（CVE-2022-42821） |
| Safari 自动解压 + 打开 | 下载 ZIP 自动解压，隔离完全生效前打开 | 仅 Safari，已修复 |
| ACL 滥用 | 下载前设置的 ACL 阻止 `com.apple.quarantine` | 需预先布置 |
| DMG 技巧 | 网络共享挂载的 DMG 可能不带隔离属性 | 网络共享场景 |
| BOM 绕过 | pkg 中构造的 BOM 使解压文件跳过隔离 | CVE-2022-22616 |

流程：有 com.apple.quarantine？否→执行；是→签名有效？否→阻断；是→已公证？否→阻断(Catalina+)，是→执行。右键→打开→确认一次性绕过。

## 3. SIP（系统完整性保护）
限制 root 修改受保护位置、加载未签名 kext、调试系统进程。保护位置：`/System/`、`/usr/`（`/usr/local/` 除外）、`/bin/`、`/sbin/`、`/var/`（部分子目录）、`/Applications/`（预装 Apple 应用）。
```bash
csrutil status
csrutil disable
csrutil enable --without fs
```
| Entitlement | 效果 |
|---|---|
| `com.apple.rootless.install` | 写入受 SIP 保护的路径 |
| `com.apple.rootless.install.heritable` | 子进程继承 SIP 绕过 |
| `com.apple.security.cs.allow-unsigned-executable-memory` | 内存中执行 JIT/未签名代码 |
| `com.apple.private.security.clear-library-validation` | 加载未签名库 |

历史 SIP 绕过：
| CVE | macOS | 技术 |
|---|---|---|
| CVE-2021-30892（Shrootless） | Monterey 12.0.1 之前 | `system_installd` + 签名 pkg 安装后脚本 |
| CVE-2022-22583 | Monterey 12.2 之前 | `packagekit` + 挂载点操纵 |
| CVE-2022-46689（MacDirtyCow） | Ventura 13.1 之前 | 写时复制竞态，覆盖 SIP 文件 |
| CVE-2023-32369（Migraine） | Ventura 13.4 之前 | systemmigrationd 迁移助理 TCC/SIP 绕过 |
| CVE-2024-44243 | Sequoia 15.2 之前 | StorageKit 守护进程利用 |

## 4. 沙箱逃逸
App Sandbox（`sandbox-exec`/entitlement）限制文件系统、网络、IPC。
| 向量 | 描述 |
|---|---|
| 打开/保存对话框滥用 | 用户授予文件访问→宏读写超出沙箱范围 |
| `~/Library/LaunchAgents/` 持久化 | 某些配置允许写入 LaunchAgent plist |
| 登录项操纵 | 添加指向沙箱外 payload 的登录项 |
| 共享容器利用 | 多应用共享同一 App Group 容器 |

| IPC 机制 | 逃逸向量 |
|---|---|
| XPC 服务 | 连接客户端校验不足的特权 XPC 服务 |
| Mach 端口 | 获取特权任务端口的发送权 |
| Apple Events | 自动化未沙箱化应用执行操作 |
| 分布式通知 | 向未沙箱化 helper 发信号执行 payload |
| 粘贴板 | payload 写入粘贴板让未沙箱化应用消费 |

浏览器沙箱：Chromium 渲染器受保护、浏览器进程不受保护；Safari WebContent 受保护、父进程权限更多；链=渲染器 RCE→IPC 逃逸进浏览器进程→系统访问。

## 5. 代码签名与 Entitlement
```bash
codesign -dv --verbose=4 /path/to/app
codesign -d --entitlements :- /path/to/app
security cms -D -i /path/to/mobileprovision
codesign --verify --deep --strict /path/to/app
spctl --assess --type execute /path/to/app
```
| Entitlement | 滥用场景 |
|---|---|
| `com.apple.security.cs.disable-library-validation` | 加载攻击者 dylib 进有 entitlement 进程 |
| `com.apple.security.cs.allow-dyld-environment-variables` | DYLD_INSERT_LIBRARIES 注入 |
| `com.apple.security.get-task-allow` | 附加调试器、注入代码 |
| `com.apple.security.cs.debugger` | 调试任意进程 |
| `com.apple.private.apfs.revert-to-snapshot` | 回滚 APFS 快照绕过修改 |

强化运行时阻止 DYLD 环境变量/调试/未签名内存执行；绕过：找有 `disable-library-validation` 的应用、利用有 JIT entitlement 的应用（浏览器/虚拟机）、遗留带 `get-task-allow` 的调试构建。
```bash
codesign -d --entitlements :- /Applications/*.app/Contents/MacOS/* 2>/dev/null | \
  grep -l "disable-library-validation"
```

## 6. 绕过后的持久化
| 方法 | 位置 | 存活 | 备注 |
|---|---|---|---|
| LaunchAgent | `~/Library/LaunchAgents/` | 是 | 用户级，登录时运行 |
| LaunchDaemon | `/Library/LaunchDaemons/` | 是 | Root 级，启动时运行 |
| 登录项 | `~/Library/Application Support/com.apple.backgroundtaskmanagementagent/` | 是 | 系统设置中可见 |
| Cron | `crontab -e` | 是 | 常被忽略 |
| Dylib 劫持 | 可写的 dylib 搜索路径 | 是 | 目标应用启动时触发 |
| 文件夹操作 | `~/Library/Scripts/Folder Action Scripts/` | 是 | 文件夹事件触发 |

## 7. 判据速查
- 不受信任二进制：有隔离→`xattr -d com.apple.quarantine`；无→直接执行；Gatekeeper 阻断→已签名未公证用右键→打开覆盖，未签名用签名 bundle/归档技巧。
- TCC 资源：有 FDA 应用→利用其上下文；能获自动化权限→Apple Events 控制已授权应用；SIP 已禁用→改 TCC.db；否则查版本绕过(TCC_BYPASS_MATRIX.md)；有 MDM→推送 PPPC。
- 绕过 SIP：查版本→历史 CVE；找有 entitlement 的 Apple 二进制→依附 SIP 绕过 entitlement；能进恢复模式→`csrutil disable`。
- 沙箱逃逸：Office 宏→对话框/LaunchAgent；弱校验 XPC→IPC 逃逸；浏览器→渲染器→沙箱逃逸链。
- 注入签名进程：`disable-library-validation`→dylib 注入；`allow-dyld-environment-variables`→DYLD_INSERT_LIBRARIES；`get-task-allow`→附加调试器；都没有→macos-process-injection SKILL.md。
- 持久化→按访问级别选择(§6)。

## 8. 快速参考：工具命令
```bash
tccutil reset All
sqlite3 TCC.db "SELECT * FROM access;"
spctl --status
spctl --assess -v /path/to/app
csrutil status
find /System/Applications /Applications -name "*.app" -exec sh -c \
  'codesign -d --entitlements :- "$1" 2>/dev/null | grep -q "disable-library-validation" && echo "$1"' _ {} \;
kextstat | grep -v com.apple
sandbox-exec -p "(version 1)(allow default)" /bin/ls
```
