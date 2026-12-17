# TCC 绕过矩阵 — 按版本与按保护类型的技术

> **加载判据**：当需要特定版本的 TCC 绕过细节、针对特定保护类型的技术、或 MDM/PPPC 滥用模式时加载本文。
## 1. 按 macOS 版本的 TCC 绕过

### 1.1 Mojave (10.14)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| SSH TCC 绕过 | FDA | SSH 连接 localhost 会继承 Terminal 的 FDA |
| Finder 脚本调用 | 文件访问 | AppleScript 控制 Finder，不触发 TCC 提示 |
| 直接编辑 TCC.db | 全部 | 用户级 TCC.db 在无 SIP 限制下可修改 |
| `tccutil` 操纵 | 全部 | 通过程序化方式重置并授予 TCC |

### 1.2 Catalina (10.15)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| TCC.db 移入 SIP 保护 | — | 直接编辑已被阻断（防御改进） |
| 挂载技巧 | FDA | 用构造的 TCC.db 磁盘镜像覆盖用户目录下的文件 |
| 环境变量注入 | 视情况 | 通过环境变量注入到有权限的进程 |
| CVE-2020-9934 | 全部 | 配置文件迁移期间的 TCC.db 竞态条件 |
| Inetloc 文件处理器 | 自动化 | `.inetloc` 文件绕过隔离检查触发应用 |

### 1.3 Big Sur (11.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2021-30713 | 全部 | XCSSET 恶意软件：通过 `screencapture` 伪造合成点击 |
| CVE-2021-30970 | FDA | 通过 scripts 目录注入 `com.apple.systempreferences` |
| 辅助功能 API 滥用 | 辅助功能 | 有权限的进程 → 注入到已被授予辅助功能权限的应用 |
| 签名系统卷（SSV） | — | 卷密封限制篡改（防御改进） |

### 1.4 Monterey (12.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2022-22583 | FDA | 利用 `PackageKit` 框架 |
| CVE-2021-30892（Shrootless） | SIP + TCC | 在签名 pkg 中通过 `system_installd` 的安装后脚本 |
| CVE-2022-32900 | 自动化 | 可滥用快捷指令应用实现无同意的自动化 |
| Python/Perl TCC 继承 | FDA | 脚本解释器继承调用应用的 TCC |
| 后台任务管理代理 | 持久化 | 新增 `BTM` 可见性（防御改进） |

### 1.5 Ventura (13.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2023-32369（Migraine） | SIP + TCC | 在迁移助理期间滥用 `systemmigrationd` |
| CVE-2023-32364 | FDA | 通过构造的 bundle ID 对 TCC 子系统进行 SQL 注入 |
| CVE-2023-38571 | FDA | Archive Utility 绕过 — 解压的文件不带隔离属性 |
| CVE-2022-46689（MacDirtyCow） | 全部 | 利用 COW 竞态覆盖受 SIP 保护的 TCC.db |
| 登录项通知 | — | 新增登录项会通知用户（防御改进） |

### 1.6 Sonoma (14.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2024-44133（HM Surf） | 摄像头、麦克风、定位 | 通过 `dscl` 操纵用户主目录实现 Safari 的 TCC 绕过 |
| CVE-2024-44131 | FDA | `FileProvider` 符号链接竞态条件 |
| 第三方应用 FDA 利用 | FDA | 搭便车利用第三方应用已有的 FDA 授权 |
| 应用管理保护 | — | 针对应用修改的新保护（防御改进） |

### 1.7 Sequoia (15.x)

| CVE / 技术 | 绕过的保护 | 方法 |
|---|---|---|
| CVE-2024-44243 | SIP + TCC | 利用 StorageKit 守护进程实现 SIP 绕过 |
| CVE-2025-24086 | FDA | 利用 CoreMedia 框架 |
| 屏幕录制同意提示 | — | 屏幕录制需每周重新同意（防御改进） |
| 网络扩展提示变更 | — | 针对网络扩展的更严格通知 |
## 2. 按保护类型的 TCC 绕过

### 2.1 摄像头与麦克风

| 技术 | 前置条件 | 说明 |
|---|---|---|
| 利用已获摄像头权限的应用 | 在被授权应用内实现代码执行 | Zoom、Teams、FaceTime 都持有摄像头 TCC |
| Safari HM Surf（CVE-2024-44133） | Safari 特有绕过 | 操纵用户主目录配置 |
| 通过 XPC 调用 VDCAssistant/coreaudiod | 特权 IPC | 摄像头/音频守护进程 |
| 虚拟摄像头/麦克风注入 | 内核扩展或 DriverKit | 在驱动层注入虚拟设备 |

### 2.2 完全磁盘访问（FDA）

| 技术 | 前置条件 | 说明 |
|---|---|---|
| Terminal/iTerm 继承 | Terminal 应用已获 FDA | 所有子进程继承 FDA |
| 利用备份软件 | 备份应用（CCC、Time Machine）已获 FDA | 企业中常见 |
| 利用 MDM 代理 | 具备 FDA 的 MDM 代理 | Jamf、Mosyle、Kandji 等 |
| SSH localhost | 已获 FDA 的 Terminal + 已启用 SSH | SSH 会话继承 FDA |
| 脚本解释器继承 | 在具备 FDA 的上下文中运行 Python/Ruby/Perl | 解释器继承授权 |

### 2.3 自动化（Apple Events）

| 技术 | 前置条件 | 说明 |
|---|---|---|
| 用 osascript 调用 Finder | 自动化→Finder 权限（门槛较低） | 通过 Finder 移动、复制、读取文件 |
| System Events 脚本 | 自动化→System Events | UI 脚本、按键注入 |
| Terminal 的 `do script` | 自动化→Terminal | 在 Terminal 上下文中执行命令 |
| 日历提醒利用 | 带提醒动作的日历事件 | 在触发时执行脚本 |

### 2.4 定位服务

| 技术 | 前置条件 | 说明 |
|---|---|---|
| 通过有权限的应用调用 CoreLocation | 利用具备定位权限的应用 | 天气、地图 |
| 用 Wi-Fi SSID 推断位置 | 网络访问（无需 TCC） | 将 SSID 与位置数据库关联 |

### 2.5 屏幕录制 / 屏幕捕获

| 技术 | 前置条件 | 说明 |
|---|---|---|
| 通过有权限的进程调用 `screencapture` | 利用具备屏幕录制 TCC 的进程 | Zoom、Teams 桌面客户端 |
| 无需 TCC 的 CGWindowListCreateImage | 仅 Catalina 之前 | 出于隐私考虑该 API 已弃用 |
| 利用窗口服务器 | 特权访问 | `WindowServer` 进程天生具备屏幕访问能力 |
## 3. MDM / PPPC 配置描述文件滥用

### 3.1 PPPC（隐私偏好策略控制）配置描述文件

由 MDM 管理的设备可推送 PPPC 配置描述文件，在无需用户同意的情况下预先批准 TCC 权限。

```xml
<!-- 示例：向某个 bundle 授予 FDA 的 PPPC 载荷 -->
<dict>
  <key>Authorization</key>
  <string>AllowStandardUserToSetSystemService</string>
  <key>CodeRequirement</key>
  <string>identifier "com.attacker.tool" and anchor apple generic</string>
  <key>IdentifierType</key>
  <string>bundleID</string>
  <key>Identifier</key>
  <string>com.attacker.tool</string>
  <key>Services</key>
  <dict>
    <key>SystemPolicyAllFiles</key>
    <dict>
      <key>Authorization</key>
      <string>Allow</string>
    </dict>
  </dict>
</dict>
```

### 3.2 攻击向量

| 向量 | 描述 |
|---|---|
| 恶意 MDM 注册 | 通过社会工程诱导用户注册到攻击者控制的 MDM |
| MDM 服务器被攻陷 | 利用 Jamf Pro、Mosyle、Kandji 等推送恶意配置描述文件 |
| 通过本地管理员注入描述文件 | `profiles install -path /path/to/profile.mobileconfig`（需要管理员或 MDM） |
| 继承式注册 | 设备被出售/转让时 MDM 注册仍然生效 |
## 4. TCC 检查与侦察

```bash
# 列出所有可访问的 TCC 数据库
find / -name "TCC.db" 2>/dev/null

# 转储用户 TCC（需要 FDA 或关闭 SIP）
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT service, client, client_type, auth_value, auth_reason FROM access;"

# auth_value 的含义
# 0 = 拒绝，1 = 未知，2 = 允许，3 = 受限

# 列出具备特定 TCC 授权的应用
sqlite3 ~/Library/Application\ Support/com.apple.TCC/TCC.db \
  "SELECT client FROM access WHERE service='kTCCServiceSystemPolicyAllFiles' AND auth_value=2;"

# 检查某个运行中进程的实际 TCC 状态
# （没有直接 API — 必须从 TCC.db + entitlements + 代码签名推断）

# 枚举所有运行中进程的 entitlements
ps -eo pid,comm | while read pid comm; do
  codesign -d --entitlements :- "$comm" 2>/dev/null
done
```## 5. 防御与检测

| 指标 | 检测方法 |
|---|---|
| 意外进程访问 TCC.db | 端点遥测（对 TCC.db 的 ES_EVENT_TYPE_NOTIFY_OPEN） |
| 对隔离属性执行 `xattr -d` | 文件完整性监控 |
| AppleScript 调用敏感应用 | 通过 Endpoint Security 审计 Apple Events |
| 新增 LaunchAgents/LaunchDaemons | 监控 `~/Library/LaunchAgents/` 与 `/Library/LaunchDaemons/` |
| MDM 配置描述文件安装 | 对非预期的描述文件新增告警 |
| `csrutil disable` | 在启动时监控 SIP 状态变化 |
