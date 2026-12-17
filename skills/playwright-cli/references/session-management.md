# 浏览器会话管理

并发运行多个隔离的浏览器会话，并保持状态持久化。

## 命名浏览器会话

使用 `-s` 参数隔离浏览器上下文：

```bash
# 浏览器 1：认证流程
playwright-cli -s=auth open https://app.example.com/login

# 浏览器 2：公开浏览（独立的 cookie、存储）
playwright-cli -s=public open https://example.com

# 各命令按浏览器会话相互隔离
playwright-cli -s=auth fill e1 "user@example.com"
playwright-cli -s=public snapshot
```

## 浏览器会话隔离特性

每个浏览器会话都各自独立拥有：
- Cookies
- LocalStorage / SessionStorage
- IndexedDB
- 缓存
- 浏览历史
- 已打开的标签页

## 浏览器会话命令

```bash
# 列出所有浏览器会话
playwright-cli list

# 停止一个浏览器会话（关闭浏览器）
playwright-cli close                # 停止默认浏览器
playwright-cli -s=mysession close   # 停止指定名称的浏览器

# 停止所有浏览器会话
playwright-cli close-all

# 强制杀死所有守护进程（用于卡死/僵尸进程）
playwright-cli kill-all

# 删除浏览器会话的用户数据（profile 目录）
playwright-cli delete-data                # 删除默认浏览器数据
playwright-cli -s=mysession delete-data   # 删除指定名称浏览器数据
```

## 环境变量

通过环境变量设置默认的浏览器会话名称：

```bash
export PLAYWRIGHT_CLI_SESSION="mysession"
playwright-cli open example.com  # 自动使用 "mysession"
```

## 常见模式

### 并发抓取

```bash
#!/bin/bash
# 并发抓取多个站点

# 启动所有浏览器
playwright-cli -s=site1 open https://site1.com &
playwright-cli -s=site2 open https://site2.com &
playwright-cli -s=site3 open https://site3.com &
wait

# 从各会话获取快照
playwright-cli -s=site1 snapshot
playwright-cli -s=site2 snapshot
playwright-cli -s=site3 snapshot

# 清理
playwright-cli close-all
```

### A/B 测试会话

```bash
# 测试不同的用户体验
playwright-cli -s=variant-a open "https://app.com?variant=a"
playwright-cli -s=variant-b open "https://app.com?variant=b"

# 对比
playwright-cli -s=variant-a screenshot
playwright-cli -s=variant-b screenshot
```

### 持久化配置

默认情况下，浏览器 profile 仅保存在内存中。在 `open` 时使用 `--persistent` 参数可将浏览器 profile 持久化到磁盘：

```bash
# 使用持久化 profile（自动生成位置）
playwright-cli open https://example.com --persistent

# 使用持久化 profile 并指定自定义目录
playwright-cli open https://example.com --profile=/path/to/profile
```

## 附加到正在运行的浏览器

使用 `attach` 连接到已在运行的浏览器，而不是启动一个新的浏览器。

### 按 channel 名称附加

通过 channel 名称连接到正在运行的 Chrome 或 Edge 实例。浏览器必须已启用远程调试 — 在目标浏览器中访问 `chrome://inspect/#remote-debugging` 并勾选 "Allow remote debugging for this browser instance"。

```bash
# 附加到 Chrome
playwright-cli attach --cdp=chrome

# 附加到 Chrome Canary
playwright-cli attach --cdp=chrome-canary

# 附加到 Microsoft Edge
playwright-cli attach --cdp=msedge

# 附加到 Edge Dev
playwright-cli attach --cdp=msedge-dev
```

支持的 channel：`chrome`、`chrome-beta`、`chrome-dev`、`chrome-canary`、`msedge`、`msedge-beta`、`msedge-dev`、`msedge-canary`。

未提供 `--session` 时，会话以 channel 名称命名（例如 `--cdp=msedge` 会创建名为 `msedge` 的会话），因此并行附加 Chrome 与 Edge 时不会在 `default` 上冲突。传 `--session=<name>` 可覆盖。

### 通过 CDP 端点附加

连接到暴露 Chrome DevTools Protocol 端点的浏览器：

```bash
playwright-cli attach --cdp=http://localhost:9222
```

### 通过浏览器扩展附加

连接到已安装 Playwright 扩展的浏览器：

```bash
playwright-cli attach --extension
```

### 分离

拆除已附加的会话，但不影响外部浏览器：

```bash
# 分离默认的已附加会话
playwright-cli detach

# 分离指定的已附加会话
playwright-cli -s=msedge detach
```

`detach` 只对通过 `attach` 创建的会话有效。通过 `open` 创建的会话请使用 `close`。

## 默认浏览器会话

省略 `-s` 时，命令使用默认浏览器会话：

```bash
# 以下命令使用同一个默认浏览器会话
playwright-cli open https://example.com
playwright-cli snapshot
playwright-cli close  # 停止默认浏览器
```

## 浏览器会话配置

在打开时用特定设置配置浏览器会话：

```bash
# 使用配置文件打开
playwright-cli open https://example.com --config=.playwright/my-cli.json

# 使用指定浏览器打开
playwright-cli open https://example.com --browser=firefox

# 以有头模式打开
playwright-cli open https://example.com --headed

# 使用持久化 profile 打开
playwright-cli open https://example.com --persistent
```

## 最佳实践

### 1. 按语义命名浏览器会话

```bash
# 推荐：用途清晰
playwright-cli -s=github-auth open https://github.com
playwright-cli -s=docs-scrape open https://docs.example.com

# 避免：泛化名称
playwright-cli -s=s1 open https://github.com
```

### 2. 始终做清理

```bash
# 完成后停止浏览器
playwright-cli -s=auth close
playwright-cli -s=scrape close

# 或一次性全部停止
playwright-cli close-all

# 若浏览器无响应或残留僵尸进程
playwright-cli kill-all
```

### 3. 删除陈旧的浏览器数据

```bash
# 删除旧浏览器数据以释放磁盘空间
playwright-cli -s=oldsession delete-data
```
