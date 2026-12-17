# 追踪（Tracing）

为调试与分析捕获详细的执行追踪。追踪记录包含 DOM 快照、截图、网络活动与控制台日志。

## 基础用法

```bash
# 开始录制追踪
playwright-cli tracing-start

# 执行操作
playwright-cli open https://example.com
playwright-cli click e1
playwright-cli fill e2 "test"

# 停止录制
playwright-cli tracing-stop
```

## 追踪输出文件

开始追踪时，Playwright 会创建 `traces/` 目录并生成若干文件：

### `trace-{timestamp}.trace`

**操作日志** —— 主追踪文件，包含：
- 每一个执行的操作（点击、填写、导航）
- 每次操作前后的 DOM 快照
- 每一步的截图
- 时间信息
- 控制台消息
- 源码位置

### `trace-{timestamp}.network`

**网络日志** —— 完整的网络活动：
- 所有 HTTP 请求与响应
- 请求头与请求体
- 响应头与响应体
- 各阶段耗时（DNS、connect、TLS、TTFB、download）
- 资源大小
- 失败的请求与错误

### `resources/`

**资源目录** —— 缓存的资源：
- 图片、字体、样式表、脚本
- 用于回放的响应体
- 重建页面状态所需的静态资源

## 追踪记录的内容

| 类别 | 细节 |
|----------|---------|
| **操作** | 点击、填写、悬停、键盘输入、导航 |
| **DOM** | 每次操作前后的完整 DOM 快照 |
| **截图** | 每一步的可视状态 |
| **网络** | 所有请求、响应、头、体、耗时 |
| **控制台** | 所有 console.log、warn、error 消息 |
| **时间** | 每个操作的精确耗时 |

## 使用场景

### 调试失败的操作

```bash
playwright-cli tracing-start
playwright-cli open https://app.example.com

# 这次点击失败了 —— 为什么？
playwright-cli click e5

playwright-cli tracing-stop
# 打开追踪，查看点击发生时的 DOM 状态
```

### 分析性能

```bash
playwright-cli tracing-start
playwright-cli open https://slow-site.com
playwright-cli tracing-stop

# 查看网络瀑布图，定位慢资源
```

### 留存证据

```bash
# 录制完整用户流程，用于文档留证
playwright-cli tracing-start

playwright-cli open https://app.example.com/checkout
playwright-cli fill e1 "4111111111111111"
playwright-cli fill e2 "12/25"
playwright-cli fill e3 "123"
playwright-cli click e4

playwright-cli tracing-stop
# 追踪记录呈现精确的事件序列
```

## 追踪 vs 视频 vs 截图

| 特性 | 追踪 | 视频 | 截图 |
|---------|-------|-------|------------|
| **格式** | .trace 文件 | .webm 视频 | .png/.jpeg 图片 |
| **DOM 检查** | 支持 | 不支持 | 不支持 |
| **网络细节** | 支持 | 不支持 | 不支持 |
| **分步回放** | 支持 | 连续画面 | 单帧 |
| **文件大小** | 中等 | 大 | 小 |
| **适用场景** | 调试 | 演示 | 快速留证 |

## 最佳实践

### 1. 在问题出现之前就开始追踪

```bash
# 追踪整条流程，而不只是失败的那一步
playwright-cli tracing-start
playwright-cli open https://example.com
# ... 所有导致问题出现的步骤 ...
playwright-cli tracing-stop
```

### 2. 清理旧的追踪文件

追踪可能占用大量磁盘空间：

```bash
# 删除 7 天前的追踪文件
find .playwright-cli/traces -mtime +7 -delete
```

## 局限性

- 追踪会给自动化带来额外开销
- 大型追踪文件可能占用大量磁盘空间
- 部分动态内容可能无法完美回放
