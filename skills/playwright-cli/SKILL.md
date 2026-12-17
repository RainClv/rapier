---
name: playwright-cli
description: >-
  Playwright 浏览器自动化、网页测试与测试脚本编写。
category: tooling
layer: tooling
tags: [tooling, playwright, cli]
---

# 使用 playwright-cli 实现浏览器自动化

> 默认用快照中的 ref 与元素交互（比截图更常用）；每条命令后自动附当前浏览器状态快照。所有选项可按需组合。

## 快速开始
```bash
playwright-cli open
playwright-cli goto https://playwright.dev
playwright-cli click e15
playwright-cli type "page.click"
playwright-cli press Enter
playwright-cli screenshot
playwright-cli close
```

## 核心命令
```bash
playwright-cli open
playwright-cli open https://example.com/
playwright-cli goto https://playwright.dev
playwright-cli type "search query"
playwright-cli click e3
playwright-cli dblclick e7
playwright-cli fill e5 "user@example.com" --submit   # 填充后按 Enter
playwright-cli drag e2 e8
playwright-cli drop e4 --path=./image.png
playwright-cli drop e4 --data="text/plain=hello world"
playwright-cli hover e4
playwright-cli select e9 "option-value"
playwright-cli upload ./document.pdf
playwright-cli check e12
playwright-cli uncheck e12
playwright-cli snapshot
playwright-cli find "Sign in"
playwright-cli find --regex "Sign (in|up)"
playwright-cli find --regex "/sign (in|up)/i"        # 斜杠包裹正则加标志，/i 不区分大小写
playwright-cli eval "document.title"
playwright-cli eval "el => el.textContent" e5
playwright-cli eval "el => el.id" e5
playwright-cli eval "el => el.getAttribute('data-testid')" e5
playwright-cli dialog-accept
playwright-cli dialog-accept "confirmation text"
playwright-cli dialog-dismiss
playwright-cli resize 1920 1080
playwright-cli close
```
find 在快照中搜索文本/正则，返回匹配节点及上下文；eval 可获取 id、class 等快照中不可见属性。

## 导航
```bash
playwright-cli go-back
playwright-cli go-forward
playwright-cli reload
```
## 键盘
```bash
playwright-cli press Enter
playwright-cli press ArrowDown
playwright-cli keydown Shift
playwright-cli keyup Shift
```
## 鼠标
```bash
playwright-cli mousemove 150 300
playwright-cli mousedown
playwright-cli mousedown right
playwright-cli mouseup
playwright-cli mouseup right
playwright-cli mousewheel 0 100
```
## 另存为
```bash
playwright-cli screenshot
playwright-cli screenshot e5
playwright-cli screenshot --filename=page.png
playwright-cli screenshot --hires
playwright-cli pdf --filename=page.pdf
```
## 标签页
```bash
playwright-cli tab-list
playwright-cli tab-new
playwright-cli tab-new https://example.com/page
playwright-cli tab-close
playwright-cli tab-close 2
playwright-cli tab-select 0
```
## 存储
```bash
playwright-cli state-save
playwright-cli state-save auth.json
playwright-cli state-load auth.json
playwright-cli cookie-list
playwright-cli cookie-list --domain=example.com
playwright-cli cookie-get session_id
playwright-cli cookie-set session_id abc123
playwright-cli cookie-set session_id abc123 --domain=example.com --httpOnly --secure
playwright-cli cookie-delete session_id
playwright-cli cookie-clear
playwright-cli localstorage-list
playwright-cli localstorage-get theme
playwright-cli localstorage-set theme dark
playwright-cli localstorage-delete theme
playwright-cli localstorage-clear
playwright-cli sessionstorage-list
playwright-cli sessionstorage-get step
playwright-cli sessionstorage-set step 3
playwright-cli sessionstorage-delete step
playwright-cli sessionstorage-clear
```
## 网络
```bash
playwright-cli route "**/*.jpg" --status=404
playwright-cli route "https://api.example.com/**" --body='{"mock": true}'
playwright-cli route-list
playwright-cli unroute "**/*.jpg"
playwright-cli unroute
```
## DevTools
```bash
playwright-cli console
playwright-cli console warning
playwright-cli requests
playwright-cli request 5
playwright-cli run-code "async page => await page.context().grantPermissions(['geolocation'])"
playwright-cli run-code --filename=script.js
playwright-cli tracing-start
playwright-cli tracing-stop
playwright-cli video-start video.webm
playwright-cli video-chapter "Chapter Title" --description="Details" --duration=2000
playwright-cli video-stop
playwright-cli video-show-actions --duration=600 --position=top-right   # 为后续操作标注并高亮目标元素
playwright-cli video-hide-actions
playwright-cli show --annotate   # 启动 dashboard 供 UI 审查，收到标注后的截图、快照、备注
playwright-cli generate-locator e5 --raw
playwright-cli highlight e5
playwright-cli highlight e5 --style="outline: 3px dashed red"
playwright-cli highlight e5 --hide
playwright-cli highlight --hide
```

## 原始输出 / JSON
全局 `--raw` 去除页面状态、生成代码和快照章节只返回结果值，可管道传给其他工具；无输出命令返回空。
```bash
playwright-cli --raw eval "JSON.stringify(performance.timing)" | jq '.loadEventEnd - .navigationStart'
playwright-cli --raw eval "JSON.stringify([...document.querySelectorAll('a')].map(a => a.href))" > links.json
playwright-cli --raw snapshot > before.yml
playwright-cli click e5
playwright-cli --raw snapshot > after.yml
diff before.yml after.yml
TOKEN=$(playwright-cli --raw cookie-get session_id)
playwright-cli --raw localstorage-get theme
playwright-cli list --json
```

## 打开参数
```bash
playwright-cli open --browser=chrome
playwright-cli open --browser=firefox
playwright-cli open --browser=webkit
playwright-cli open --browser=msedge
playwright-cli open --mobile                    # Chromium=Pixel 10，WebKit=iPhone 17；移动布局更轻量、快照更小
playwright-cli open --device="iPhone 15"
playwright-cli open --persistent                # 持久化 profile（默认在内存）
playwright-cli open --profile=/path/to/profile
playwright-cli attach --extension=chrome
playwright-cli attach --cdp=chrome
playwright-cli attach --cdp=msedge
playwright-cli attach --cdp=http://localhost:9222
playwright-cli open --config=my-config.json
playwright-cli close
playwright-cli -s=msedge detach                # 断开已附加浏览器（外部继续运行）
playwright-cli delete-data                     # 删除默认会话用户数据
```
## Windows 下带 `&` 的 URL
cmd.exe/PowerShell 把 `&` 当分隔符会截断 URL：cmd 用 `^&` 转义，PowerShell 用 `--%`。
```batch
playwright-cli goto "https://example.com/?a=1^&b=2"
```
```powershell
playwright-cli --% goto "https://example.com/?a=1&b=2"
```

## 快照
示例输出：
```text
> playwright-cli goto https://example.com
### Page
- Page URL: https://example.com/
- Page Title: Example Domain
### Snapshot
[Snapshot](.playwright-cli/page-2026-02-14T19-22-42-679Z.yml)
```
```bash
playwright-cli snapshot                              # 默认保存到时间戳文件
playwright-cli snapshot --filename=after-click.yaml  # 保存到指定文件
playwright-cli snapshot "#main"                      # 只快照某元素
playwright-cli snapshot --depth=4                    # 限制深度，随后局部快照
playwright-cli snapshot e34
playwright-cli snapshot --boxes                      # 含 [box=x,y,width,height]
playwright-cli find "Add to cart"                    # 搜索大快照，返回匹配节点±3 行上下文
playwright-cli find --regex "\\$[0-9]+\\.[0-9]{2}"
```

## 定位元素
默认用快照 ref；也可用 css 选择器或 Playwright locator。
```bash
playwright-cli snapshot
playwright-cli click e15
playwright-cli click "#main > button.submit"
playwright-cli click "getByRole('button', { name: 'Submit' })"
playwright-cli click "getByTestId('submit-button')"
```

## 浏览器会话
```bash
playwright-cli -s=mysession open example.com --persistent
playwright-cli -s=mysession open example.com --profile=/path/to/profile   # 仅在明确要求时手工指定
playwright-cli -s=mysession click e6
playwright-cli -s=mysession close
playwright-cli -s=mysession delete-data
playwright-cli list
playwright-cli close-all
playwright-cli kill-all
```

## 安装
全局命令不可用时用 `npx playwright cli`（先验证本地版本）：
```bash
npx --no-install playwright --version
npm install -g @playwright/cli@latest
```

## 示例
表单提交：
```bash
playwright-cli open https://example.com/form
playwright-cli snapshot
playwright-cli fill e1 "user@example.com"
playwright-cli fill e2 "password123"
playwright-cli click e3
playwright-cli snapshot
playwright-cli close
```
多标签页：
```bash
playwright-cli open https://example.com
playwright-cli tab-new https://example.com/other
playwright-cli tab-list
playwright-cli tab-select 0
playwright-cli snapshot
playwright-cli close
```
DevTools 调试 / tracing：
```bash
playwright-cli open https://example.com
playwright-cli click e4
playwright-cli fill e7 "test"
playwright-cli console
playwright-cli requests
playwright-cli close
```
```bash
playwright-cli open https://example.com
playwright-cli tracing-start
playwright-cli click e4
playwright-cli fill e7 "test"
playwright-cli tracing-stop
playwright-cli close
```
交互式会话（用户要求 UI review / design feedback / "问用户怎么想" 时用）：
```bash
playwright-cli open https://example.com
playwright-cli show --annotate
```

## 特定任务
* **运行和调试 Playwright 测试** [references/playwright-tests.md](references/playwright-tests.md)
* **请求 mock** [references/request-mocking.md](references/request-mocking.md)
* **运行 Playwright 代码** [references/running-code.md](references/running-code.md)
* **浏览器会话管理** [references/session-management.md](references/session-management.md)
* **存储状态（cookies、localStorage）** [references/storage-state.md](references/storage-state.md)
* **测试生成（plan / generate / heal）** [references/test-generation.md](references/test-generation.md)
* **Tracing** [references/tracing.md](references/tracing.md)
* **视频录制** [references/video-recording.md](references/video-recording.md)
* **检查元素属性** [references/element-attributes.md](references/element-attributes.md)
