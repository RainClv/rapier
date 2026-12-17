# 运行 Playwright 测试

要运行 Playwright 测试，使用 `npx playwright test` 命令，或某个包管理器脚本。要避免打开交互式 html 报告，使用 `PLAYWRIGHT_HTML_OPEN=never` 环境变量。

```bash
# 运行全部测试
PLAYWRIGHT_HTML_OPEN=never npx playwright test

# 通过自定义 npm 脚本运行全部测试
PLAYWRIGHT_HTML_OPEN=never npm run special-test-command
```

# 调试 Playwright 测试

要调试失败的 Playwright 测试，用 `--debug=cli` 选项运行它。该命令会在测试开始时暂停，并打印调试说明。

**重要**：在后台运行该命令，并持续检查输出，直到打印出 "Debugging Instructions"。完成之后务必停止该命令。

一旦打印出包含会话名的说明，就用 `playwright-cli` 附加到该会话并浏览页面。

```bash
# 运行测试
PLAYWRIGHT_HTML_OPEN=never npx playwright test --debug=cli
# ...
# ... "tw-abcdef" 会话的调试说明 ...
# ...

# 附加到该测试
playwright-cli attach tw-abcdef
```

在你浏览页面并寻找修复方案时，让测试保持在后台运行。
测试在开始处就暂停了，因此你应当在问题最可能出现的位置单步越过或暂停。

你用 `playwright-cli` 执行的每一个动作都会生成对应的 Playwright TypeScript 代码。
这段代码会出现在输出中，可以直接复制到测试里。大多数情况下需要更新的是某个特定的 locator 或某个断言，但也可能是应用本身的 bug。请自行判断。

修复测试之后，停止后台运行的测试。重新运行以确认测试通过。
