# 视频录制

把浏览器自动化会话录制为视频，用于调试、编写文档或验证。输出 WebM（VP8/VP9 编码）。

## 基础录制

```bash
# 先打开浏览器
playwright-cli open

# 开始录制
playwright-cli video-start demo.webm

# 为章节切换添加一个章节标记
playwright-cli video-chapter "Getting Started" --description="Opening the homepage" --duration=2000

# 导航并执行动作
playwright-cli goto https://example.com
playwright-cli snapshot
playwright-cli click e1

# 添加下一个章节
playwright-cli video-chapter "Filling Form" --description="Entering test data" --duration=2000
playwright-cli fill e2 "test input"

# 停止并保存
playwright-cli video-stop
```

## 最佳实践

### 1. 使用描述性的文件名

```bash
# 在文件名中带上上下文
playwright-cli video-start recordings/login-flow-2024-01-15.webm
playwright-cli video-start recordings/checkout-test-run-42.webm
```

### 2. 完整录制脚本流程。

当为用户录制视频，或把视频作为工作成果的证明时，最好先编写一段代码片段，再用 run-code 执行它。
这样可以插入适当的停顿并为视频添加注释。Playwright 为此提供了新的 API。

1) 用 CLI 走一遍场景，记录下所有 locator 和动作。后面需要这些 locator 来取它们的 bounding box 做高亮。
2) 按预期脚本创建视频用的文件（见下）。用带 delay 的 pressSequentially 获得自然的打字效果，并设置合理的停顿。
3) 使用 playwright-cli run-code --filename your-script.js

**重要**：覆盖层是 `pointer-events: none` — 它们不会干扰页面交互。你可以在点击、填写或在页面上执行任何动作时，安全地让常驻覆盖层保持可见。

```js
async page => {
  await page.screencast.start({ path: 'video.webm', size: { width: 1280, height: 800 } });
  await page.goto('https://demo.playwright.dev/todomvc');

  // 显示一张章节卡片 — 会模糊页面并显示一个对话框。
  // 阻塞到 duration 到期，然后自动移除。
  // 简单场景可以直接用它，但也随时可以自己手工打造漂亮的覆盖层，
  // 通过 await page.screencast.showOverlay() 实现。
  await page.screencast.showChapter('Adding Todo Items', {
    description: 'We will add several items to the todo list.',
    duration: 2000,
  });

  // 执行动作
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Walk the dog', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1000);

  // 显示下一个章节
  await page.screencast.showChapter('Verifying Results', {
    description: 'Checking the item appeared in the list.',
    duration: 2000,
  });

  // 添加一个常驻注释，在你执行动作期间一直显示。
  // 覆盖层是 pointer-events: none，因此不会挡住点击。
  const annotation = await page.screencast.showOverlay(`
    <div style="position: absolute; top: 8px; right: 8px;
      padding: 6px 12px; background: rgba(0,0,0,0.7);
      border-radius: 8px; font-size: 13px; color: white;">
      ✓ Item added successfully
    </div>
  `);

  // 在注释可见的情况下继续执行动作
  await page.getByRole('textbox', { name: 'What needs to be done?' }).pressSequentially('Buy groceries', { delay: 60 });
  await page.getByRole('textbox', { name: 'What needs to be done?' }).press('Enter');
  await page.waitForTimeout(1500);

  // 完成后移除注释
  await annotation.dispose();

  // 也可以高亮相关的 locator 并给出上下文注释。
  const bounds = await page.getByText('Walk the dog').boundingBox();
  await page.screencast.showOverlay(`
    <div style="position: absolute;
      top: ${bounds.y}px;
      left: ${bounds.x}px;
      width: ${bounds.width}px;
      height: ${bounds.height}px;
      border: 1px solid red;">
    </div>
    <div style="position: absolute;
      top: ${bounds.y + bounds.height + 5}px;
      left: ${bounds.x + bounds.width / 2}px;
      transform: translateX(-50%);
      padding: 6px;
      background: #808080;
      border-radius: 10px;
      font-size: 14px;
      color: white;">Check it out, it is right above this text
    </div>
  `, { duration: 2000 });

  await page.screencast.stop();
}
```

放手发挥创意，覆盖层的能力很强。

### 覆盖层 API 摘要

| 方法 | 使用场景 |
|--------|----------|
| `page.screencast.showChapter(title, { description?, duration?, styleSheet? })` | 带模糊背景的全屏章节卡片 — 适合章节切换 |
| `page.screencast.showOverlay(html, { duration? })` | 自定义 HTML 覆盖层 — 用于标注、标签、高亮 |
| `disposable.dispose()` | 移除不带 duration 添加的常驻覆盖层 |
| `page.screencast.hideOverlays()` / `page.screencast.showOverlays()` | 临时隐藏/显示全部覆盖层 |

## 追踪 vs 视频

| 特性 | 视频 | 追踪 |
|---------|-------|---------|
| 输出 | WebM 文件 | 追踪文件（可在 Trace Viewer 中查看） |
| 展示内容 | 画面录制 | DOM 快照、网络、控制台、动作 |
| 使用场景 | 演示、文档 | 调试、分析 |
| 体积 | 较大 | 较小 |

## 限制

- 录制会给自动化带来轻微开销
- 大体积录像会占用可观的磁盘空间
