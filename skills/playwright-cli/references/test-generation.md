# 测试生成（规划 → 生成 → 修复）

使用 `playwright-cli` 编写和维护 Playwright 测试的端到端工作流。每个 `playwright-cli` 动作都会输出等价的 Playwright TypeScript 代码，而这些生成的代码就是所有测试的原始素材。以下章节可以独立使用：

- **生成机制** — 其他一切所依赖的核心机制：动作变成 TypeScript，以及如何添加断言。
- **规划** — 探索应用，产出一份描述要测什么的 spec 文件。
- **生成** — 把 spec 变成 Playwright 测试文件。如果 spec 含糊或已过时，就更新它。
- **修复** — 诊断失败的测试，修好代码，并让 spec 与实际情况一致。

规划 / 生成 / 修复都依赖同一套机制：在后台运行 `npx playwright test --debug=cli`，然后用 `playwright-cli attach tw-XXXX` 交互式地驱动已暂停的页面。参见 [playwright-tests.md](playwright-tests.md) 中的 debug/attach 机制。
## 0. 生成机制

你用 `playwright-cli` 执行的每一个动作都会生成对应的 Playwright TypeScript 代码。这段代码会出现在输出中，可以直接复制到测试文件里。

```bash
# 启动会话
playwright-cli open https://example.com/login

# 拍快照以查看元素
playwright-cli snapshot
# 输出显示：e1 [textbox "Email"], e2 [textbox "Password"], e3 [button "Sign In"]

# 填写表单字段 - 自动生成代码
playwright-cli fill e1 "user@example.com"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');

playwright-cli fill e2 "password123"
# Ran Playwright code:
# await page.getByRole('textbox', { name: 'Password' }).fill('password123');

playwright-cli click e3
# Ran Playwright code:
# await page.getByRole('button', { name: 'Sign In' }).click();
```

### 组装测试文件

把生成的代码收集到一个 Playwright 测试中：

```typescript
import { test, expect } from '@playwright/test';

test('login flow', async ({ page }) => {
  // 来自 playwright-cli 会话的生成代码：
  await page.goto('https://example.com/login');
  await page.getByRole('textbox', { name: 'Email' }).fill('user@example.com');
  await page.getByRole('textbox', { name: 'Password' }).fill('password123');
  await page.getByRole('button', { name: 'Sign In' }).click();

  // 添加断言
  await expect(page).toHaveURL(/.*dashboard/);
});
```

### 使用语义化 locator

生成的代码在可能时使用基于 role 的 locator，这类 locator 更稳健：

```typescript
// 生成的（好 - 语义化）
await page.getByRole('button', { name: 'Submit' }).click();

// 避免（脆弱 - CSS 选择器）
await page.locator('#submit-btn').click();
```

### 录制之前先探索

在录制动作之前先拍快照，理解页面结构：

```bash
playwright-cli open https://example.com
playwright-cli snapshot
# 查看元素结构
playwright-cli click e5
```

### 手工添加断言

生成的代码只捕获动作，不包含断言。在你的测试中用下列推荐 matcher 之一添加期望：

- `toBeVisible()` — 元素已渲染且可见
- `toHaveText(text)` — 元素文本内容匹配
- `toHaveValue(value) / toBeEmpty()` — input/select 的值匹配
- `toBeChecked() / toBeUnchecked()` — checkbox 状态匹配
- `toMatchAriaSnapshot(snapshot)` — 页面（或 locator）匹配一份部分无障碍快照

用 `playwright-cli generate-locator <target>` 生成断言用的 locator 表达式，用 snapshot/eval 命令捕获期望值。

断言文本内容时，确保生成的 locator 不包含元素自身的文本。`getByTestId()` 或 `getByLabel()` 通常与文本断言配合得很好。当 locator 是基于文本的时候，优先用 `toBeVisible()` 代替。

用于匹配的快照不必包含全部信息 — 只捕获断言所必需的部分即可。不稳定的值可以用正则表达式。

```bash
# 为某个元素引用取得稳定的 locator，用于断言
playwright-cli --raw generate-locator e5
# getByRole('button', { name: 'Submit' })

# 捕获期望的文本内容，用于 toHaveText
playwright-cli --raw eval "el => el.textContent" e5

# 捕获期望的输入值，用于 toHaveValue/toBeEmpty
playwright-cli --raw eval "el => el.value" e5

# 捕获期望的 aria 快照，用于 toMatchAriaSnapshot/toBeChecked
# （整页，或用 ref 限定到某个区域）
playwright-cli --raw snapshot
playwright-cli --raw snapshot e5
```

```typescript
// 生成的动作
await page.getByRole('button', { name: 'Submit' }).click();

// 使用上述输出手写断言：
await expect(page.getByRole('alert', { name: 'Success' })).toBeVisible();
await expect(page.getByTestId('main-header')).toHaveText('Welcome, user');
await expect(page.getByRole('textbox', { name: 'Email' })).toHaveValue('user@example.com');
await expect(page.getByRole('checkbox', { name: 'Enable notifications' })).toBeChecked();

// toMatchAriaSnapshot 作用于整页，会找到匹配的区域
await expect(page).toMatchAriaSnapshot(`
  - heading "Welcome, user"
  - link /\\d+ new messages?/
  - button "Sign out"
`);

// toMatchAriaSnapshot 限定在某个区域
await expect(page.getByRole('navigation')).toMatchAriaSnapshot(`
  - link "Home"
  - link /\\d+ new messages?/
  - link "Profile"
`);
```## 1. 规划

目标：产出一份 spec 文件（例如 `specs/<feature>.plan.md`），列举要测试的场景。**务必**把 spec 写入文件。

### 1.1 前置条件：工作区

在做任何事之前，先确认工作区已安装 Playwright：

```bash
# 以下任一条都能确认工作区可用：
test -f playwright.config.ts || test -f playwright.config.js
npx --no-install playwright --version
```

如果没有安装 Playwright，先初始化一个，并让用户选择默认选项：

```bash
npm init playwright@latest
```

### 1.2 前置条件：种子测试

**种子测试**（seed test）是一个最小测试，它把页面带到每个场景的起始状态：导航到应用、必要的登录、功能开关等。场景假定在种子之后*从头*开始。`--debug=cli` 会在这个测试*内部*暂停，因此种子就是每一次规划和生成会话的起点。

最小可用的种子：

```ts
// tests/seed.spec.ts
import { test } from '@playwright/test';

test('seed', async ({ page }) => {
  await page.goto('https://example.com/');
});
```

更推荐的做法 — 把导航放进 fixture，让场景测试复用它：

```ts
// tests/fixtures.ts
import { test as baseTest } from '@playwright/test';
export { expect } from '@playwright/test';

export const test = baseTest.extend({
  page: async ({ page }, use) => {
    await page.goto('https://example.com/');
    await use(page);
  },
});
```

```ts
// tests/seed.spec.ts
import { test } from './fixtures';

test('seed', async ({ page }) => {
  // fixture 已完成导航。这个空函数体用来告诉 agent 从哪里开始。
});
```

如果不存在种子，就创建一个至少能导航到应用的种子。

### 1.3 探索应用

在后台通过种子启动应用，然后附加：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/seed.spec.ts --debug=cli
# 等待 "Debugging Instructions" 和会话名 tw-XXXX
playwright-cli attach tw-XXXX
```

恢复执行让种子跑起来，然后探测应用：

```bash
playwright-cli resume                   # 恢复执行，让种子测试完整运行
playwright-cli snapshot                 # 清点可交互元素
playwright-cli click e5                 # 跟随某条流程
playwright-cli eval "location.href"     # 读取 URL / 状态
playwright-cli show --annotate          # 请用户指向某个东西
```

梳理清楚：

- 可交互面（表单、按钮、列表、过滤器、模态框）。
- 主要用户旅程的端到端流程。
- 边缘情况：空状态、校验错误、超长输入、边界值。
- 持久化：刷新、local/session storage、URL 片段。
- 导航：哪些控件会改变 URL，前进/后退的行为。

**重要**：不要直接用 playwright-cli 打开应用 url，始终通过测试走，以便捕获其中所做的自定义设置。
**重要**：探索完成后停止后台测试。

### 1.4 编写 spec 文件

保存到 `specs/<feature>.plan.md`。使用以下结构：

```markdown
# <Feature> Test Plan

## Application Overview

<一段描述该功能做什么、为何重要的文字。>

## Test Scenarios

### 1. <Group Name>

**Seed:** `tests/seed.spec.ts`

#### 1.1. <kebab-case-scenario-name>

**File:** `tests/<group>/<kebab-case-scenario-name>.spec.ts`

**Steps:**
  1. <具体的用户步骤>
    - expect: <可观察的结果>
    - expect: <另一个可观察的结果>
  2. <下一步>
    - expect: <结果>

#### 1.2. <next-scenario>
...

### 2. <Next Group>

**Seed:** `tests/seed.spec.ts`
...
```

指导原则：

- 每个场景彼此独立，从种子的全新状态开始 — 绝不要串联场景。
- 场景名用 kebab-case，并与测试文件名一致（`should-add-single-todo` → `should-add-single-todo.spec.ts`）。
- 覆盖正常路径、边缘情况、校验、负向流程、持久化。
- 步骤写在用户层面（"在输入框中输入 'Buy milk'"），而非 API 层面（"调用 `fill`"）。
- 把可观察的结果写在 `- expect:` 条目里；每一条在生成阶段都会变成一个断言。
## 2. 生成

目标：取一份 spec 文件，产出 Playwright 测试文件。若 spec 已偏离实际情况，可选地更新它。

### 2.1 输入

- **Spec 文件**，例如 `specs/basic-operations.plan.md`。
- **目标**：单个场景（例如 `1.2`）、整组（`1`）或全部。
- **种子文件**，从该场景所属分组的 `**Seed:**` 行读取。

### 2.2 生成单个场景

对每个目标场景，按顺序处理（绝不要并行 — 场景共享同一个种子会话）：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test <seed-file> --debug=cli   # 后台运行
playwright-cli attach tw-XXXX
# 恢复执行
```

**不要**直接用 playwright-cli 打开应用 url，始终通过测试走，以便捕获其中所做的自定义设置。

用 `playwright-cli` 逐步走完场景的 `Steps:`，把 spec 当作计划，把实际运行的应用当作事实来源。若某一步含糊（"点击按钮" — 哪个按钮？）、引用了已不存在的元素，或与应用的实际行为矛盾，就凭判断处理：把 spec 更新为应用真实的做法，然后继续。在生成过程中修改 spec 是预期之内的。

每个动作都会打印等价的 Playwright TypeScript（参见 [How generation works](#0-how-generation-works)）：

```bash
playwright-cli snapshot                         # 查找 ref
playwright-cli fill e3 "John Doe"               # -> page.getByRole('textbox', {...}).fill(...)
playwright-cli press Enter
playwright-cli click e7
```

为每一条 `- expect:` 条目添加显式断言。细节参见 [How generation works](#0-how-generation-works)。

收集生成的代码，把测试文件写到 spec 中给出的路径：

```ts
// spec: specs/basic-operations.plan.md
// seed: tests/seed.spec.ts
import { test, expect } from './fixtures';   // 若无 fixtures 文件则用 '@playwright/test'

test.describe('Signing in and out', () => {
  test('should sign in', async ({ page }) => {
    // 1. 导航到应用
    // （由种子 fixture 处理）

    // 2. 在用户名字段输入 'John Doe'
    await page.getByRole('textbox', { name: 'username' }).fill('John Doe');

    // 3. 输入密码
    await page.getByRole('textbox', { name: 'password' }).fill('TestPassword');

    // 4. 按 Enter 提交
    await page.getByRole('textbox', { name: 'password' }).press('Enter');

    await expect(page.getByRole('heading')).toContainText('Welcome, John Doe!');
  });
});
```

规则：

- **每个文件一个测试。** 文件路径、describe 名称、测试名称都逐字取自 spec（去掉序号）。
- 在每个编号步骤的动作之前，加上 `// N. <步骤文字>` 注释前缀。
- describe 分组名逐字取自 spec（不带 `1.` 序号）。
- 若项目有 `./fixtures` 就从那里导入，否则从 `@playwright/test` 导入。
- **重要**：在进入下一个场景之前，关闭 CLI 会话并停止后台测试。

### 2.3 生成多个场景

对目标场景逐个循环执行 2.2，每个之间重启种子，使每个测试都从干净的页面开始。由于生成的会话名唯一，并行处理是安全的 - 只需确保每次测试运行都被停止。

### 2.4 运行生成的测试

生成之后，把新测试跑一遍：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts
```

任何失败都转到第 3 节。
## 3. 修复

目标：修复失败的测试，并在应用预期行为发生变化时更新 spec。

### 3.1 找出失败的测试

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test
```

记录失败的 `<file>:<line>` 条目列表，逐个处理。不要尝试并行修复 — 共享状态和单一的 CLI 会话会让并行修复很脆弱。

### 3.2 调试单个失败

在后台以 debug 模式运行这个失败的测试，然后附加：

```bash
PLAYWRIGHT_HTML_OPEN=never npx playwright test tests/<group>/<scenario>.spec.ts:<line> --debug=cli
# 等待 "Debugging Instructions" 和 tw-XXXX 会话名
playwright-cli attach tw-XXXX
```

测试在开始处暂停。单步向前或运行到失败动作/断言之前，然后诊断：

```bash
playwright-cli snapshot                # 元素是否变化 / 移动 / 改名了？
playwright-cli console                 # 应用侧有报错吗？
playwright-cli requests                # 请求失败？payload 不对？
playwright-cli show --annotate         # 请用户指向某个位置
```

常见原因：选择器漂移、新增了包裹元素、label/ARIA 改名、时序问题（过渡动画、异步加载）、应用里更新了断言文本、测试数据在多次运行之间泄漏。

用 `playwright-cli` 演练修正后的交互 — 输出中生成的代码就是你要粘回测试里的内容。

### 3.3 应用修复

编辑测试文件：更新 locator、断言、步骤顺序或输入，使之与修正后的行为一致。停止后台 debug 运行。重跑该单个测试确认通过。

绝不要通过跳过 hook 或添加 sleep 来"修复"。绝不要使用 `networkidle`。

### 3.4 与 spec 对齐

打开测试文件中由 `// spec:` 头部引用的 spec，找到与该测试对应的场景。

- **修复纯属技术性**（locator 漂移、更好的断言形态），且 spec 描述的用户层面行为仍与应用一致 → 不动 spec。
- **修复改变了 spec 所描述的用户可见步骤、输入、顺序或预期结果** → 更新 spec 使之符合实际情况。保持场景 id 和文件路径不变；只改步骤 / expect 行。
- **无法判断应用的变化是有意为之**（spec 过时）**还是回归**（测试是对的，应用错了）→ **停下来询问用户**。提供：
  - 场景 id（例如 `2.3`），
  - 不再匹配的 spec 行，
  - 观察到的应用行为（引用一段快照片段或具体结果）。

只有在用户回答之后，才去更新 spec（有意的变更）或把测试标记/归档为覆盖某个 bug（回归）。

### 3.5 迭代与放弃

- 一次修一个失败；每修一个就重跑。
- 如果经过彻底调查，你确信测试是对的而应用是错的，*并且*用户已确认这是 bug：把该测试标记为 `test.fixme(...)`，并用注释指向用户的决定或 issue 链接。绝不要静默跳过。
## 交叉引用

| 要做… | 参见 |
|---|---|
| `--debug=cli` / attach 机制 | [playwright-tests.md](playwright-tests.md) |
| 在探索/生成期间 mock 请求 | [request-mocking.md](request-mocking.md) |
| 管理 CLI 浏览器会话 | [session-management.md](session-management.md) |
