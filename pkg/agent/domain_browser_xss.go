package agent

// P14-3：浏览器 XSS 执行断言。
//
// 纪律：Go 侧只做依赖发现 + 进程编排 + 结果判定，浏览器逻辑交给本机已有
// playwright（不自己下载 chromium）；依赖不可用时整项阻塞返回 inconclusive，
// 不把「没跑成」降级成「没执行」的假阳性。只答 payload 是否真正执行，
// 不替 report_finding 升格，不等于影响等级。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

const (
	browserXSSDefaultTimeout = 20
	browserXSSDefaultWaitMS  = 1500
	browserXSSMaxWaitMS      = 10000
	browserXSSMaxDialogs     = 20
	browserXSSMaxConsole     = 50
)

// browserXSSScript 只收集观测，不做判定：dialog 与 console 原文回传 Go 侧逐字比对。
var browserXSSScript = `const mod = process.argv[2];
const channel = process.argv[3] || 'chrome';
const url = process.argv[4];
const timeoutMS = Number(process.argv[5]);
const waitMS = Number(process.argv[6]);
const { chromium } = require(mod);
(async () => {
  const browser = await chromium.launch({ headless: true, channel: channel });
  const page = await browser.newPage();
  const dialogs = [];
  const consoleLines = [];
  page.on('dialog', async d => {
    if (dialogs.length < ` + strconv.Itoa(browserXSSMaxDialogs) + `) dialogs.push(String(d.message()));
    await d.dismiss().catch(() => {});
  });
  page.on('console', m => {
    if (consoleLines.length < ` + strconv.Itoa(browserXSSMaxConsole) + `) consoleLines.push(m.type() + ': ' + m.text());
  });
  let navError = '';
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: timeoutMS });
  } catch (e) { navError = String(e.message || e); }
  await page.waitForTimeout(waitMS);
  console.log(JSON.stringify({ dialogs: dialogs, console_lines: consoleLines, nav_error: navError }));
  await browser.close();
})().catch(e => {
  console.log(JSON.stringify({ error: String(e.message || e) }));
});`

type browserDeps struct {
	Node       string
	Playwright string
	Channel    string
}

type browserXSSResult struct {
	Verdict    string              `json:"verdict"`
	Marker     string              `json:"marker"`
	Dialogs    []string            `json:"dialogs,omitempty"`
	Console    []string            `json:"console_lines,omitempty"`
	Blocked    bool                `json:"blocked,omitempty"`
	Reason     string              `json:"reason,omitempty"`
	Computable *computableEvidence `json:"computable,omitempty"`
	Note       string              `json:"note"`
}

func browserXSSNote(verdict string) string {
	switch verdict {
	case "executed":
		return "payload 在无头浏览器里真正触发了 alert/console——只说明执行成立，不等于影响等级；把本结果连同页面证据交 report_finding，由人按四级台阶确认"
	case "not_executed":
		return "本次没有观测到 payload 执行——不等于绝对安全：CSP/过滤/触发条件未满足都可能如此，按 playbook 止损转向"
	default:
		return "浏览器依赖或页面导航不可用，整项阻塞：不把「没跑成」当成「没执行」，先修依赖或确认目标可达再验"
	}
}

// findPlaywrightModule 只发现本机已有包，绝不下载：显式 env → npx 缓存 → 当前目录。
func findPlaywrightModule() string {
	if v := strings.TrimSpace(os.Getenv("RAPIER_PLAYWRIGHT_MODULE")); v != "" {
		return v
	}
	if cwd, err := os.Getwd(); err == nil {
		p := filepath.Join(cwd, "node_modules", "playwright")
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		matches, _ := filepath.Glob(filepath.Join(home, ".npm", "_npx", "*", "node_modules", "playwright"))
		if len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	return ""
}

func discoverBrowserDeps() browserDeps {
	d := browserDeps{Channel: strings.TrimSpace(os.Getenv("RAPIER_PLAYWRIGHT_CHANNEL"))}
	if d.Channel == "" {
		d.Channel = "chrome" // 用系统已装浏览器，不下载 chromium
	}
	if node, err := exec.LookPath("node"); err == nil {
		d.Node = node
	}
	d.Playwright = findPlaywrightModule()
	return d
}

func containsMarker(lines []string, marker string) bool {
	if marker == "" {
		return false
	}
	for _, s := range lines {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

// browserXSSVerdict 纯判定：导航/启动失败 → inconclusive；alert 或 console 命中 → executed。
func browserXSSVerdict(marker string, alertHit, consoleHit bool, failed bool) string {
	if failed {
		return "inconclusive"
	}
	if alertHit || consoleHit {
		return "executed"
	}
	return "not_executed"
}

func browserXSSCompute(marker string, alertHit, consoleHit bool, dialogs, consoleLines []string) *computableEvidence {
	lines := []string{
		fmt.Sprintf("marker=%q, alert_hit=%t, console_hit=%t", marker, alertHit, consoleHit),
		fmt.Sprintf("dialogs=%d, console_lines=%d", len(dialogs), len(consoleLines)),
	}
	return &computableEvidence{
		Arithmetic: lines,
		Fields:     []string{"dialogs", "console_lines", "marker"},
		Basis:      computableBasis,
	}
}

// runBrowserXSS 写临时脚本并跑一次 node；依赖路径由调用方注入，便于测试。
func runBrowserXSS(ctx context.Context, deps browserDeps, workDir, target, marker string, timeoutSec, waitMS int) (browserXSSResult, error) {
	if deps.Node == "" || deps.Playwright == "" {
		return browserXSSResult{
			Verdict: "inconclusive", Blocked: true,
			Reason: fmt.Sprintf("node=%q playwright=%q", deps.Node, deps.Playwright),
			Note:   browserXSSNote("inconclusive"),
		}, nil
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return browserXSSResult{}, err
	}
	script := filepath.Join(workDir, "browser-xss-assert.js")
	if err := os.WriteFile(script, []byte(browserXSSScript), 0o600); err != nil {
		return browserXSSResult{}, err
	}
	defer os.Remove(script) //nolint:errcheck

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second+5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, deps.Node, script, deps.Playwright, deps.Channel,
		target, strconv.Itoa(timeoutSec*1000), strconv.Itoa(waitMS))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return browserXSSResult{
			Verdict: "inconclusive", Blocked: true,
			Reason: strings.TrimSpace(string(out)) + " | " + err.Error(),
			Note:   browserXSSNote("inconclusive"),
		}, nil
	}
	var parsed struct {
		Dialogs     []string `json:"dialogs"`
		ConsoleLine []string `json:"console_lines"`
		NavError    string   `json:"nav_error"`
		Error       string   `json:"error"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return browserXSSResult{
			Verdict: "inconclusive", Blocked: true,
			Reason: "脚本输出不是 JSON: " + strings.TrimSpace(string(out)),
			Note:   browserXSSNote("inconclusive"),
		}, nil
	}
	failed := parsed.Error != "" || parsed.NavError != ""
	alertHit := containsMarker(parsed.Dialogs, marker)
	consoleHit := containsMarker(parsed.ConsoleLine, marker)
	verdict := browserXSSVerdict(marker, alertHit, consoleHit, failed)
	return browserXSSResult{
		Verdict: verdict, Marker: marker,
		Dialogs: parsed.Dialogs, Console: parsed.ConsoleLine,
		Reason:     strings.TrimSpace(parsed.Error + " " + parsed.NavError),
		Computable: browserXSSCompute(marker, alertHit, consoleHit, parsed.Dialogs, parsed.ConsoleLine),
		Note:       browserXSSNote(verdict),
	}, nil
}

// browserXSSAssert 工具：一次真实浏览器加载，零推理判定 payload 是否执行。
func (t *ToolSet) browserXSSAssert() actool.CoreTool {
	return writeTool("browser_xss_assert",
		"浏览器 XSS 执行断言（零推理）：用本机已有 playwright + 系统 Chrome 无头打开 url，监听 alert 与 console，逐字比对 marker；命中判 executed=payload 真正执行，未命中判 not_executed=不代表绝对安全（CSP/过滤/触发条件都可能拦住），启动失败或导航失败判 inconclusive=整项阻塞。依赖缺失时整项阻塞，绝不把没跑成降级成没执行；不自己下载浏览器，可用 RAPIER_PLAYWRIGHT_MODULE / RAPIER_PLAYWRIGHT_CHANNEL 指向本机已有包与浏览器通道。只答执行是否成立，不替 report_finding 升格、不等于影响等级。单次只开一个页面，dialog/console 输出有硬上限。",
		obj(map[string]any{
			"url":     str("待验证 URL（应已含 XSS payload）"),
			"marker":  str("payload 执行时应出现在 alert 或 console 里的字串"),
			"wait_ms": intp("页面加载后等待毫秒数，默认 1500，上限 10000"),
			"timeout": intp("单条请求超时秒数，默认 20"),
		}, "url", "marker"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL     string `json:"url"`
				Marker  string `json:"marker"`
				WaitMS  int    `json:"wait_ms"`
				Timeout int    `json:"timeout"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if strings.TrimSpace(a.URL) == "" || strings.TrimSpace(a.Marker) == "" {
				return actool.Errorf("url 与 marker 都必填"), nil
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = browserXSSDefaultTimeout
			}
			waitMS := a.WaitMS
			if waitMS <= 0 {
				waitMS = browserXSSDefaultWaitMS
			}
			if waitMS > browserXSSMaxWaitMS {
				return actool.Errorf(fmt.Sprintf("wait_ms 上限 %d", browserXSSMaxWaitMS)), nil
			}
			deps := discoverBrowserDeps()
			res, err := runBrowserXSS(ctx, deps, t.taskRoot(), a.URL, a.Marker, timeout, waitMS)
			if err != nil {
				return actool.Errorf("浏览器断言执行失败：" + err.Error()), nil
			}
			return jsonResult(res)
		})
}
