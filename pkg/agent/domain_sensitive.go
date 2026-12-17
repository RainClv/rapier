package agent

// R19（pentest-best 蒸馏）：六类敏感数据机械复核——把「未授权/越权读取类该不该收」
// 从 prompt 纪律升级为零推理扫描。
//
// 为什么需要它：pentest-best 的 Phase 3 有一条 RAPIER 没有的硬口径——读取类发现只收
// 实际读到的六类数据（身份证明文/密码明文/密码 hash/社保卡号/护照号/证书密钥值）；
// 读到文章、草稿、配置、统计、名单等普通内容一律不收，无论范围多大。RAPIER 的
// playbook 只判到「L2 可读 = 拿到不该拿的数据」，没回答「哪些数据才算」。
//
// 设计：纯本地正则扫描，零推理、零网络、零写图；输入已捕获的响应文本或任务目录内的
// 证据文件，输出六类命中数与**脱敏**样例。verdict=hit 才进入人工复核，none 则不收。
// 护照号与裸 hash 天然易误报，tool 只给候选，判定权仍留给人——这与 R18 的
// verify_control_differential（判响应是否由漏洞造成）正交：那个判因果，这个判价值。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// sensitiveRule 一类数据的匹配规则。Group>0 时取该捕获组作为「值」，否则取整条匹配。
// Go RE2 不支持 lookahead/lookbehind，边界检查由 sensitiveEdgeOK 手工补齐。
type sensitiveRule struct {
	Class string
	Re    *regexp.Regexp
	Group int
}

var sensitiveRules = []sensitiveRule{
	{"身份证明文", regexp.MustCompile(`[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]`), 0},
	{"密码明文", regexp.MustCompile(`(?i)["']?(?:password|passwd|pwd|pass|user_?pass|pass_?word|密码)["']?\s*[:=]\s*["']([^'"\s]{4,64})["']`), 1},
	{"密码明文", regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*([^\s'"<>{}]{4,64})`), 1},
	{"密码明文", regexp.MustCompile(`密码\s*[:：=]\s*([^\s，。;；'"]{4,64})`), 1},
	{"密码hash", regexp.MustCompile(`\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`), 0},
	{"密码hash", regexp.MustCompile(`\$argon2(?:id|i|d)\$[^\s"']{20,}`), 0},
	{"密码hash", regexp.MustCompile(`(?i)(?:hash|md5|sha1|sha256|sha512|摘要)["']?\s*[:=]\s*["']?([a-f0-9]{32,128})`), 1},
	{"社保卡", regexp.MustCompile(`(?:社保卡|社会保障卡)[号]?\s*[:：=]?\s*(\d{8,20})`), 1},
	{"护照号", regexp.MustCompile(`(?:[EG]\d{8}|[DSPdsp]\d{7,8})`), 0},
	{"证书密钥", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), 0},
	{"证书密钥", regexp.MustCompile(`-----BEGIN CERTIFICATE-----`), 0},
	{"证书密钥", regexp.MustCompile(`(?i)(?:access[_-]?key|secret[_-]?key|app[_-]?secret|accesskeyid|secretaccesskey|ak|sk)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{16,64})`), 1},
	{"证书密钥", regexp.MustCompile(`(?i)AKID[A-Za-z0-9]{10,}`), 0},
	{"证书密钥", regexp.MustCompile(`(?i)(?:jdbc|redis|mongodb|mysql|postgres(?:ql)?)://[^\s'"]{10,200}`), 0},
}

const (
	sensitiveMaxTextBytes = 256 << 10 // 单段文本上限，超出截断（证据原文通常在 32KB 内）
	sensitiveMaxFiles     = 16
	sensitiveMaxFileBytes = 2 << 20
	sensitiveMaxSamples   = 3 // 每类最多 3 条脱敏样例，防输出膨胀
	sensitiveDefaultCtx   = 120
)

type sensitiveHit struct {
	Class   string `json:"class"`
	Match   string `json:"match"`
	Context string `json:"context"`
}

type sensitiveScan struct {
	Counts  map[string]int `json:"counts"`
	Samples []sensitiveHit `json:"samples"`
}

func sensitiveAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// sensitiveEdgeOK 补 RE2 缺失的边界断言：身份证/护照/证书密钥的裸串前后不能是字母数字，
// 否则雪花 ID、URL 片段、变量名前缀会整片误报。
func sensitiveEdgeOK(r sensitiveRule, s string, lo, hi int) bool {
	switch r.Class {
	case "身份证明文", "护照号", "证书密钥":
		if lo > 0 && sensitiveAlnum(s[lo-1]) {
			return false
		}
		if hi < len(s) && sensitiveAlnum(s[hi]) {
			return false
		}
	}
	return true
}

func maskSecretValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func maskByClass(class, s string) string {
	if class == "身份证明文" && len(s) >= 10 {
		return s[:6] + "********" + s[len(s)-4:]
	}
	return maskSecretValue(s)
}

// maskContext 把上下文里所有规则命中的串整体替换为占位符——避免样例间互相泄露。
func maskContext(ctx string) string {
	for _, r := range sensitiveRules {
		ctx = r.Re.ReplaceAllStringFunc(ctx, func(m string) string {
			return "[" + r.Class + "·已脱敏]"
		})
	}
	return ctx
}

// scanSensitiveText 是纯函数，便于单测；不访问网络、不读文件。
func scanSensitiveText(s string, ctxChars int) sensitiveScan {
	out := sensitiveScan{Counts: map[string]int{}, Samples: []sensitiveHit{}}
	if ctxChars < 40 || ctxChars > 400 {
		ctxChars = sensitiveDefaultCtx
	}
	for _, r := range sensitiveRules {
		for _, ix := range r.Re.FindAllStringSubmatchIndex(s, -1) {
			lo, hi := ix[0], ix[1]
			if !sensitiveEdgeOK(r, s, lo, hi) {
				continue
			}
			value := s[lo:hi]
			if r.Group > 0 && len(ix) > r.Group*2+1 && ix[r.Group*2] >= 0 {
				value = s[ix[r.Group*2]:ix[r.Group*2+1]]
			}
			out.Counts[r.Class]++
			if out.Counts[r.Class] > sensitiveMaxSamples {
				continue
			}
			a, b := lo-ctxChars/2, hi+ctxChars/2
			if a < 0 {
				a = 0
			}
			if b > len(s) {
				b = len(s)
			}
			// 先把本次命中的原值替换掉，再做规则脱敏——否则非标准形态的同类值
			// （如不带 key= 的裸串）会在上下文里漏网。
			ctx := s[a:b]
			if value != "" {
				ctx = strings.ReplaceAll(ctx, value, "["+r.Class+"·已脱敏]")
			}
			out.Samples = append(out.Samples, sensitiveHit{
				Class:   r.Class,
				Match:   maskByClass(r.Class, value),
				Context: maskContext(ctx),
			})
		}
	}
	return out
}

// scanSensitiveData 工具：texts/paths 二选一或都给；paths 夹逼在任务工作目录内。
func (t *ToolSet) scanSensitiveData() actool.CoreTool {
	return readTool("scan_sensitive_data",
		"六类敏感数据机械复核（零推理、纯本地）：扫描已捕获的响应/证据文本，输出身份证明文/密码明文/密码hash/社保卡号/护照号/证书密钥的命中数与脱敏样例。verdict=hit 才进入人工复核，none 表示该未授权读取发现不收（越权读到文章/草稿/配置/统计/名单等普通内容一律不收）。护照号与裸 hash 易误报，必须人工逐条复核。不访问网络、不改图、输出全部脱敏。与 verify_control_differential 分工：那个判响应是否由漏洞造成，这个判造成的结果是否值得报。判据口径见技能 src-acceptance-gate。",
		obj(map[string]any{
			"texts":         map[string]any{"type": "array", "description": "已捕获的响应/证据文本数组；传原文，不要为此重新请求目标", "items": map[string]any{"type": "string"}},
			"paths":         map[string]any{"type": "array", "description": "证据文件路径数组（夹逼在任务工作目录内）；与 texts 至少给一个", "items": map[string]any{"type": "string"}},
			"context_chars": intp("命中上下文字符数，默认 120，上限 400"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Texts        []string `json:"texts"`
				Paths        []string `json:"paths"`
				ContextChars int      `json:"context_chars"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败：" + err.Error()), nil
			}
			if len(a.Texts) == 0 && len(a.Paths) == 0 {
				return actool.Errorf("texts 与 paths 至少给一个"), nil
			}
			if len(a.Paths) > sensitiveMaxFiles {
				return actool.Errorf(fmt.Sprintf("单次最多 %d 个文件", sensitiveMaxFiles)), nil
			}

			total := sensitiveScan{Counts: map[string]int{}, Samples: []sensitiveHit{}}
			merge := func(r sensitiveScan) {
				for k, v := range r.Counts {
					total.Counts[k] += v
				}
				for _, h := range r.Samples {
					n := 0
					for _, x := range total.Samples {
						if x.Class == h.Class {
							n++
						}
					}
					if n < sensitiveMaxSamples {
						total.Samples = append(total.Samples, h)
					}
				}
			}
			bytes := 0
			for _, text := range a.Texts {
				if len(text) > sensitiveMaxTextBytes {
					text = text[:sensitiveMaxTextBytes]
				}
				bytes += len(text)
				merge(scanSensitiveText(text, a.ContextChars))
			}

			files := 0
			if len(a.Paths) > 0 {
				workDir := strings.TrimSpace(t.runEnv.WorkDir)
				if workDir == "" {
					return actool.Errorf("paths 需要任务工作目录（当前未配置）——请改用 texts 直接传文本"), nil
				}
				root := filepath.Clean(workDir)
				rootReal := root
				if normalized, err := filepath.EvalSymlinks(root); err == nil {
					rootReal = normalized
				}
				for _, p := range a.Paths {
					if !filepath.IsAbs(p) {
						p = filepath.Join(root, p)
					}
					clean := filepath.Clean(p)
					rel, err := filepath.Rel(root, clean)
					if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
						return actool.Errorf("路径越界，拒绝读取：" + p), nil
					}
					// 符号链接可让词法上合法的路径指向任务目录外，解析后二次校验。
					resolved, err := filepath.EvalSymlinks(clean)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("读取 %s 失败：%v", p, err)), nil
					}
					relReal, err := filepath.Rel(rootReal, resolved)
					if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(os.PathSeparator)) {
						return actool.Errorf("路径越界，拒绝读取：" + p), nil
					}
					fi, err := os.Stat(resolved)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("读取 %s 失败：%v", p, err)), nil
					}
					if fi.Size() > sensitiveMaxFileBytes {
						return actool.Errorf(fmt.Sprintf("文件过大（%d 字节，上限 %d）：%s", fi.Size(), sensitiveMaxFileBytes, p)), nil
					}
					b, err := os.ReadFile(resolved)
					if err != nil {
						return actool.Errorf(fmt.Sprintf("读取 %s 失败：%v", p, err)), nil
					}
					files++
					bytes += len(b)
					merge(scanSensitiveText(string(b), a.ContextChars))
				}
			}

			verdict := "none"
			if len(total.Counts) > 0 {
				verdict = "hit"
			}
			return jsonResult(map[string]any{
				"verdict": verdict,
				"counts":  total.Counts,
				"samples": total.Samples,
				"scanned": map[string]any{"texts": len(a.Texts), "files": files, "bytes": bytes},
				"note":    "护照号/裸 hash 易误报，须人工逐条复核；六类 0 命中即不收。样例与上下文均已脱敏，复核请回看原始流量证据。",
			})
		})
}
