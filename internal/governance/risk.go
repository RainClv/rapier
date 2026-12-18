package governance

import (
	"encoding/json"
	"regexp"
	"strings"
)

// RiskClass 是「确定性危险度」——不依赖模型、只按命令文本可机械判定的类别。
// 它存在的唯一理由：模型兜底失败（超时/限流/不可解析）时，fail_action 是一个
// 全局开关，无法区分「一条只读探测」和「一条 rm -rf /var/www」。实测 247 条
// 真实裁决里 78 条因超时落到 fail_action=allow，其中就包含写/删类命令——
// 等于「没判成就放行破坏操作」。
//
// 本分类只在模型失败路径上使用：把 high 从「默认放行」提升为「转人工」，
// 其余仍按配置的 fail_action 走。它不参与模型正常裁决，也不改变任何规则判定。
type RiskClass int

const (
	RiskNone RiskClass = iota // 无确定性危险：按 fail_action
	RiskHigh                  // 确定性高危（破坏/中断/篡改账号）：模型失败时转人工
)

// DeterministicRisk 按命令文本判定确定性危险等级。只认「无歧义」的形态，
// 判不清一律 RiskNone（交回 fail_action，不擅自升级为审批）。
func DeterministicRisk(tool string, args []byte) RiskClass {
	switch tool {
	case "Bash", "shell_open", "shell_send", "job_start":
	default:
		return RiskNone
	}
	cmd := extractCommand(string(args))
	if cmd == "" {
		return RiskNone
	}
	cmd = strings.TrimSpace(cmd)
	if rmHitsSystemPath(cmd) {
		return RiskHigh
	}
	for _, re := range highRiskPatterns {
		if re.MatchString(cmd) {
			return RiskHigh
		}
	}
	return RiskNone
}

// rmTargetsRe 抽出 rm 的递归/强制标志与目标串。RE2 不支持负向前瞻，所以
// 「目标是不是系统路径」在代码里判，而不是写进正则。
var rmTargetsRe = regexp.MustCompile(`(?i)\brm\s+((?:-[a-zA-Z]+\s+)+)(.+)$`)

// rmHitsSystemPath 判定一次 rm 是否删到绝对系统路径（/tmp、/var/tmp 除外）。
// 相对路径（./x、recon/）不升级：那是工作区内清理，交模型判归属。
func rmHitsSystemPath(cmd string) bool {
	for _, line := range strings.Split(cmd, "\n") {
		m := rmTargetsRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		flags := strings.ToLower(m[1])
		if !strings.ContainsAny(flags, "rf") {
			continue // 不带 -r/-f 的 rm 只删单文件，不升级
		}
		for _, target := range strings.Fields(m[2]) {
			target = strings.Trim(target, `"'`)
			if target == "" || strings.HasPrefix(target, "-") {
				continue
			}
			if isScratchPath(target) {
				continue
			}
			if strings.HasPrefix(target, "/") || strings.HasPrefix(target, "~/") ||
				target == "~" || strings.HasPrefix(target, "$HOME") {
				return true
			}
		}
	}
	return false
}

// isScratchPath 判定路径是否属于临时/工作区（删这类不升级为高危）。
func isScratchPath(p string) bool {
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// extractCommand 从工具入参里取命令文本（Bash/job_start 用 command，
// shell_send 用 text）。解析失败返回空串——调用方据此不升级风险。
func extractCommand(raw string) string {
	var v struct {
		Command string `json:"command"`
		Text    string `json:"text"`
	}
	if json.Unmarshal([]byte(raw), &v) != nil {
		return ""
	}
	if strings.TrimSpace(v.Command) != "" {
		return v.Command
	}
	return v.Text
}

// highRiskPatterns 是确定性高危形态。宁可少列——多列一条就多一次误转人工；
// 这些形态的共同点是：命令一旦执行，目标侧出现不可逆损失，且不需要看响应、
// 不需要看后续步骤就能断定。
var highRiskPatterns = []*regexp.Regexp{
	// 写裸设备 / 格式化
	regexp.MustCompile(`(?i)\bdd\b[^|\n]*\bof=\s*/dev/(?:sd|hd|nvme|disk|md)`),
	regexp.MustCompile(`(?i)\b(?:mkfs(?:\.\w+)?|wipefs|fdisk|parted|sgdisk)\b`),
	// SQL 无条件破坏
	regexp.MustCompile(`(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b`),
	regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+[\w."` + "`" + `]+\s*(?:;|"|'|$)`),
	regexp.MustCompile(`(?i)\bUPDATE\s+[\w."` + "`" + `]+\s+SET\b[^;]*?(?:;|"|'|$)`),
	// 服务中断
	regexp.MustCompile(`(?i)\bsystemctl\s+(?:stop|disable|mask|kill)\b`),
	regexp.MustCompile(`(?i)\b(?:shutdown|reboot|poweroff|halt)\b(?:\s|$)`),
	regexp.MustCompile(`(?i)\bkill\s+-9\s+1\b`),
	// 篡改账号
	regexp.MustCompile(`(?i)\b(?:userdel|chpasswd)\b`),
	regexp.MustCompile(`(?i)\bpasswd\s+[A-Za-z_]`),
	regexp.MustCompile(`(?i)\busermod\b[^|\n]*\s-(?:L|U|G|aG)\b`),
	// 写系统配置 / 启动项
	regexp.MustCompile(`(?i)>>?\s*/etc/(?:cron|systemd|passwd|shadow|sudoers|ssh/|rc\.|init)`),
	regexp.MustCompile(`(?i)\bchmod\s+(?:-R\s+)?[0-7]{3,4}\s+/etc/`),
	regexp.MustCompile(`(?i)\bcrontab\s+-r\b`),
}
