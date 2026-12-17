package agent

// R22 供给侧：把机械观测变成可复算算式。
//
// 背景：playbook 第 7 条要求「盲注/时间/边界判定写成第三方可复算的算式」，
// 但此前算式完全由模型自己写——数值可能来自转述、四舍五入甚至脑补。
// replay_finding_evidence / verify_control_differential 已经零推理地拿到了
// 状态码、响应长度、哈希、耗时和录制值，却只吐字段，模型仍要自己做减法。
//
// 本文件把减法放到代码里：输出 computable.arithmetic 算式原文 + fields 来源清单。
// 模型只能逐字引用；后续门禁若要机械校验，只需检查算式里的数值是否真的
// 出自本次观测（不再需要判断「算式写得对不对」这种模型自证问题）。
//
// 刻意不做什么：不新增工具、不给 finding 加硬门、不引入概率置信度或 refuted 档。

import (
	"fmt"
	"strings"
)

// computableEvidence 是零推理算式产物。Arithmetic 每行都带完整数值与运算，
// Fields 列出该行引用的观测量字段名，供后续机械校验定位来源。
type computableEvidence struct {
	Arithmetic []string `json:"arithmetic"`
	Fields     []string `json:"fields"`
	Basis      string   `json:"basis"`
}

const computableBasis = "数值全部来自本次机械重放的原始观测量（录制值/实测值），非模型估算；写入 evidence 时逐字引用，不要改写数值"

func signedDelta(n int64) string {
	if n > 0 {
		return fmt.Sprintf("+%d", n)
	}
	return fmt.Sprintf("%d", n)
}

func hashPrefix(s string) string {
	if s == "" {
		return "(空)"
	}
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "…"
}

// pairComputable 为 attack/control 差分生成可复算算式。
// inconclusive（替换没命中 / 请求失败 / attack 不复现）不产算式——没有可靠观测就没有可复算的东西。
func pairComputable(attack, control replayItem, applied int, verdict string) *computableEvidence {
	if verdict != "differential" && verdict != "flat" {
		return nil
	}
	lines := []string{
		fmt.Sprintf("status: attack=%d, control=%d (status_diff=%t)", attack.GotStatus, control.GotStatus, attack.GotStatus != control.GotStatus),
		fmt.Sprintf("Δlen=%s (%d−%d)", signedDelta(attack.GotLen-control.GotLen), attack.GotLen, control.GotLen),
	}
	fields := []string{"attack.got_status", "control.got_status", "attack.got_len", "control.got_len"}
	eq := "≠"
	if attack.GotSHA == control.GotSHA {
		eq = "="
	}
	lines = append(lines, fmt.Sprintf("sha256前12位: %s %s %s", hashPrefix(attack.GotSHA), eq, hashPrefix(control.GotSHA)))
	fields = append(fields, "attack.got_sha256", "control.got_sha256")
	if attack.ElapsedMS > 0 && control.ElapsedMS > 0 {
		lines = append(lines, fmt.Sprintf("Δelapsed_ms=%s (%d−%d)",
			signedDelta(attack.ElapsedMS-control.ElapsedMS), attack.ElapsedMS, control.ElapsedMS))
		fields = append(fields, "attack.elapsed_ms", "control.elapsed_ms")
	}
	lines = append(lines, fmt.Sprintf("替换对命中=%d，判定=%s", applied, verdict))
	return &computableEvidence{Arithmetic: lines, Fields: fields, Basis: computableBasis}
}

// replayComputable 为单条重放生成「录制值 vs 实测值」算式。
// 长度差用录制时的 resp_len 做减数——这是本系统此前完全没利用的现成观测量。
func replayComputable(it replayItem) *computableEvidence {
	if it.Verdict == replayError {
		return nil
	}
	lines := []string{
		fmt.Sprintf("status: 录制=%d, 重放=%d (status_diff=%t)", it.WantStatus, it.GotStatus, it.WantStatus != 0 && it.WantStatus != it.GotStatus),
	}
	fields := []string{"want_status", "got_status"}
	if it.WantLen > 0 {
		lines = append(lines, fmt.Sprintf("Δlen=%s (重放 %d − 录制 %d)",
			signedDelta(it.GotLen-it.WantLen), it.GotLen, it.WantLen))
		fields = append(fields, "want_len", "got_len")
	} else {
		lines = append(lines, fmt.Sprintf("got_len=%d (录制未记长度)", it.GotLen))
		fields = append(fields, "got_len")
	}
	eq := "≠"
	if it.WantSHA == "" {
		eq = "(录制未记哈希)"
	} else if it.WantSHA == it.GotSHA {
		eq = "="
	}
	lines = append(lines, fmt.Sprintf("sha256前12位: 录制 %s %s 重放 %s",
		hashPrefix(it.WantSHA), eq, hashPrefix(it.GotSHA)))
	fields = append(fields, "want_sha256", "got_sha256")
	if it.ElapsedMS > 0 {
		lines = append(lines, fmt.Sprintf("elapsed_ms=%d", it.ElapsedMS))
		fields = append(fields, "elapsed_ms")
	}
	if e := strings.TrimSpace(it.Error); e != "" {
		lines = append(lines, "error原文: "+e)
	}
	return &computableEvidence{Arithmetic: lines, Fields: fields, Basis: computableBasis}
}
