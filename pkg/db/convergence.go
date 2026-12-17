package db

// coverage 模式收敛判据：引擎（SetConvergenceGate）与控制平面人类投影
// （frontier_view）共用同一套纯判定，避免「前端显示已收敛、引擎其实还在跑」。
//
// 阈值化的边界（取优原则：只放宽「何时停」，不放宽「什么算验证」）：
//   - 未决 cell（unknown）数可设容差 tolerance；默认 0 = 严格全收敛，存量行为不变。
//   - 否定缺工件（negated_no_proof）是信任层硬防线，>0 永不收敛，不受容差影响。
//   - 方法学硬缺口门（server 层）同样不受容差影响，由调用方在收敛后叠加。
// 未决 cell 永不因容差被升级为 verified——容差只决定「可以收官」，不碰证据等级。

import (
	"fmt"
	"strconv"
	"strings"
)

// CoverageUnknownToleranceKey 是 coverage 模式允许的未决 cell 容差（全局 setting）。
// 0（默认/未设置/非法）= 严格全收敛；N>0 = 剩余 ≤N 个未决 cell 时允许收官。
const CoverageUnknownToleranceKey = "coverage_unknown_tolerance"

// CoverageUnknownTolerance 读取容差，未设置/解析失败/负数一律回退 0（保守）。
func (d *DB) CoverageUnknownTolerance() int {
	v, ok, err := d.GetSetting(CoverageUnknownToleranceKey)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// ConvergenceDecision 是收敛判据的纯函数。返回 (是否收敛, 人可读理由)；收敛时理由为空。
// unknownCount：未决 cell 数；negatedNoProof：否定但缺工件数；tolerance：未决容差。
func ConvergenceDecision(unknownCount, negatedNoProof, tolerance int) (bool, string) {
	if negatedNoProof > 0 {
		// 信任层硬防线：缺工件的否定判定不得以任何容差豁免，否则「测了但没证据」会被当作收敛。
		return false, fmt.Sprintf("%d 条 negated 判定缺工件（硬防线，不可阈值豁免）", negatedNoProof)
	}
	if unknownCount > tolerance {
		if tolerance <= 0 {
			return false, fmt.Sprintf("仍有 %d 个未决 cell", unknownCount)
		}
		return false, fmt.Sprintf("仍有 %d 个未决 cell，超出容差 %d", unknownCount, tolerance)
	}
	return true, ""
}
