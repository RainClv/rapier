package agent

// P14-2：SimHash 端点指纹 + 先例同簇。
//
// 纯确定性实现（FNV-1a 特征 + 64 位投票 + 汉明距离），不引 embedding、不调模型。
// 只用于同簇识别 / 先例排序 / 防重派第三闸——判重结果只拦重复下发，先例只当历史
// 结论注入，都不升级 finding、不替 planner 派单。阈值刻意保守：宁可漏判不误杀。

import (
	"fmt"
	"hash/fnv"
	"math/bits"
	"sort"
	"strings"
)

const (
	// 64 位汉明距离上限。实测标定：中文摘要轻微改写 d=6、无关方向 d=15；
	// 端点同接口归一后 d=0、不同接口 d=19。取 8 两者都能分开且留有余量。
	simNearThreshold = 8
	simShortTextLen  = 12 // 短于该长度不做近似判重（短词太常见，容易误杀）
)

func hamming64(a, b uint64) int { return bits.OnesCount64(a ^ b) }

// simTokens 生成 ASCII 词 + CJK 单字/二元词特征。中文二元词让语序差异有区分度，
// 单字保证改写后仍能同簇（两者都进特征，权重自然偏向共现部分）。
func simTokens(s string) []string {
	runes := []rune(strings.ToLower(strings.TrimSpace(s)))
	out := []string{}
	var ascii strings.Builder
	flush := func() {
		if ascii.Len() > 0 {
			out = append(out, ascii.String())
			ascii.Reset()
		}
	}
	isCJK := func(r rune) bool { return r >= 0x4e00 && r <= 0x9fff }
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			ascii.WriteRune(r)
			continue
		}
		flush()
		if isCJK(r) {
			out = append(out, string(r))
			if i+1 < len(runes) && isCJK(runes[i+1]) {
				out = append(out, string(r)+string(runes[i+1]))
			}
		}
	}
	flush()
	return out
}

// simhashTokens 对特征做 64 位投票：每位 +1/-1，非负置 1。
func simhashTokens(tokens []string) uint64 {
	votes := [64]int{}
	for _, tok := range tokens {
		h := fnv.New64a()
		_, _ = h.Write([]byte(tok))
		x := h.Sum64()
		for i := 0; i < 64; i++ {
			if x&(uint64(1)<<uint(i)) != 0 {
				votes[i]++
			} else {
				votes[i]--
			}
		}
	}
	var out uint64
	for i := 0; i < 64; i++ {
		if votes[i] >= 0 {
			out |= uint64(1) << uint(i)
		}
	}
	return out
}

func simhashText(s string) uint64 { return simhashTokens(simTokens(s)) }

// isNumericToken 纯数字（id / 页码 / 时间戳）视为同一通配特征。
func isNumericToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// endpointFingerprint 把端点串里的纯数字 token 归一成 #，再算 SimHash：
// /api/users/123 与 /api/users/456 落同一簇，但 /api/orders/123 不落进来。
func endpointFingerprint(endpoint string) uint64 {
	tokens := simTokens(endpoint)
	for i, t := range tokens {
		if isNumericToken(t) {
			tokens[i] = "#"
		}
	}
	return simhashTokens(tokens)
}

// endpointCluster 是贪心同簇结果：第一个端点为种子，后续与种子距离 ≤ 阈值的归入。
type endpointCluster struct {
	Seed    string   `json:"seed"`
	Hash    string   `json:"hash"`
	Members []string `json:"members"`
}

// clusterEndpoints 按输入顺序贪心聚类，稳定性靠输入有序（调用方排序）。
func clusterEndpoints(endpoints []string, maxDist int) []endpointCluster {
	if maxDist < 0 {
		maxDist = simNearThreshold
	}
	out := []endpointCluster{}
	seeds := []uint64{}
	for _, ep := range endpoints {
		fp := endpointFingerprint(ep)
		best, bestD := -1, maxDist+1
		for i, seed := range seeds {
			d := hamming64(fp, seed)
			if d < bestD {
				best, bestD = i, d
			}
		}
		if best < 0 {
			out = append(out, endpointCluster{
				Seed: ep, Hash: fmt.Sprintf("%016x", fp), Members: []string{ep},
			})
			seeds = append(seeds, fp)
			continue
		}
		out[best].Members = append(out[best].Members, ep)
	}
	return out
}

// nearRank 按与 seed 的汉明距离升序、原下标次序稳定排序，取前 limit 条。
func nearRank(seed string, texts []string, limit int) []int {
	if limit <= 0 || len(texts) == 0 {
		return nil
	}
	fp := simhashText(seed)
	type ranked struct {
		index int
		dist  int
	}
	rs := make([]ranked, 0, len(texts))
	for i, t := range texts {
		rs = append(rs, ranked{index: i, dist: hamming64(fp, simhashText(t))})
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].dist < rs[j].dist })
	if len(rs) > limit {
		rs = rs[:limit]
	}
	out := make([]int, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.index)
	}
	return out
}
