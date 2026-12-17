package agent

import (
	"bytes"
	"encoding/json"
	"sort"
)

// overviewFieldOrder —— **对象内部**字段的顺序，同样只为拉长缓存前缀。
//
// 顶层顺序由 overviewKeyOrder（overview_order.go）决定，但那只管最外一层。
// 数组元素里的对象仍然走 json.Marshal(map) 的字典序，于是出现一个很隐蔽的
// 反例：goals 的元素是 {id, state, text}，字典序恰好把 state 排在 text 前面
// —— 某个目标一旦从 open 变 met，它自己的 text 就跟着作废，后面所有 goal
// 的描述也一起重算。实测（task 1380）断点因此卡在 15360~16512 之间来回跳，
// 波动来源就是这个 state。
//
// 规则：**描述型/身份型字段在前（几乎不变），状态型/计数型字段在后（随时会变）**。
// 未列入的键按字典序补在该对象内部末尾——新增字段不用改这里，也不会丢。
var overviewFieldOrder = []string{
	// ① 身份与描述：创建后基本不变，最值钱的前缀。
	"id", "kind", "name", "title", "text", "summary", "description", "goal",
	"e", "p", "method", "url", "path", "param", "params",
	"vulnclass", "severity", "lv", "feeds", "cls", "why", "do", "body",
	"conditions", // 结论成立条件：描述型、基本不变；紧跟 summary 之前，避免摘要变化时它跟着失效
	"member_count", "supports_intent", "from_intent",

	// ② 状态与计数：会随轮次变化，尽量往后挪。
	"state", "verification", "confidence", "quoted", "traffic_refs",
	"f", "v", "new", "count", "total", "tested", "uncovered", "ok", "blocked", "error",
	"lv_missing", "summary_truncated", "text_truncated",
}

var overviewFieldRank = func() map[string]int {
	m := make(map[string]int, len(overviewFieldOrder))
	for i, k := range overviewFieldOrder {
		m[k] = i
	}
	return m
}()

// marshalOrdered 按 overviewFieldOrder 递归序列化任意态势值。
// 语义与 json.Marshal 完全等价（同一个 JSON，只是键的书写顺序不同）。
func marshalOrdered(v any) ([]byte, error) {
	switch x := v.(type) {
	case map[string]any:
		return marshalOrderedMap(x)
	case []map[string]any:
		return marshalOrderedList(x)
	case []any:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			raw, err := marshalOrdered(item)
			if err != nil {
				return nil, err
			}
			b.Write(raw)
		}
		b.WriteByte(']')
		return b.Bytes(), nil
	default:
		return json.Marshal(v)
	}
}

func marshalOrderedList(items []map[string]any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		raw, err := marshalOrderedMap(item)
		if err != nil {
			return nil, err
		}
		b.Write(raw)
	}
	b.WriteByte(']')
	return b.Bytes(), nil
}

func marshalOrderedMap(m map[string]any) ([]byte, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// 已知键按 rank 排（rank 越小越前），未知键排在其后并按字典序 —— 与顶层
	// marshalOverview 的「清单 + 字典序补尾」是同一套规则，行为可预测。
	sort.Slice(keys, func(i, j int) bool {
		ri, iok := overviewFieldRank[keys[i]]
		rj, jok := overviewFieldRank[keys[j]]
		switch {
		case iok && jok:
			return ri < rj
		case iok:
			return true
		case jok:
			return false
		default:
			return keys[i] < keys[j]
		}
	})
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		b.WriteByte(':')
		raw, err := marshalOrdered(m[k])
		if err != nil {
			return nil, err
		}
		b.Write(raw)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}
