package tool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// NormalizeInput coerces string-encoded numbers into JSON numbers where the
// schema declares an integer/number property, returning the rewritten input.
// It is deliberately a separate step from ValidateInput so that validation
// keeps its existing signature and error messages: callers normalize first,
// then validate, then pass the normalized bytes to the handler.
//
// Why: an LLM often emits numeric arguments as strings when a tool schema is
// loaded on demand (deferred tools). Strict validation rejects an otherwise
// valid call, costing an extra SearchExtraTools/correction round. Measured on
// the deferred path: 25/92 calls failed, repeatedly with
// "invalid params for passive_recon: limit: expected integer".
//
// Scope is intentionally narrow — only schema-declared integer/number scalars,
// including array items. A string is converted only when it is a canonical
// decimal representation that survives the float64 round-trip used by
// validateValue; hex, whitespace, Infinity/NaN, oversized integers and all
// other values stay untouched and are still rejected by ValidateInput.
func NormalizeInput(schema map[string]any, raw json.RawMessage) json.RawMessage {
	if schema == nil || len(raw) == 0 {
		return raw
	}
	var v any
	// UseNumber 保住数字字面量：job_id 这类 19 位 ID 过 float64 会丢精度，
	// 若目标是 string 字段，必须原样搬过去而不是先转 float64 再格式化。
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return raw // malformed JSON: let ValidateInput report it as before
	}
	out, err := json.Marshal(normalizeValue(schema, v))
	if err != nil {
		return raw
	}
	return out
}

func normalizeValue(schema map[string]any, v any) any {
	typ, _ := schema["type"].(string)
	switch typ {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		props, _ := schema["properties"].(map[string]any)
		for key, val := range m {
			ps, ok := props[key].(map[string]any)
			if !ok {
				continue
			}
			m[key] = normalizeValue(ps, val)
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return v
		}
		items, ok := schema["items"].(map[string]any)
		if !ok {
			return v
		}
		for i, el := range arr {
			arr[i] = normalizeValue(items, el)
		}
	case "string":
		// 反方向也常见：schema 要 string（job_id / task_id 这类 ID），模型给了数字。
		// json.Number 保留原始字面量，避免 19 位 ID 过 float64 被改写成科学计数。
		if n, ok := v.(json.Number); ok {
			return string(n)
		}
	case "integer":
		s, ok := numericText(v)
		if !ok {
			return v
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return v
		}
		f := float64(n)
		// validateValue compares against float64(int64(f)); refuse values whose
		// conversion would silently change the number (e.g. 9007199254740993).
		if strconv.FormatInt(int64(f), 10) != s {
			return v
		}
		return f
	case "number":
		s, ok := numericText(v)
		if !ok {
			return v
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return v
		}
		return f
	}
	return v
}

// numericText 从字符串或 json.Number 里取出数字字面量，供 integer/number 归一化共用。
func numericText(v any) (string, bool) {
	switch n := v.(type) {
	case string:
		return n, n != ""
	case json.Number:
		return string(n), string(n) != ""
	}
	return "", false
}

// ValidateInput checks a raw JSON input against a minimal subset of JSON Schema
// sufficient for tool inputs: object type, required properties, and per-property
// primitive type checks (string/number/integer/boolean/array/object). It never
// panics; a non-nil error means the input is invalid (FR-04.5, NFR-07).
func ValidateInput(schema map[string]any, raw json.RawMessage) error {
	if schema == nil {
		return nil
	}
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	return validateValue(schema, v, "")
}

func validateValue(schema map[string]any, v any, path string) error {
	typ, _ := schema["type"].(string)
	switch typ {
	case "object", "":
		m, ok := v.(map[string]any)
		if !ok {
			if typ == "" {
				return nil
			}
			return typeMismatch(typ, v, path)
		}
		for _, req := range toStrings(schema["required"]) {
			if _, present := m[req]; !present {
				return fmt.Errorf("%s: missing required property %q", at(path), req)
			}
		}
		props, _ := schema["properties"].(map[string]any)
		for key, val := range m {
			ps, ok := props[key].(map[string]any)
			if !ok {
				continue // unknown property — tolerate
			}
			if err := validateValue(ps, val, join(path, key)); err != nil {
				return err
			}
		}
	case "string":
		if _, ok := v.(string); !ok {
			return typeMismatch(typ, v, path)
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			return typeMismatch(typ, v, path)
		}
	case "number":
		if _, ok := v.(float64); !ok {
			return typeMismatch(typ, v, path)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return typeMismatch(typ, v, path)
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			return typeMismatch(typ, v, path)
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range arr {
				if err := validateValue(items, el, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// typeMismatch includes the received shape in the error returned to the model.
// "expected integer" alone forces a guess on the correction turn; "got string
// \"abc\"" states the actual mistake so the next call can be right the first time.
func typeMismatch(expected string, got any, path string) error {
	return fmt.Errorf("%s: expected %s, got %s", at(path), expected, describeValue(got))
}

func describeValue(v any) string {
	if v == nil {
		return "null"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%T", v)
	}
	s := string(b)
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return fmt.Sprintf("%T %s", v, s)
}

func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func at(path string) string {
	if path == "" {
		return "input"
	}
	return strings.TrimPrefix(path, ".")
}
