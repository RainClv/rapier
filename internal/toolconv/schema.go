// Package toolconv holds the small JSON-tool helpers shared by the agent
// runtime and the server's host tools. Keeping one copy makes tool schemas and
// tool results identical across the in-task and cross-task paths.
package toolconv

import (
	"encoding/json"

	actool "github.com/RainClv/rapier/internal/norma/tool"
)

// Result marshals v into a JSON text tool result.
func Result(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// Object builds a JSON-Schema object. required is optional.
func Object(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

// String builds a JSON-Schema string property.
func String(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// Integer builds a JSON-Schema integer property.
func Integer(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

// ObjectProperty returns the nested map stored at key, creating it when absent.
// Migrations that patch DB-persisted schemas use it to walk properties/items
// without repeating the type-assert-and-insert dance.
func ObjectProperty(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	return value
}
