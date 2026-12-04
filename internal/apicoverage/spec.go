package apicoverage

import (
	"encoding/json"
	"sort"
	"strings"
)

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Operations lists every operation of an OpenAPI JSON document as "METHOD /path", with the raw
// operation object, keyed by that string.
func Operations(data []byte) (map[string]json.RawMessage, error) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	for path, item := range doc.Paths {
		for _, m := range methods {
			if op, ok := item[m]; ok {
				out[strings.ToUpper(m)+" "+path] = op
			}
		}
	}
	return out, nil
}

// SortedKeys returns the keys of m in order.
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
