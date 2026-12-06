// Command trimspec copies the parts of an OpenAPI document that the CLI calls: the selected
// paths and every component schema they reference, transitively. The CLI generates Go types
// from the trimmed copy, so only contracts it actually depends on are vendored here.
//
//	go run ./tools/trimspec -in ../portal/apps/api/openapi.public.json -out spec.json -path /api/v1/admin/app-routes ...
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

type prefixes []string

func (p *prefixes) String() string     { return strings.Join(*p, ",") }
func (p *prefixes) Set(v string) error { *p = append(*p, v); return nil }

var refPattern = regexp.MustCompile(`"#/components/schemas/([^"]+)"`)

func main() {
	in := flag.String("in", "", "source OpenAPI JSON")
	out := flag.String("out", "", "trimmed OpenAPI JSON to write")
	title := flag.String("title", "", "info.title for the trimmed document")
	var keep prefixes
	flag.Var(&keep, "path", "path prefix to keep (repeatable)")
	flag.Parse()
	if err := run(*in, *out, *title, keep); err != nil {
		fmt.Fprintln(os.Stderr, "trimspec:", err)
		os.Exit(1)
	}
}

func run(in, out, title string, keep []string) error {
	if in == "" || out == "" || len(keep) == 0 {
		return errors.New("-in, -out and at least one -path are required")
	}
	data, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	var paths map[string]json.RawMessage
	if err := json.Unmarshal(doc["paths"], &paths); err != nil {
		return err
	}
	var components struct {
		Schemas map[string]json.RawMessage `json:"schemas"`
	}
	if raw, ok := doc["components"]; ok {
		if err := json.Unmarshal(raw, &components); err != nil {
			return err
		}
	}

	keptPaths := map[string]json.RawMessage{}
	for path, item := range paths {
		for _, prefix := range keep {
			if path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/") {
				keptPaths[path] = item
				break
			}
		}
	}
	if len(keptPaths) == 0 {
		return errors.New("no paths matched")
	}

	needed := map[string]bool{}
	var queue []string
	enqueue := func(raw []byte) {
		for _, match := range refPattern.FindAllSubmatch(raw, -1) {
			name := string(match[1])
			if !needed[name] {
				needed[name] = true
				queue = append(queue, name)
			}
		}
	}
	for _, item := range keptPaths {
		enqueue(item)
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		schema, ok := components.Schemas[name]
		if !ok {
			return fmt.Errorf("missing component schema %q", name)
		}
		enqueue(schema)
	}
	keptSchemas := map[string]json.RawMessage{}
	names := make([]string, 0, len(needed))
	for name := range needed {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		keptSchemas[name] = components.Schemas[name]
	}

	info := map[string]string{"title": title, "version": "1.0.0"}
	if title == "" {
		var original map[string]any
		_ = json.Unmarshal(doc["info"], &original)
		if t, ok := original["title"].(string); ok {
			info["title"] = t
		}
	}
	trimmed := map[string]any{
		"openapi":    doc["openapi"],
		"info":       info,
		"paths":      keptPaths,
		"components": map[string]any{"schemas": keptSchemas},
	}
	encoded, err := json.MarshalIndent(trimmed, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(encoded, '\n'), 0o644) //nolint:gosec // a committed, public contract file
}
