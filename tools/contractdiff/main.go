// Command contractdiff summarizes what changed between two versions of an OpenAPI JSON document:
// operations ("METHOD /path") added, removed or changed, and component schemas changed. The
// cluster drift check (hsulab-infra hsulab-contract-drift CronJob) prints it in its log.
//
//	go run ./tools/contractdiff -title Website -old old.json -new internal/api/site/openapi.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/apicoverage"
)

func main() {
	title := flag.String("title", "", "heading for the summary")
	oldPath := flag.String("old", "", "previous document (missing file: empty)")
	newPath := flag.String("new", "", "current document")
	flag.Parse()
	if *newPath == "" {
		fmt.Fprintln(os.Stderr, "usage: contractdiff -title <name> -old <file> -new <file>")
		os.Exit(2)
	}
	oldDoc, err := load(*oldPath)
	if err != nil {
		fail(err)
	}
	newDoc, err := load(*newPath)
	if err != nil {
		fail(err)
	}
	fmt.Print(summary(*title, oldDoc, newDoc))
}

type document struct {
	ops     map[string]json.RawMessage
	schemas map[string]json.RawMessage
}

func load(path string) (document, error) {
	doc := document{ops: map[string]json.RawMessage{}, schemas: map[string]json.RawMessage{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) || (err == nil && len(bytes.TrimSpace(data)) == 0) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if doc.ops, err = apicoverage.Operations(data); err != nil {
		return doc, fmt.Errorf("%s: %w", path, err)
	}
	var raw struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return doc, fmt.Errorf("%s: %w", path, err)
	}
	if raw.Components.Schemas != nil {
		doc.schemas = raw.Components.Schemas
	}
	return doc, nil
}

func summary(title string, before, after document) string {
	added, removed, changed := compare(before.ops, after.ops)
	sAdded, sRemoved, sChanged := compare(before.schemas, after.schemas)
	var b strings.Builder
	fmt.Fprintf(&b, "### %s\n\n", title)
	if len(added)+len(removed)+len(changed)+len(sAdded)+len(sRemoved)+len(sChanged) == 0 {
		b.WriteString("No changes.\n\n")
		return b.String()
	}
	list(&b, "Added operations", added)
	list(&b, "Removed operations", removed)
	list(&b, "Changed operations", changed)
	list(&b, "Added schemas", sAdded)
	list(&b, "Removed schemas", sRemoved)
	list(&b, "Changed schemas", sChanged)
	return b.String()
}

func compare(before, after map[string]json.RawMessage) (added, removed, changed []string) {
	for _, k := range apicoverage.SortedKeys(after) {
		old, ok := before[k]
		switch {
		case !ok:
			added = append(added, k)
		case canonical(old) != canonical(after[k]):
			changed = append(changed, k)
		}
	}
	for _, k := range apicoverage.SortedKeys(before) {
		if _, ok := after[k]; !ok {
			removed = append(removed, k)
		}
	}
	return added, removed, changed
}

// canonical re-encodes a JSON value with sorted keys and no spacing, so layout does not count.
func canonical(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func list(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "%s (%d):\n", label, len(items))
	for _, item := range items {
		fmt.Fprintf(b, "- `%s`\n", item)
	}
	b.WriteString("\n")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "contractdiff:", err)
	os.Exit(1)
}
