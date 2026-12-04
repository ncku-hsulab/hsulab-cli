// Command jsonfmt re-indents a JSON document with two spaces and a final newline, keeping key order
// and string escapes as they are. The servers publish their contracts compact; the vendored copies
// are indented, so this makes a live download byte-comparable with the committed file.
//
//	go run ./tools/jsonfmt -in live.json -out internal/api/site/openapi.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	in := flag.String("in", "", "JSON file to read")
	out := flag.String("out", "", "file to write")
	flag.Parse()
	if *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: jsonfmt -in <file> -out <file>")
		os.Exit(2)
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		fail(err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, bytes.TrimSpace(data), "", "  "); err != nil {
		fail(err)
	}
	buf.WriteByte('\n')
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // a committed, public contract file
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "jsonfmt:", err)
	os.Exit(1)
}
