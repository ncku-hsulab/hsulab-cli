// Command gendocs writes the Markdown command reference from the live command tree, so the
// reference can never drift from the binary's own help.
//
//	go run ./tools/gendocs docs/commands
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra/doc"

	"github.com/ncku-hsulab/hsulab-cli/internal/app"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: gendocs <dir>")
		os.Exit(2)
	}
	dir := os.Args[1]
	if err := os.RemoveAll(dir); err != nil { //nolint:gosec // a developer-chosen output directory
		fail(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // documentation is public
		fail(err)
	}
	cmd := root.New(app.NewFactory())
	cmd.DisableAutoGenTag = true
	if err := doc.GenMarkdownTree(cmd, dir); err != nil {
		fail(err)
	}
	fmt.Println("wrote", filepath.Clean(dir))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gendocs:", err)
	os.Exit(1)
}
