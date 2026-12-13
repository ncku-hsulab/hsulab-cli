// Command gendocs writes the Markdown command reference from the live command tree, so the
// reference can never drift from the binary's own help, and manifest.json: every visible command
// with its flags and the API operations it calls (internal/apicoverage). Releases attach the
// manifest as hsulab-manifest.json.
//
//	go run -tags connect2 ./tools/gendocs docs/commands
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
	"github.com/spf13/pflag"

	"github.com/ncku-hsulab/hsulab-cli/internal/apicoverage"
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
	if err := writeManifest(cmd, filepath.Join(dir, "manifest.json")); err != nil {
		fail(err)
	}
	fmt.Println("wrote", filepath.Clean(dir))
}

type manifest struct {
	Schema   int       `json:"schema"`
	Commands []command `json:"commands"`
}

type command struct {
	Path       string   `json:"path"`
	Use        string   `json:"use"`
	Short      string   `json:"short"`
	Aliases    []string `json:"aliases"`
	Flags      []flag   `json:"flags"`
	Operations []string `json:"operations"`
}

type flag struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Usage     string `json:"usage"`
	Default   string `json:"default"`
}

// writeManifest describes every non-hidden command. It holds no version or date, so it changes only
// when the commands do.
func writeManifest(rootCmd *cobra.Command, path string) error {
	ops := apicoverage.Commands()
	m := manifest{Schema: 1, Commands: []command{}}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasParent() && (!c.IsAvailableCommand() || c.IsAdditionalHelpTopicCommand()) {
			return
		}
		entry := command{
			Path: c.CommandPath(), Use: c.Use, Short: c.Short,
			Aliases: append([]string{}, c.Aliases...), Flags: []flag{},
			Operations: append([]string{}, ops[c.CommandPath()]...),
		}
		sort.Strings(entry.Aliases)
		c.NonInheritedFlags().VisitAll(func(f *pflag.Flag) {
			if f.Hidden || f.Name == "help" {
				return
			}
			entry.Flags = append(entry.Flags, flag{Name: f.Name, Shorthand: f.Shorthand, Usage: f.Usage, Default: f.DefValue})
		})
		sort.Slice(entry.Flags, func(i, j int) bool { return entry.Flags[i].Name < entry.Flags[j].Name })
		m.Commands = append(m.Commands, entry)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd)
	sort.Slice(m.Commands, func(i, j int) bool { return m.Commands[i].Path < m.Commands[j].Path })
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644) //nolint:gosec // documentation is public
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gendocs:", err)
	os.Exit(1)
}
