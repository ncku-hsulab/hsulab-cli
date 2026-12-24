//go:build connect2

// The mapped commands are those of the released build.

package apicoverage

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/app"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
)

// The commands Portal shows to copy (testdata/portal-commands.txt, a copy of Portal's fixture) name
// real commands and flags, with values the flags accept. A Portal page once showed
// `machine join-token --lab`, which the CLI never had.
func TestPortalCommandsParse(t *testing.T) {
	f, err := os.Open(portalCommandFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	lines := 0
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		words := strings.Fields(line)
		if words[0] != "hsulab" {
			t.Errorf("%q: not an hsulab command", line)
			continue
		}
		args := make([]string, 0, len(words)-1)
		for _, w := range words[1:] {
			if strings.HasPrefix(w, "<") && strings.HasSuffix(w, ">") {
				w = "x"
			}
			args = append(args, w)
		}
		cmd, rest, err := root.New(app.NewFactory()).Find(args)
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		if !cmd.Runnable() {
			t.Errorf("%q: %q is a group, not a command", line, cmd.CommandPath())
			continue
		}
		if err := cmd.ParseFlags(rest); err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		if err := cmd.ValidateArgs(cmd.Flags().Args()); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	if lines == 0 {
		t.Fatal("no commands")
	}
}
