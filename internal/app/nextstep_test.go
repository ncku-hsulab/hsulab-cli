package app

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Errors about the command line keep their code and exit status and say what to run.
func TestCommandLineErrorsNameTheNextStep(t *testing.T) {
	defer i18n.Set(i18n.English)()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	for _, tc := range []struct {
		line, code, hint string
		exit             clierr.ExitCode
	}{
		{"machine list", "error", "`hsulab connect machine list`", clierr.ExitError},
		{"-o json login", "error", "`hsulab auth login`", clierr.ExitError},
		{"nonsense", "error", "`hsulab --help`", clierr.ExitError},
		{"route get", "error", "usage: hsulab route get <", clierr.ExitError},
		{"site content create", "error", "usage: hsulab site content create --file", clierr.ExitError},
		{"route check notebook", "usage", "usage: hsulab route check <route>", clierr.ExitUsage},
		{"route list --json", "usage", "`-o json`", clierr.ExitUsage},
		{"site content list --knd blog", "usage", "`--kind`", clierr.ExitUsage},
		{"route list --nothing-like-it", "usage", "usage: hsulab route list", clierr.ExitUsage},
	} {
		f := NewFactory()
		streams, _, _, errOut := iostreams.Test()
		f.IOStreams = streams
		exit := execute(t.Context(), f, strings.Fields(tc.line))
		var got struct {
			Error struct{ Code, Hint string }
		}
		if err := json.Unmarshal(errOut.Bytes(), &got); err != nil {
			t.Fatalf("%s: %q: %v", tc.line, errOut.String(), err)
		}
		if exit != int(tc.exit) || got.Error.Code != tc.code || !strings.Contains(got.Error.Hint, tc.hint) {
			t.Errorf("%s: exit %d, %+v", tc.line, exit, got.Error)
		}
	}
}

// Cobra prints a group's help and succeeds for an unknown subcommand; stderr says that nothing ran.
func TestUnknownSubcommandIsReported(t *testing.T) {
	defer i18n.Set(i18n.English)()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	for line, want := range map[string]string{
		"route lst":                  "unknown command \"lst\" for \"hsulab route\"; nothing was run\nhint: did you mean `hsulab route list`?\n",
		"connect machine get gpu1":   "unknown command \"get\" for \"hsulab connect machine\"; nothing was run\nhint: did you mean `hsulab connect machine show`?\n",
		"route":                      "",
		"route --help":               "",
		"route -o json":              "",
		"connect machine lst --help": "",
	} {
		f := NewFactory()
		streams, _, out, errOut := iostreams.Test()
		f.IOStreams = streams
		if exit := execute(t.Context(), f, strings.Fields(line)); exit != 0 {
			t.Errorf("%s: exit %d", line, exit)
		}
		if errOut.String() != want || !strings.Contains(out.String(), "Usage:") {
			t.Errorf("%s: stderr %q", line, errOut.String())
		}
	}
}
