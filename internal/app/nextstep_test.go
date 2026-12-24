package app

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Errors about the command line exit 2 with a stable code and say what to run.
func TestCommandLineErrorsNameTheNextStep(t *testing.T) {
	defer i18n.Set(i18n.English)()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	for _, tc := range []struct {
		line, code, hint string
	}{
		{"machine list", "unknown_command", "`hsulab connect machine list`"},
		{"-o json login", "unknown_command", "`hsulab auth login`"},
		{"nonsense", "unknown_command", "`hsulab --help`"},
		{"route get", "missing_argument", "usage: hsulab route get <"},
		{"site content create", "missing_argument", "usage: hsulab site content create --file"},
		{"route get --output", "missing_argument", "usage: hsulab route get <"},
		{"route get a b", "unexpected_argument", "usage: hsulab route get <"},
		{"route list a", "unexpected_argument", "usage: hsulab route list"},
		{"route check notebook", "usage", "usage: hsulab route check <route>"},
		{"route history a --limit x", "usage", "usage: hsulab route history"},
		{"route list --json", "unknown_flag", "`-o json`"},
		{"site content list --knd blog", "unknown_flag", "`--kind`"},
		{"route list --nothing-like-it", "unknown_flag", "usage: hsulab route list"},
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
		if exit != int(clierr.ExitUsage) || got.Error.Code != tc.code || !strings.Contains(got.Error.Hint, tc.hint) {
			t.Errorf("%s: exit %d, %+v", tc.line, exit, got.Error)
		}
	}
}

// Words that are no subcommand of a group fail and print nothing on stdout; the group alone and --help print help.
func TestUnknownSubcommandFails(t *testing.T) {
	defer i18n.Set(i18n.English)()
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	for line, hint := range map[string]string{
		"route lst":                  "did you mean `hsulab route list`?",
		"connect machine get gpu1":   "did you mean `hsulab connect machine show`?",
		"route -o json nonsense":     "see its commands: `hsulab route --help`",
		"route":                      "",
		"connect":                    "",
		"route --help":               "",
		"help route":                 "",
		"route -o json":              "",
		"connect machine lst --help": "",
	} {
		f := NewFactory()
		streams, _, out, errOut := iostreams.Test()
		f.IOStreams = streams
		exit := execute(t.Context(), f, strings.Fields(line))
		if hint == "" {
			if exit != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), "Usage:") {
				t.Errorf("%s: exit %d, stderr %q", line, exit, errOut)
			}
			continue
		}
		var got struct {
			Error struct{ Code, Hint string }
		}
		if err := json.Unmarshal(errOut.Bytes(), &got); err != nil {
			t.Fatalf("%s: %q: %v", line, errOut, err)
		}
		if exit != int(clierr.ExitUsage) || got.Error.Code != "unknown_command" || got.Error.Hint != hint || out.Len() != 0 {
			t.Errorf("%s: exit %d, %+v, stdout %q", line, exit, got.Error, out)
		}
	}
}
