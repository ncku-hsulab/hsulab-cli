package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// An ended ssh proxy tunnel exits non-zero without printing anything: ssh already reported the session.
func TestSilentTunnelEndExitsWithoutMessage(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	code := reportError(f, fmt.Errorf("proxy: %w", clierr.ErrSilent))
	if code != int(clierr.ExitError) || code == 0 {
		t.Fatalf("exit = %d, want non-zero %d", code, clierr.ExitError)
	}
	if errOut.Len() != 0 {
		t.Fatalf("silent exit printed %q", errOut.String())
	}
	_ = bytes.MinRead
}

// Other failures still print their message.
func TestOtherErrorsStillPrint(t *testing.T) {
	streams, _, _, errOut := iostreams.Test()
	f := &cmdutil.Factory{IOStreams: streams}
	if code := reportError(f, clierr.UsageError("bad")); code == 0 || errOut.Len() == 0 {
		t.Fatalf("code %d, stderr %q", code, errOut.String())
	}
}

// Every message in every linked catalog has both languages with the same format verbs.
func TestCatalogsAreComplete(t *testing.T) {
	_ = root.New(NewFactory()) // links every command package
	if len(i18n.All()) < 50 {
		t.Fatalf("only %d messages registered; are the command packages linked?", len(i18n.All()))
	}
	for _, problem := range i18n.Problems() {
		t.Error(problem)
	}
}

func TestTerminalErrorsShowNoJSON(t *testing.T) {
	defer i18n.Set(i18n.English)()
	t.Setenv("HSULAB_DEBUG", "")
	f := NewFactory()
	streams, _, _, errOut := iostreams.Test()
	streams.SetTTY(true)
	f.IOStreams = streams
	err := &clierr.Error{Exit: clierr.ExitInvalid, Code: "invalid_hostname", Message: "That hostname isn't valid.", Hint: "use a label", Details: map[string]any{"error": "invalid_hostname"}}
	if code := reportError(f, err); code != int(clierr.ExitInvalid) {
		t.Fatalf("exit %d", code)
	}
	if got, want := errOut.String(), "error: That hostname isn't valid.\nhint: use a label\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReadOnlyCommandsLeaveLegacySSHConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HSULAB_CONFIG_DIR", home)

	// An invalid settings file keeps doctor from opening network connections during this dispatch test.
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("portal: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".ssh", "config")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := strings.Replace(sshcmd.Block("hsulab", home), " connect ssh ", " ssh ", 2)
	if _, changed := sshcmd.MigrateBlock([]byte(legacy)); !changed {
		t.Fatal("fixture is not a legacy block")
	}
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"connect", "doctor"}, {"version"}, {"help"}, {"connect", "ssh", "setup", "--help"}} {
		Run(context.Background(), args)
		got, err := os.ReadFile(path)
		if err != nil || string(got) != legacy {
			t.Fatalf("%v changed the SSH config: %v", args, err)
		}
	}
}
