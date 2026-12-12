//go:build unix

package daemoncmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

type launchctlExit int

func (e launchctlExit) ExitCode() int { return int(e) }
func (e launchctlExit) Error() string { return fmt.Sprintf("exit status %d", e) }

func TestUninstallRetryAfterStopAndCleanupFailure(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("per-user links require an unprivileged owner")
	}
	root := t.TempDir()
	layout := service.LayoutFor("darwin", root)
	home := filepath.Join(root, "owner")
	userLink := filepath.Join(home, ".local", "bin", "hsulab")
	for _, dir := range []string{layout.StateDir, filepath.Dir(userLink), filepath.Dir(layout.BinaryPath), filepath.Dir(layout.DefinitionPath)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{layout.BinaryPath, layout.DefinitionPath, layout.KeyPath()} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.EnsureCommandLink(layout); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(layout.BinaryPath, userLink); err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{Account: "installer", UID: os.Getuid()}
	if err := recordOwner(layout, owner); err != nil {
		t.Fatal(err)
	}
	lookup := func(got OwnerIdentity) (string, error) {
		if got != owner {
			t.Fatalf("resolved %v instead of recorded owner %v", got, owner)
		}
		return home, nil
	}
	stopErr := errors.New("bootout failed")
	var printErr error
	run := func(_ context.Context, name string, args ...string) error {
		if name != "launchctl" || len(args) != 2 || args[1] != "system/"+service.LaunchdLabel {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		switch args[0] {
		case "bootout":
			return stopErr
		case "print":
			return printErr
		default:
			t.Fatalf("unexpected action %s", args[0])
			return nil
		}
	}
	mgr, err := service.NewManager(layout, service.Host{Elevated: func() bool { return true }, Run: run})
	if err != nil {
		t.Fatal(err)
	}
	intact := func() {
		t.Helper()
		for _, path := range []string{layout.BinaryPath, layout.CommandLinkPath, userLink, layout.KeyPath(), layout.SettingsPath()} {
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
		}
	}
	cleanupErr := errors.New("cleanup failed")
	cleanup := func() error {
		intact()
		if _, err := os.Stat(layout.DefinitionPath); !os.IsNotExist(err) {
			t.Fatal("ran cleanup before service removal")
		}
		return cleanupErr
	}
	for _, printErr = range []error{nil, launchctlExit(1), errors.New("exit status 113")} {
		if err := uninstall(t.Context(), mgr, true, cleanup, lookup); !errors.Is(err, stopErr) {
			t.Fatalf("print %v: got %v, want bootout failure", printErr, err)
		}
		intact()
		if _, err := os.Stat(layout.DefinitionPath); err != nil {
			t.Fatal(err)
		}
	}
	printErr = fmt.Errorf("launchctl print: %w", launchctlExit(113))
	if err := uninstall(t.Context(), mgr, true, cleanup, lookup); !errors.Is(err, cleanupErr) {
		t.Fatalf("got %v, want cleanup failure", err)
	}
	intact()
	cleanupErr = nil
	if err := uninstall(t.Context(), mgr, true, cleanup, lookup); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{layout.BinaryPath, layout.CommandLinkPath, userLink, layout.StateDir, layout.DefinitionPath} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("%s was not removed: %v", path, err)
		}
	}
	if err := uninstall(t.Context(), mgr, true, func() error { return nil }, lookup); err != nil {
		t.Fatalf("repeat purge: %v", err)
	}
}

func TestReinstallPreservesUpdateChoice(t *testing.T) {
	l := service.LayoutFor("darwin", t.TempDir())
	if err := os.MkdirAll(l.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner := OwnerIdentity{Account: "test", UID: 501}
	for _, want := range []bool{true, false} {
		if err := recordOwner(l, owner); err != nil {
			t.Fatal(err)
		}
		st, err := core.OpenSettings(l.SettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		if st.Get().AutoUpdate != want {
			t.Fatal("auto-update preference changed")
		}
		if err = st.Update(func(s *core.Settings) { s.AutoUpdate = false }); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.CheckInstall(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(l.DefinitionPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", l.DefinitionPath); err != nil {
		t.Fatal(err)
	}
	if err := l.CheckInstall(); err == nil {
		t.Fatal("occupied launchd path accepted")
	}
}

func TestReleaseObservationWritesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	settings, err := core.OpenSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err = releaseFirstSeen(settings, "v1.0.0", now); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	seen, err := releaseFirstSeen(settings, "v1.0.0", now.Add(time.Hour))
	if err != nil || !seen.Equal(now) {
		t.Fatal("first observation lost")
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		t.Fatal("repeated check rewrote settings")
	}
}
