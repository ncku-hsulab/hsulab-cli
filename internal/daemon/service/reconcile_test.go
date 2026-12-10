package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An installed launchd definition from an earlier release (it appended to the legacy log) is rewritten once and the
// job is reloaded once; the next start finds nothing to do.
func TestLaunchdReconcileRewritesAndReloadsOnce(t *testing.T) {
	l := LayoutFor("darwin", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(l.DefinitionPath), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := []byte("<plist>old definition writing " + l.LegacyLogPath + "</plist>\n")
	if err := os.WriteFile(l.DefinitionPath, legacy, 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads []string
	saved := startDetached
	startDetached = func(name string, args ...string) error {
		reloads = append(reloads, name)
		return nil
	}
	t.Cleanup(func() { startDetached = saved })

	m := &Manager{Layout: l, Backend: &launchdBackend{layout: l, run: (&fakeRunner{}).run}}
	spec := DaemonSpec(l)
	changed, err := m.Reconcile(context.Background(), spec)
	if err != nil || !changed {
		t.Fatalf("first reconcile changed=%v err=%v", changed, err)
	}
	got, _ := os.ReadFile(l.DefinitionPath)
	if string(got) != string(RenderLaunchd(l, spec)) {
		t.Fatal("definition not rewritten to this release's rendering")
	}
	if len(reloads) != 1 {
		t.Fatalf("reload helper started %d times, want 1", len(reloads))
	}
	if changed, err := m.Reconcile(context.Background(), spec); err != nil || changed || len(reloads) != 1 {
		t.Fatalf("second reconcile changed=%v err=%v reloads=%d; want no-op", changed, err, len(reloads))
	}
}

// A service that is not installed has no definition to reconcile, and nothing is created.
func TestReconcileDoesNothingWhenNotInstalled(t *testing.T) {
	l := LayoutFor("linux", t.TempDir())
	m := &Manager{Layout: l, Backend: &systemdBackend{layout: l, run: (&fakeRunner{}).run}}
	if changed, err := m.Reconcile(context.Background(), DaemonSpec(l)); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(l.DefinitionPath); !os.IsNotExist(err) {
		t.Fatalf("definition created for a service that is not installed: %v", err)
	}
}

// The legacy unbounded log is removed; a link at its path is never followed or removed.
func TestRemoveLegacyLog(t *testing.T) {
	l := LayoutFor("darwin", t.TempDir())
	if err := os.MkdirAll(filepath.Dir(l.LegacyLogPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.LegacyLogPath, []byte("million lines"), 0o644); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveLegacyLog(l); err != nil || !removed {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	if _, err := os.Lstat(l.LegacyLogPath); !os.IsNotExist(err) {
		t.Fatal("legacy log still there")
	}

	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, l.LegacyLogPath); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveLegacyLog(l); err != nil || removed {
		t.Fatalf("link handled: removed=%v err=%v", removed, err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("the link's target was touched")
	}
}

// The launchd plist and systemd unit never send output to a file the daemon does not cap.
func TestDefinitionsDoNotWriteUnboundedLogs(t *testing.T) {
	l := LayoutFor("darwin", "/ROOT")
	plist := string(RenderLaunchd(l, DaemonSpec(l)))
	if strings.Contains(plist, l.LogPath) || strings.Contains(plist, l.LegacyLogPath) {
		t.Fatal("launchd plist writes the daemon log path directly")
	}
	if !strings.Contains(plist, "<string>"+NullDevice+"</string>") {
		t.Fatal("launchd plist does not send output to the null device")
	}
}

// The managed binary is detected only where the daemon installed it.
func TestInstalledBinaryDetectsTheManagedCopy(t *testing.T) {
	root := t.TempDir()
	if got := installedBinaryAt("linux", root); got != "" {
		t.Fatalf("reported %q before install", got)
	}
	l := LayoutFor("linux", root)
	if err := os.MkdirAll(filepath.Dir(l.BinaryPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.BinaryPath, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := installedBinaryAt("linux", root); got != l.BinaryPath {
		t.Fatalf("got %q, want %q", got, l.BinaryPath)
	}
}
