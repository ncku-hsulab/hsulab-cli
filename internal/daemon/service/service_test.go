package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRunner records service-manager calls instead of running them.
type fakeRunner struct{ calls []string }

func (f *fakeRunner) run(_ context.Context, name string, args ...string) error {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return nil
}

func TestRenderLaunchdGolden(t *testing.T) {
	l := LayoutFor("darwin", "/ROOT")
	spec := Spec{Exe: l.BinaryPath, Args: []string{"daemon", ServiceArg}, Description: "hsulabd"}
	checkGolden(t, "launchd.plist.golden", RenderLaunchd(l, spec))
}

func TestRenderSystemdGolden(t *testing.T) {
	l := LayoutFor("linux", "/ROOT")
	spec := Spec{Exe: l.BinaryPath, Args: []string{"daemon", ServiceArg}, Description: "HsuLab machine daemon (hsulabd)"}
	checkGolden(t, "hsulabd.service.golden", RenderSystemd(spec))
}

// checkGolden compares got with testdata/<name>. Run `go test -run Golden -update` to refresh.
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with UPDATE_GOLDEN=1)", path, err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s differs from golden:\n%s", name, got)
	}
}

func TestSystemdInstallWritesUnitIntoRoot(t *testing.T) {
	root := t.TempDir()
	l := LayoutFor("linux", root)
	run := &fakeRunner{}
	m := &Manager{Layout: l, Host: Host{Elevated: func() bool { return true }, Run: run.run}}
	m.Backend = &systemdBackend{layout: l, run: run.run}
	src := filepath.Join(root, "src-hsulab")
	if err := os.WriteFile(src, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := m.Install(context.Background(), src, "hsulabd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.DefinitionPath); err != nil {
		t.Fatalf("unit not written: %v", err)
	}
	if _, err := os.Stat(l.BinaryPath); err != nil {
		t.Fatalf("binary not copied: %v", err)
	}
	if len(entries) < 2 {
		t.Fatalf("ledger entries = %v", entries)
	}
	if want := "systemctl enable --now hsulabd.service"; !contains(run.calls, want) {
		t.Fatalf("calls = %v, want %q", run.calls, want)
	}
	// A second install must not overwrite the existing unit.
	if _, err := m.Install(context.Background(), src, "hsulabd"); err == nil {
		t.Fatal("second install overwrote an existing installation")
	}
	if err := m.Uninstall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.DefinitionPath); !os.IsNotExist(err) {
		t.Fatal("unit still present after uninstall")
	}
}

func TestInstallRequiresElevation(t *testing.T) {
	root := t.TempDir()
	l := LayoutFor("linux", root)
	run := &fakeRunner{}
	m := &Manager{Layout: l, Host: Host{Elevated: func() bool { return false }, Run: run.run}, Backend: &systemdBackend{layout: l, run: run.run}}
	if _, err := m.Install(context.Background(), "/bin/true", "x"); !errors.Is(err, ErrNotElevated) {
		t.Fatalf("Install without rights: %v", err)
	}
	if len(run.calls) != 0 {
		t.Fatal("commands ran without rights")
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// An empty root is the real system root. Paths must be absolute, never relative to the cwd. The
// check follows the layout's own platform, not the host: a Linux layout is absolute by its slash
// (filepath.IsAbs on Windows would reject it), a Windows layout by its drive letter.
func TestLayoutForEmptyRootIsAbsolute(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		l := LayoutFor(goos, "")
		for name, p := range map[string]string{"binary": l.BinaryPath, "state": l.StateDir, "definition": l.DefinitionPath} {
			if p == "" {
				continue
			}
			if !isAbsFor(goos, p) {
				t.Fatalf("%s: %s path %q is relative", goos, name, p)
			}
		}
	}
}

// isAbsFor reports whether p is absolute for goos: "/…" on Unix, "X:\…" on Windows.
func isAbsFor(goos, p string) bool {
	if goos != "windows" {
		return strings.HasPrefix(p, "/")
	}
	return len(p) >= 3 && p[1] == ':' && p[2] == '\\'
}

// The Windows install root is the system drive, as ProgramData and Program Files live there. An
// empty root must never produce a path relative to the current drive.
func TestWindowsLayoutUsesSystemDrive(t *testing.T) {
	t.Setenv("SystemDrive", "D:")
	l := LayoutFor("windows", "")
	if want := `D:\ProgramData\hsulabd`; l.StateDir != want {
		t.Fatalf("state dir = %q, want %q", l.StateDir, want)
	}
	if want := `D:\Program Files\hsulab\hsulab.exe`; l.BinaryPath != want {
		t.Fatalf("binary = %q, want %q", l.BinaryPath, want)
	}
	if want := `\\.\pipe\hsulabd`; l.Endpoint != want {
		t.Fatalf("endpoint = %q, want %q", l.Endpoint, want)
	}
}
