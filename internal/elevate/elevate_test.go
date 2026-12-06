package elevate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// sudo must get a full path: ~/.local/bin is not in its secure_path.
func TestExecutableIsAbsoluteAndResolved(t *testing.T) {
	exe, err := Executable()
	if err != nil || !filepath.IsAbs(exe) {
		t.Fatalf("Executable() = %q, %v", exe, err)
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "hsulab-real")
	if err := os.WriteFile(real, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "hsulab")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	got, err := resolve(link)
	want, _ := filepath.EvalSymlinks(real)
	if err != nil || got != want {
		t.Fatalf("resolve(%s) = %q, %v; want %q", link, got, err, want)
	}
}

// Only the allowlisted HSULAB_* variables cross into the root child; any other HSULAB_* variable stays here.
func TestEnvPassesOnlyAllowlistedVariables(t *testing.T) {
	t.Setenv("HSULAB_PORTAL", "https://portal.example.test")
	t.Setenv("HSULAB_CONNECT", "https://connect.example.test")
	t.Setenv("HSULAB_DEBUG", "1")
	t.Setenv("HSULAB_UNRELATED_SECRET", "must-not-pass")
	t.Setenv("HSULAB_AGENT_KEEP_CONSOLE", "1")
	env := Env()
	for _, want := range []string{"HSULAB_PORTAL=https://portal.example.test", "HSULAB_CONNECT=https://connect.example.test", "HSULAB_DEBUG=1"} {
		if !slices.Contains(env, want) {
			t.Fatalf("%s not passed; env = %v", want, env)
		}
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "HSULAB_UNRELATED_SECRET=") || strings.HasPrefix(kv, "HSULAB_AGENT_KEEP_CONSOLE=") {
			t.Fatalf("non-allowlisted variable passed to the root child: %s", kv)
		}
	}
}

func TestSudoArgsKeepTheExecutableOutOfSudoOptions(t *testing.T) {
	got := SudoArgs("/home/a/.local/bin/hsulab", []string{"daemon", "reset-lock-sign"}, []string{"HSULAB_PORTAL=https://p"})
	want := []string{"--", "env", "HSULAB_PORTAL=https://p", "/home/a/.local/bin/hsulab", "daemon", "reset-lock-sign"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
