package machinecmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A remote hsulab on PATH (not in ~/.local/bin) is the one hashed; the ~/.local/bin copy wins when present.
func TestRemoteBinResolvesPathThenLocalBin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("remote commands run in a POSIX shell")
	}
	home := t.TempDir()
	pathDir := t.TempDir()
	onPath := filepath.Join(pathDir, "hsulab")
	if err := os.WriteFile(onPath, []byte("path-copy"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", remoteBin+`printf %s "$H"`)
		cmd.Env = []string{"HOME=" + home, "PATH=" + pathDir + ":/usr/bin:/bin"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	if got := run(); got != onPath {
		t.Fatalf("without ~/.local/bin: H = %q, want %q", got, onPath)
	}
	local := filepath.Join(home, ".local", "bin", "hsulab")
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte("local-copy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := run(); got != local {
		t.Fatalf("with ~/.local/bin: H = %q, want %q", got, local)
	}
}
