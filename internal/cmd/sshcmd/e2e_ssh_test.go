package sshcmd

// DEV ONLY. The e2e check runs the real ssh through the managed block against real machines, from a fresh
// HOME (the person's ~/.ssh is not touched). It runs only when E2E_SSH_HOSTS is set:
//
//	E2E_HSULAB_BIN   the hsulab binary under test (absolute path; the block names it)
//	E2E_SSH_HOSTS    machines to try, comma separated, as <name> or <account>@<name>
//	E2E_SSH_OK       the subset expected to log in (others must fail with an explanation)
//	E2E_SSH_ARGS     extra ssh arguments, space separated (for example "-i /path/key")
//
// HSULAB_CONFIG_DIR must name the signed-in configuration, because HOME is replaced; on macOS the fresh
// HOME links ~/Library so the keychain is found.

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestE2ESSHFirstRun(t *testing.T) {
	hosts := splitList(os.Getenv("E2E_SSH_HOSTS"))
	if len(hosts) == 0 {
		t.Skip("E2E_SSH_HOSTS is not set")
	}
	bin := os.Getenv("E2E_HSULAB_BIN")
	if !filepath.IsAbs(bin) || os.Getenv("HSULAB_CONFIG_DIR") == "" {
		t.Fatal("E2E_HSULAB_BIN (absolute) and HSULAB_CONFIG_DIR are required")
	}
	realHome, _ := os.UserHomeDir()
	home := t.TempDir()
	if runtime.GOOS == "darwin" {
		if err := os.Symlink(filepath.Join(realHome, "Library"), filepath.Join(home, "Library")); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(), "HOME="+home, "HSULAB_LANG=en")
	run := func(name string, args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), name, args...)
		cmd.Env = env
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	out, err := run(bin, "connect", "ssh", "setup")
	t.Logf("hsulab connect ssh setup:\n%s", out)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	cfg := filepath.Join(home, ".ssh", "config")
	ok := splitList(os.Getenv("E2E_SSH_OK"))
	extra := strings.Fields(os.Getenv("E2E_SSH_ARGS"))
	for _, h := range hosts {
		target := h + HostSuffix
		for _, mode := range [][]string{{"-o", "BatchMode=yes"}, {"-T", "-o", "BatchMode=yes"}} {
			args := append(append([]string{"-F", cfg}, mode...), extra...)
			out, err := run("ssh", append(args, target, "true")...)
			t.Logf("ssh %s %s true -> %v\n%s", strings.Join(mode, " "), target, err, out)
			if slices.Contains(ok, h) {
				if err != nil {
					t.Errorf("%s: login failed: %v", target, err)
				}
				continue
			}
			if err == nil {
				t.Errorf("%s: expected a failure", target)
				continue
			}
			// The explanation is ours and comes before ssh's closing line.
			lines := strings.Split(strings.TrimSpace(out), "\n")
			at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "hsulab: ") })
			if at < 0 || strings.Contains(lines[at], `{"error"`) || at < len(lines)-2 {
				t.Errorf("%s: no one-line explanation right above ssh's last line:\n%s", target, out)
			}
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
