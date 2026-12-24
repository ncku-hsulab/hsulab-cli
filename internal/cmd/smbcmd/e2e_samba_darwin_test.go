package smbcmd

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// sambaMounter is the real mounter with a Keychain file and a home directory of its own.
func sambaMounter(t *testing.T) mounter {
	t.Helper()
	dir := t.TempDir()
	keychain := filepath.Join(dir, "test.keychain")
	security := func(args ...string) {
		if out, err := exec.CommandContext(t.Context(), "/usr/bin/security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %s: %v: %s", args[0], err, out)
		}
	}
	security("create-keychain", "-p", "test", keychain)
	t.Cleanup(func() { _ = exec.Command("/usr/bin/security", "delete-keychain", keychain).Run() }) //nolint:noctx // the test's context has ended
	security("unlock-keychain", "-p", "test", keychain)
	return &macMounter{run: runCommand, mountURL: mountNetFS, item: launchAgent(dir, "/opt/hsulab", dir), keychain: keychain}
}
