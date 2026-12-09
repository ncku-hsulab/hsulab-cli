package sshcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// v0129Block is the managed block exactly as v0.1.29 wrote it (Block with "ssh proxy" and "ssh cert", and one
// certificate per host).
func v0129Block(command, keyDir string) string {
	b := Block(command, keyDir)
	b = strings.Replace(b, " connect ssh proxy ", " ssh proxy ", 1)
	b = strings.Replace(b, " connect ssh cert --ensure %h %r", " ssh cert --ensure %h", 1)
	return strings.Replace(b, "/%h-%r-cert.pub", "/%h-cert.pub", 1)
}

func TestMigrateBlockKeepsPathAndRewritesCommands(t *testing.T) {
	keyDir := "/home/ana/.config/hsulab/ssh"
	user := "Host gpu\n  User ana\n"
	old := []byte(user + "\n" + v0129Block("/opt/homebrew/bin/hsulab", keyDir) + "Include more\n")
	if !bytes.Contains(old, []byte("hsulab ssh proxy %h %p %r")) {
		t.Fatal("fixture is not the old block")
	}
	got, changed := MigrateBlock(old)
	if !changed {
		t.Fatal("old block not migrated")
	}
	want := user + "\n" + Block("/opt/homebrew/bin/hsulab", keyDir) + "Include more\n"
	if string(got) != want {
		t.Fatalf("migrated config:\n%s\nwant:\n%s", got, want)
	}
	if again, changed := MigrateBlock(got); changed || !bytes.Equal(again, got) {
		t.Fatal("a current block was changed")
	}
	// Another executable path stays: migration never points the block at a different hsulab.
	other := []byte(v0129Block("hsulab", keyDir))
	got, _ = MigrateBlock(other)
	if string(got) != Block("hsulab", keyDir) {
		t.Fatalf("bare command block:\n%s", got)
	}
	// The connect form without the login (before certificates were per login) gains it.
	unbound := strings.Replace(Block("hsulab", keyDir), "--ensure %h %r", "--ensure %h", 1)
	if got, _ := MigrateBlock([]byte(unbound)); string(got) != Block("hsulab", keyDir) {
		t.Fatalf("connect block without the login:\n%s", got)
	}
	if none, changed := MigrateBlock([]byte(user)); changed || string(none) != user {
		t.Fatal("a config without the block was changed")
	}
}

func TestMigrateConfigOnDisk(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("MigrateConfig does nothing as root")
	}
	home := t.TempDir()
	keyDir := filepath.Join(home, ".config", "hsulab", "ssh")
	path := filepath.Join(home, ".ssh", "config")
	mustWriteFile(t, path, v0129Block("/usr/local/bin/hsulab", keyDir), 0o600)

	var errOut bytes.Buffer
	// ssh's first run after the update: Match exec runs the old cert command, then the proxy line.
	changed, err := MigrateConfig(home)
	if err != nil || !changed {
		t.Fatalf("MigrateConfig: %v %v", changed, err)
	}
	if !OldCommand([]string{"ssh", "cert", "--ensure", "gpu1.ssh.hsulab.internal"}, home, &errOut) || errOut.Len() != 0 {
		t.Fatalf("old cert check: %q", errOut.String())
	}
	if changed, _ := MigrateConfig(home); changed {
		t.Fatal("migrated twice")
	}
	if !OldCommand([]string{"ssh", "proxy", "gpu1.ssh.hsulab.internal", "22", "ana"}, home, &errOut) {
		t.Fatal("old proxy not answered")
	}
	if line := strings.TrimSpace(errOut.String()); line != msg.T("old_command_migrated") {
		t.Fatalf("proxy message %q", line)
	}
	data, _ := os.ReadFile(path)
	if string(data) != Block("/usr/local/bin/hsulab", keyDir) {
		t.Fatalf("config on disk:\n%s", data)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if OldCommand([]string{"connect", "ssh", "proxy"}, home, &errOut) {
		t.Fatal("a current command was taken for an old one")
	}

	// Without a migrated block, the old proxy names the one fix.
	errOut.Reset()
	if !OldCommand([]string{"ssh", "proxy", "x", "22", "y"}, t.TempDir(), &errOut) ||
		strings.TrimSpace(errOut.String()) != msg.T("old_command_setup") {
		t.Fatalf("message without a config: %q", errOut.String())
	}
}

func mustWriteFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}
