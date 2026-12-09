package sshcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A block written for the old `hsulab ssh proxy` command line does not work any more: status says it is out of date
// and setup rewrites it to `hsulab connect ssh proxy`.
func TestOutdatedBlockIsReportedAndRewritten(t *testing.T) {
	e := testEnv(t)
	old := strings.ReplaceAll(Block(e.blockCommand(), e.Keys().Dir), " connect ssh ", " ssh ")
	if err := os.MkdirAll(filepath.Dir(e.ConfigPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.ConfigPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := e.snapshot().ConfigBlock; got != "outdated" {
		t.Fatalf("old block = %q, want outdated", got)
	}
	action, err := installBlock(e)
	if err != nil || action != "updated" {
		t.Fatalf("setup = %q, %v", action, err)
	}
	data, _ := os.ReadFile(e.ConfigPath())
	if !strings.Contains(string(data), " connect ssh proxy %h %p %r") || strings.Contains(string(data), " ssh proxy %h %p %r\n") && !strings.Contains(string(data), "connect ssh proxy") {
		t.Fatalf("rewritten block:\n%s", data)
	}
	if got := e.snapshot().ConfigBlock; got != "present" {
		t.Fatalf("after setup = %q", got)
	}
}
