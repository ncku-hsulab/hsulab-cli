package sshcmd

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden files under testdata/v0.1.29 were written by this test against the v0.1.29 code. They pin the
// JSON of `hsulab ssh status` and `hsulab ssh setup` (the Report): single-machine mode and the `connect ssh`
// aliases must not change it. Regenerate only for an intended contract change:
//
//	go test ./internal/cmd/sshcmd -run TestCompat -update
var update = flag.Bool("update", false, "rewrite the v0.1.29 golden files")

func reportGolden(t *testing.T, name string, e Env, rep Report) {
	t.Helper()
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	home := strings.ReplaceAll(e.Home, `\`, `\\`)
	got := strings.ReplaceAll(string(raw), home, "$HOME")
	got = strings.ReplaceAll(got, `\\`, "/") + "\n"
	path := filepath.Join("testdata", "v0.1.29", name)
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("%s changed from v0.1.29:\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

func TestCompatSSHReportKeepsV0129JSON(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	e.Remote = r
	e.PortalOrigin = portal
	e.Device = func() (Device, error) { return testDevice{}, nil }
	e.LoginFor = func(string) string { return "alice" }
	st, err := Status(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	reportGolden(t, "ssh_status.json", e, st)
	m.Online = false
	r.machine = m
	rep, err := Setup(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	reportGolden(t, "ssh_setup_offline.json", e, rep)
}
