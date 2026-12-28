//go:build connect2

package sshcmd

import (
	"strings"
	"testing"
)

func TestMeshSSHNames(t *testing.T) {
	current := Block("hsulab", "/home/alice/keys")
	if !strings.Contains(current, "Host *.hsulab.internal\n") || !strings.Contains(current, "Match host *.hsulab.internal exec ") {
		t.Fatal("managed SSH configuration must use machine names")
	}
	legacy := strings.ReplaceAll(current, "*.hsulab.internal", "*.ssh.hsulab.internal")
	const custom = "Host other.ssh.hsulab.internal\n  User alice\n"
	got, changed := MigrateBlock([]byte(legacy + custom))
	if !changed || string(got) != current+custom {
		t.Fatal("only the managed block should change")
	}
	if _, again := MigrateBlock(got); again {
		t.Fatal("repeated migration should leave the config alone")
	}
	if _, ok := MachineName("gpu1.ssh.hsulab.internal"); ok {
		t.Fatal("legacy SSH alias still accepted")
	}
}

func TestMeshPreflightRequiresLocalDaemon(t *testing.T) {
	local := productionLocal(t.Context(), t.TempDir()+"/missing.sock")
	report, _ := (Preflight{Local: local}).Run(t.Context(), "gpu1.hsulab.internal", "alice")
	c, failed := report.FirstFailure()
	if report.Ready || !failed || c.Code != "local_daemon_unreachable" {
		t.Fatal(report)
	}
}
